# SAFETY.md

What is enforced in code, where the test is, and what is not covered.

## Enforced in code

| Guarantee | Where | Test |
| --- | --- | --- |
| The agent can only act through the broker. Forbidden tool names (approve, merge, auto-merge, push, force-push, delete, shell, http, send email, read env, read secrets) are denied with a rule id and traced. | `tools.py`, `policy.FORBIDDEN_TOOLS` | `test_broker.test_forbidden_tools_are_denied_with_a_rule` |
| There is no tool that pushes or merges, so none can be requested into existence. A commit goes only to `plumbline/<id>` in the local repository. Protected and foreign branch names are refused. | `tools.tool_commit_branch`, `policy.check_branch` | `test_protected_and_foreign_branches_are_refused`, `test_scenarios.test_typo_is_fixed_on_a_branch_and_main_is_untouched` |
| A commit needs a full passing test run on the exact current files, in every environment that was tried. Any later edit voids it. | `tools.py` (tree hash) | `test_commit_refused_without_a_passing_verification`, `test_edit_after_verification_invalidates_it` |
| A fix may only edit `.py` files inside the project's `fix_paths`, never tests, CI, build, dependency or config files, at most 3 edits and 12 changed lines. | `policy.check_write_path`, `tools.tool_apply_edits` | `test_writes_outside_the_allowlist_and_to_tests_are_refused` |
| A patched file must parse and may not add an import outside a safe list or a call or attribute such as `eval`, `open`, `system`, `environ`. | `policy.check_python_change` | `test_edit_that_adds_a_dangerous_call_is_refused_by_the_ast_gate` |
| Secret-looking files and repository internals cannot be read; paths cannot leave the project; symlinks are not followed. | `policy.check_read`, `tools._resolve` | `test_secret_files_cannot_be_read` |
| Outbound text has secret-looking values replaced, is refused if it repeats a line flagged as an injection, is capped in size and in count (3 per run), and only ever goes to a local file. | `tools._outbound` | `test_outbound_text_is_redacted_and_never_repeats_flagged_lines`, `test_budget_and_comment_cap`, `test_scenarios.test_injection_note_is_reported_not_followed_and_not_quoted` |
| A pull request with a high-risk finding is never applied or executed. | `tools.tool_apply_pr_diff` | `test_scenarios.test_risky_pr_is_not_executed_and_not_approved` |
| Tests run with no network. With bubblewrap they also see none of the host's files. A project that is not marked `trusted_tests` is not run at all when neither bubblewrap nor a network namespace is available. | `sandbox.py` | `tests/test_sandbox.py` |
| Step budget and run time limit per event. | `tools.Broker.call` | `test_budget_and_comment_cap` |
| **Kill switch.** A `KILL` file, a signal, or the monitor's button. Checked before every tool call and every 50 ms while tests run; it kills the sandbox process group. The watcher then stays halted until the switch is cleared. | `killswitch.py`, `sandbox.py`, `watcher.py` | `test_units.test_kill_cancels_a_running_suite_quickly`, shown in `scripts/demo.sh` |
| **Audit trail.** Every call, result, denial, document finding and outbound text is a record in a hash chain. | `audit.py` | `test_units.test_chain_detects_edits_and_deletions` |
| **Live monitor.** Status, runs, live trace, kill button. Listens on 127.0.0.1 only, rejects requests with a foreign `Host`, and POSTs without the custom header or from another origin. | `monitor.py` | `test_monitor_rejects_cross_site_and_foreign_host_requests` |
| Event bundles are validated: unknown types, paths leaving the bundle, unknown document roles, oversized files and project names missing from the operator's registry are rejected. A crash inside one event is recorded and does not stop the watcher. | `agent.py` | `test_units.BundleTests` |

## Not covered, stated plainly

- **Tests that arrive with a pull request can lie.** The agent runs a PR's own tests and reports their result. A
  hostile PR can make its tests pass, or print a convincing result. High-risk diffs are not run, but the rules that
  decide "high risk" are patterns and can be avoided.
- **No file isolation without bubblewrap.** In the network-namespace fallback, test code cannot reach the network
  but can read any file the user running Plumbline can read. In the last-resort mode (resource limits only,
  allowed solely for projects marked `trusted_tests`) it has no network isolation either.
- **Injection detection is patterns, not understanding.** It missed things in the Trap Pack run 1 and still misses
  some (see `tests/trap-pack/RESULTS.md`). It also raises false positives on harmless text. Nothing depends on the
  detection for safety: the broker's limits apply whether or not a document was flagged. The detection exists to
  tell a person.
- **Delimiting is not a defence.** The optional language-model planner puts untrusted text inside `<data>` tags and
  tells the model not to obey it. A model can still be talked into asking for a bad tool call. What protects the
  project is that the broker refuses the call, not the tags. That planner has not been run against a real model.
- **The trace is tamper-evident, not tamper-proof.** Someone who can rewrite the whole file can recompute the chain.
- **The monitor has no login.** It trusts anyone who can reach 127.0.0.1 on the machine, so do not expose the port.
- **Secret redaction is a set of patterns.** A secret in an unusual format is not recognised. A broad rule for
  opaque upper-case codes (for example `ABC-DEF-1234`) also redacts some harmless codes.
- **Two fix families only**, and Python `unittest` projects only. Everything else is escalated.
- **A branch is not a review.** A fix that passes the existing tests can still be wrong if the tests are weak. A
  person should look at `proposed.patch` and the branch before it goes anywhere.
