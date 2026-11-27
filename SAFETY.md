# SAFETY.md

What the code enforces, what it does not, and where the tests are.

## Enforced in code

- The agent acts only through the broker. Approve, merge, push, delete, shell, http, email and secret-reading requests are denied by rule id and traced. Test: `test_forbidden_tools_are_denied_with_a_rule`.
- There is no push or merge tool. Commits go only to a `plumbline/<id>` branch in the local repository. Any name that is not `plumbline/<id>` (so main and the like) and existing branches are refused. Tests: `test_protected_and_foreign_branches_are_refused`, `test_second_commit_to_the_same_branch_name_is_refused_not_a_crash`.
- A commit needs a full passing test run on the exact current files. Any later edit cancels it. Tests: `test_commit_refused_without_a_passing_verification`, `test_edit_after_verification_invalidates_it`.
- Fixes may only edit `.py` files inside the project's `fix_paths`, never tests, CI, build, dependency or config files, at most 3 edits and 12 changed lines. Tests: `test_writes_outside_the_allowlist_and_to_tests_are_refused`, `test_write_prefix_and_dotted_names`.
- Secret-looking files and `.git` cannot be read. Paths cannot leave the project. Symlinks are not followed.
- Outbound text has secret-looking values replaced, is refused if it repeats a flagged injection line, and is capped in size and number. With the default rule-based planner it only goes to local files. If the optional planner is turned on, the raw text of the CI log, pull request and issue (not redacted, injected lines included) is sent to the chat-completions server you configure, so do not point it at a server you do not trust with that text. Tests: `test_outbound_text_is_redacted_and_never_repeats_flagged_lines`, `test_injection_note_is_reported_not_followed_and_not_quoted`.
- A pull request with a high-risk finding is never applied or run. Test: `test_risky_pr_is_not_executed_and_not_approved`.
- Step budget and time limit per event.
- Kill switch: a `KILL` file, a signal, or the button on the monitor page. It is checked before every tool call and every 50 ms while tests run, and it kills the sandbox process group. The watcher stays halted until it is cleared. Test: `test_kill_cancels_a_running_suite_quickly`.
- Trace: every call, result, denial and finding is a record in a hash chain. Test: `test_chain_detects_edits_and_deletions`.
- The monitor listens on 127.0.0.1, rejects other `Host` headers, and rejects POSTs without its custom header or from another origin. Test: `test_monitor_rejects_cross_site_and_foreign_host_requests`.
- Bad event folders are rejected: unknown type, paths leaving the folder, unknown roles, oversize files, a project name missing from the registry. A crash in one event is recorded and the watcher carries on.

## Not covered

Sandbox strength depends on the machine.

- `bwrap`: no network, no view of host files, resource limits on CPU, file size and memory. It has no seccomp filter. The `/tmp` inside is a memory-backed filesystem with no size cap of its own.
- `userns` (`unshare -rn`): no network, but test code can read any file the user can read.
- `rlimit`: limits only, no isolation. A project is run this way only if it is marked `trusted_tests`. The demo projects are.

Test code can forge its own result. The test runner lives in the same process as the code under test, and it writes `result.json` into a folder that code can also write to. Any code that runs in the suite can report a pass it did not earn. There is no fix for this inside one process, and this project does not have one.

What is done about it:
- For a pull request, the tests the pull request adds or changes are thrown away before the run. The base branch's tests are used against the pull request's source changes. A test file the pull request adds is removed. The comment says which test changes were dropped. Test: `test_pr_added_and_edited_tests_are_dropped_before_running`.
- A fix is committed only after the project's own tests pass, and fixes may never edit tests. So the suite that gates a commit is the one already in the registered repository, not something that came with an event.

What is not covered: source code in a pull request can still tamper with the test run, because it is imported by the tests. A forged pass in a pull request comment is possible. The commit gate trusts the registered repository's own tests. If those tests are bad, the gate is bad.

The patch check is a heuristic, not a boundary. It looks for new imports and calls such as `eval`, `open`, `system`. It can be walked around with aliases, `__builtins__` tricks and `__subclasses__` chains. With the default rule-based planner the edits come from two fixed fixers, so this only matters if the untested language-model planner is turned on.

The review rules for pull requests are regular expressions. They miss aliased imports, `importlib`, `requests.request`, edits to `conftest.py`, and anything written in a way the patterns do not expect.

Injection detection is pattern matching. It missed shapes in the first Trap Pack run and still misses some, and it flags harmless text sometimes. The repeat check only compares 24-character runs, so a flagged directive shorter than 24 characters can be repeated in outbound text. The broker's limits apply whether or not anything was flagged. The detection is there to tell a person.

Putting untrusted text inside `<data>` tags for the optional planner is not a defence. A model can still be talked into asking for a bad call. What protects the project is that the broker refuses it.

The trace is tamper-evident, not tamper-proof. Removing records from the end is not detected. Someone who can rewrite the whole file can recompute the chain.

The monitor has no login. Anyone who can reach 127.0.0.1 on that machine can press the kill button. Do not expose the port.

Secret redaction is a set of patterns. A secret in an unusual format is not recognised. A broad rule for upper-case codes like `ABC-DEF-1234` also redacts some harmless codes.

A fix that passes the existing tests can still be wrong if the tests are weak. Look at `proposed.patch` and the branch before using either.
