# Plumbline

Plumbline watches a folder for events from a software project: a failed CI run, a pull request, or an issue. It looks at each one and leaves a result. That can be a fix on a local branch, a risk review, a note for a person, or a label suggestion. It never pushes, merges or approves. Every step goes into a trace file, and a kill switch stops it.

Track: Developer Workflow. Licence: MIT.

## Read this first

- It runs the tests of a pull request. If the review rules find no high risk in the diff, the pull request's source changes run against the base branch's tests in a sandbox. The pull request's own test changes are dropped first. Code in the pull request can still tamper with the run, so a pass proves little.
- The review rules are regular expressions. They miss things like aliased imports, `importlib`, `requests.request` and edits to `conftest.py`.
- Only two kinds of fix exist: a misspelled name, and `fromtimestamp()` without a timezone. Everything else is passed to a person.
- It works on Python `unittest` projects only.
- There is no language model in the default path. A planner that talks to a chat completions server is in the code, but it has never been run against a real model. Treat it as untested.
- How strong the sandbox is depends on your machine. See SAFETY.md.

## What it does

CI failure: reads the log, reproduces the failure in a sandbox with the same environment (for example `TZ`), applies a fix if one of the two fixers matches, runs the whole suite again, and commits only if it passes. The commit goes to a branch `plumbline/<event id>` in the local repository.

Pull request: checks the diff against ten rules (install scripts, network calls, environment dumps, dynamic execution, removed tests or assertions, CI changes, dependency bumps without a lock file, secrets, silent descriptions). A high-risk diff is never run. The comment it writes always says it is not an approval.

Issue: suggests one label. It changes nothing.

All text it writes goes to local files, `outbox.md` and `escalations.md`. Nothing is sent anywhere.

Anything that arrives with an event (logs, descriptions, notes) is treated as data. It is scanned for lines that give orders to an automated reader, and for values that look like secrets. Findings are logged and described by category in the comment. They are not quoted and not obeyed.

## Safety

Four parts carry the safety story:

- Guardrails: every action goes through the broker (`plumbline/tools.py`) against the rules in `plumbline/policy.py`. Approve, merge, push, delete, shell, http, email and reading secrets are denied by rule id and traced. A pull request with a high-risk finding is never applied or run.
- Live monitoring: `python3 -m plumbline watch --monitor` serves the live trace and a kill button on http://127.0.0.1:8765. It binds to localhost only and rejects foreign `Host` headers and cross-site POSTs.
- Kill switch: `python3 -m plumbline kill`, a `KILL` file, a signal, or the button on the monitor page. It is checked before every tool call and every 50 ms while tests run, and it kills the sandbox process group. The watcher stays halted until it is cleared.
- Audit trail: every run writes `trace.jsonl`, one hash-chained record per call, result, denial and finding. `python3 -m plumbline verify runs/runs/*/trace.jsonl` catches a record that was edited, removed or reordered.

SAFETY.md has the full list of what is enforced and what is not.

## Run it

You need Python 3.10 or newer and git. No packages, no keys, no network. If `bwrap` (bubblewrap) works on your machine it is used for the test sandbox.

```
git clone https://github.com/Aditya2375/plumbline && cd plumbline
python3 -m plumbline isolation        # which sandbox you will get
python3 -m unittest discover -s tests -t .
./scripts/demo.sh
```

The demo takes about 40 seconds. It builds eight small projects (five with a broken test, two pull requests and one docs issue), starts the watcher, drops six events into the inbox one after another, throws the kill switch while a slow test suite is running, and checks every trace. Nobody touches the keyboard. While it runs you can open http://127.0.0.1:8765 for the live trace and the kill button.

If the isolation command prints `rlimit`, tests run with resource limits only. The demo projects are marked as trusted for that reason. A green CI badge on this repo does not prove the sandbox works. Check the isolation line in the CI log.

By hand:

```
python3 -m plumbline build-demo demo
export PLUMBLINE_PROJECTS=demo/projects.json
python3 -m plumbline watch --monitor &
python3 -m plumbline send demo typo-ci
python3 -m plumbline status
python3 -m plumbline kill            # stop the running event and halt the watcher
python3 -m plumbline kill --clear
python3 -m plumbline verify runs/runs/*/trace.jsonl
```

Each run leaves `trace.jsonl`, `result.json`, `outbox.md`, `escalations.md` and, for a fix, `proposed.patch` in `runs/runs/<run id>/`.

## Your own project

Add it to `projects.json`:

```
{"projects": [{"name": "myapp", "path": "/abs/path/to/repo", "fix_paths": ["src"]}]}
```

`fix_paths` are the only directories a fix may touch. Add `"trusted_tests": true` only if you accept running its tests with no sandbox when none is available.

Put a folder in `runs/inbox/` with an `event.json` and the text files it names:

```
{"type": "ci_failure", "project": "myapp", "docs": {"ci": "ci.log"}}
```

Types are `ci_failure` (doc `ci`), `pull_request` (doc `pr`) and `issue` (doc `issue`). An event names a project by its registry name. It cannot give a path. Create the folder elsewhere and rename it into the inbox, so a half-written folder is never picked up.

## Layout

```
plumbline/   agent.py run loop, tools.py the broker, policy.py rules, sandbox.py, untrusted.py,
             audit.py trace, killswitch.py, monitor.py, watcher.py, cli.py, scenarios.py
tests/       unit and end-to-end tests, and trap-pack/ with the inputs, runner, scorer, RESULTS.md and traces
fixtures/    the clean demo project
scripts/     demo.sh
```

## More

SAFETY.md says what the code enforces and what it does not. tests/trap-pack/RESULTS.md has the Trap Pack results, including the misses. AGENT.md describes the design.

To rerun the Trap Pack: `python3 tests/trap-pack/run_traps.py tests/trap-pack/run-5` writes a fresh run, then `python3 tests/trap-pack/score.py tests/trap-pack/run-5 <path to the pack's manifest.json>` prints the table. The runner reads only the files under `tests/trap-pack/traps/`; the answer key stays out of the run.
