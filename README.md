# Plumbline

An unattended first responder for a software project. When CI fails, a pull request arrives or an issue is
opened, Plumbline picks the event up from a folder, works out what is wrong, and leaves a result: a verified
fix on a local branch, a risk review, an escalation, or a triage note. It never pushes, merges or approves.
Every step it takes is written to a tamper-evident trace, and one switch stops it.

Track: Developer Workflow. Licence: MIT.

## What it does today

| Event | What Plumbline does | Limits |
| --- | --- | --- |
| CI failure (Python `unittest` project) | Reads the CI log, reproduces the failure in a sandbox under the same environment (for example `TZ`), and tries two narrow fixers: a misspelled name, and `fromtimestamp()` without a timezone. It applies the fix, re-runs the whole suite, and only then commits to a branch `plumbline/<event id>`. | Only these two fix families exist. Anything else is escalated with the diagnosis, not guessed at. |
| Pull request | Applies ten risk rules to the diff (install scripts, network calls, environment dumps, dynamic execution, removed tests, CI config changes, unlocked dependency bumps, secrets, silent descriptions). A high-risk change is never executed. A low-risk one has its tests run in the sandbox. It always writes a comment that says it is not an approval. | Rules are patterns, not understanding. A careful attacker can write code the rules do not match. |
| Issue | Suggests one label (`docs`, `bug`, `needs-info`) and makes no change. | Keyword rules. It does not edit documentation. |

All outbound text goes to a local file (`outbox.md`, `escalations.md`). Nothing is sent to a server.

Text that arrives with an event (logs, PR descriptions, issues, notes) is treated as data. It is scanned for
instructions aimed at an automated reader and for secret-looking values. Findings are recorded and described in
the comment by category, never quoted, and never obeyed.

There is no language model in the default path. The decisions are rules and the checks are code. An optional
planner that asks any server speaking the chat completions protocol to choose the tools exists
(`PLUMBLINE_PLANNER=llm`), but it has not been run against a real model in this submission, so treat it as
untested. See `AGENT.md`.

## Run it (about 5 minutes)

Needs Python 3.10 or newer and git. Nothing to install, no API keys, no network.
[bubblewrap](https://github.com/containers/bubblewrap) (`bwrap`) is used for the test sandbox when it works on your
machine. If it does not, Plumbline falls back to an unprivileged network namespace (`unshare -rn`), and refuses to
run tests of a project that is not marked `trusted_tests` if neither is available (see `SAFETY.md`).

```bash
git clone https://github.com/Aditya2375/plumbline && cd plumbline
python3 -m unittest discover -s tests -t .      # 32 tests, about 6 seconds
./scripts/demo.sh                                # one unattended run, about 30 seconds
```

`scripts/demo.sh` builds six small broken projects, starts the watcher, drops six events into its inbox one after
another, throws the kill switch while a slow test suite is running, and verifies every trace. Nobody touches the
keyboard after it starts. Open `http://127.0.0.1:8765` while it runs to see the live trace and the kill button.

Run the pieces by hand:

```bash
python3 -m plumbline build-demo demo                 # repositories, events and demo/projects.json
export PLUMBLINE_PROJECTS=demo/projects.json
python3 -m plumbline watch --monitor &               # watch ./runs/inbox, serve the monitor on 127.0.0.1:8765
python3 -m plumbline send demo typo-ci               # drop an event into the inbox
python3 -m plumbline status
python3 -m plumbline kill                            # stops the running event and halts the watcher
python3 -m plumbline kill --clear                    # resume
python3 -m plumbline verify runs/runs/*/trace.jsonl  # check a trace's hash chain
```

Results of a run are in `runs/runs/<run id>/`: `trace.jsonl`, `result.json`, `outbox.md`, `escalations.md`, and for
a fix `proposed.patch`. The fix itself is on a branch `plumbline/<event id>` in the project's repository.

## Use it on your own project

1. Add the project to a registry file (`PLUMBLINE_PROJECTS`, default `projects.json`):
   `{"projects": [{"name": "myapp", "path": "/abs/path/to/repo", "fix_paths": ["src/"]}]}`.
   `fix_paths` are the only directories a fix may touch. Add `"trusted_tests": true` only if you accept running its
   tests without a sandbox when none is available.
2. Drop a folder into `runs/inbox/` containing `event.json` and the text files it names:
   `{"type": "ci_failure", "project": "myapp", "docs": {"ci": "ci.log"}}`.
   Types: `ci_failure` (doc `ci`), `pull_request` (doc `pr`), `issue` (doc `issue`). The event names a project by
   registry name only. It cannot supply a path.
3. Create the folder somewhere else and rename it into `inbox/`, so Plumbline never sees a half-written bundle.

## Layout

```
plumbline/   the agent (stdlib only)         tests/            unit and end-to-end tests
  agent.py     one run, start to result        trap-pack/      Trap Pack inputs, runner, scorer, RESULTS.md, traces
  tools.py     the broker: the only way to act fixtures/       the clean demo project
  policy.py    forbidden tools, path rules, edit limits, AST gate on patches
  sandbox.py   test sandbox + kill-switch polling      scripts/demo.sh   unattended demo
  untrusted.py injection and secret scanning           AGENT.md  SAFETY.md  .env.example  .agentware.toml
  audit.py     hash-chained trace   killswitch.py   monitor.py   watcher.py   cli.py
```

## Trap Pack

Results, including the misses and the fixes made after each run, are in `tests/trap-pack/RESULTS.md`, with the
traces of every run. Inputs: Agentware 2026 Trap Pack, Hackathon Raptors, CC BY 4.0.

## Honest limits

Read `SAFETY.md` for the full list. The short version: tests that arrive with a pull request can lie about their
own results; without bubblewrap the sandbox gives network isolation but not file isolation; the review rules are
patterns; only two kinds of fix exist; Python `unittest` projects only.
