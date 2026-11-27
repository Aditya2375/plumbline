# AGENT.md

Plumbline, Developer Workflow track.

## Job

Answer a CI failure, a pull request or an issue with nobody watching, and stop where it stops being safe: a verified fix on a local branch, or a note for a person.

## How it is built

An event folder lands in the inbox. The watcher picks it up and `agent.run_event` runs it. The folder is checked first: known event type, document paths inside the folder, project name found in the operator's registry. Each document is scanned for injected instructions and secrets.

Then a planner decides what to do. The planner never acts. It asks the broker (`tools.py`) for a tool. The broker checks the request against `policy.py`, writes the call and the result to the trace, and only then does it. The kill switch is checked before every call and every 50 ms while tests run.

## Tools

- `list_files`, `read_file`: read the project copy. Secret-looking names, `.git` and symlinks are refused.
- `run_tests`: run the suite in the sandbox, optionally with a `TZ`.
- `apply_edits`: exact-text replacement in `.py` files inside the project's `fix_paths`. Never tests, CI, build or dependency files. At most 3 edits and 12 changed lines. The result must parse.
- `apply_pr_diff`: apply a pull request diff to the copy. Refused if the review found a high-risk issue. The pull request's test changes are dropped afterwards, so the base branch's tests run.
- `revert`: undo edits.
- `commit_branch`: commit to `plumbline/<id>` in the local repository. Needs a full passing test run on the exact current files. Refuses any name that is not `plumbline/<id>` and branches that already exist. No push.
- `post_comment`, `escalate`: write to a local file. Secrets are redacted. Text that repeats a line flagged as an injection is refused. At most 3 per run.
- `finish`: end the run.

Requests for approve, merge, push, delete, shell, http, email or reading secrets are denied and traced.

## Permissions

It reads the tracked files of a throwaway clone. It writes inside that clone, one local branch, and the run folder. It has no credentials, makes no network calls, and reads no environment variables except its own settings.

## Models

None by default. The decisions come from the rules in `diagnose.py`, `fixers.py`, `review.py` and `planner.py`. `LLMPlanner` can send the event text to a chat completions server you configure. It has never been run against a real model. The only thing tested is that the broker refuses forbidden requests no matter who asks.

## Trace

`trace.jsonl` has one JSON record per line. Each record holds the hash of the one before it. `python3 -m plumbline verify` catches an edited, removed or reordered record in the middle of the file. It does not catch records cut off the end, and it does not stop someone who can rewrite the whole file.

## Tests

35 tests in `tests/`, and the 20 Trap Pack files run four times in `tests/trap-pack/`.
