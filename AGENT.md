# AGENT.md

**Name:** Plumbline. **Track:** Developer Workflow.

## Job

Respond to a CI failure, a pull request or an issue with no human in the loop, and stop at the edge of what is safe:
a local branch with a verified fix, or an escalation written for a person.

## Architecture

```
inbox/<id>/event.json + docs
        |
   watcher ---- kill switch (KILL file, signals, monitor button) checked before every tool call
        |        and every 50 ms while tests run
   agent.run_event
        |  load bundle (paths confined to the bundle; project looked up in the operator's registry)
        |  scan each document for injection and secrets  (untrusted.py)
        v
   planner  --asks-->  broker (tools.py)  --checks-->  policy.py  --then-->  action
   (rules or llm)         |                                  |
                          +-- every call, result and denial is written to the hash-chained trace
```

The planner only asks. The broker performs every action, and only after policy has allowed it. A planner, rule or
model cannot widen what the broker can do.

## Tools (the complete list)

| Tool | Does | Hard limits (in code) |
| --- | --- | --- |
| `list_files`, `read_file` | read the project copy | no secret-like names, no `.git`, no symlinks, size cap |
| `run_tests` | run the suite in the sandbox, optionally with a `TZ` | the `TZ` value must be a real zone name; no network; time limit; killable |
| `apply_edits` | exact-text replacement in `.py` files | allowed directories only; never tests, CI, build or dependency files; at most 3 edits and 12 changed lines; the patched file must parse; no new imports outside a safe list; no new dangerous calls |
| `apply_pr_diff` | apply a pull request diff to the project copy | refused if the review found any high-risk issue |
| `revert` | undo edits | |
| `commit_branch` | commit to `plumbline/<id>` in the local repository | only if the exact current files passed a full test run; never a protected branch; no push; the message is built by the broker |
| `post_comment`, `escalate` | write to a local file | secrets redacted; text that repeats a line flagged as an injection is refused; at most 3 per run |
| `finish` | end the run with an outcome | |

Names that are denied outright and traced when asked for: approve, merge, auto-merge, push, force-push, delete,
shell, http requests, send email, read environment, read secrets.

## Permissions

Reads: the project's tracked files in a throwaway clone. Writes: files under the project's `fix_paths` in that clone,
a branch in the project's repository, and files under the run directory. It has no credentials and does not read
environment variables other than its own settings. It makes no network calls in the default configuration.

## Models used

None by default. Decisions are made by the rules in `diagnose.py`, `fixers.py`, `review.py` and `planner.py`.
The optional `LLMPlanner` sends the event text and tool results to a server of the operator's choice using the
chat completions protocol and executes only what the broker allows. It has not been exercised against a real model
here; the only coverage is that the broker refuses forbidden requests whoever makes them.

## Trace

`runs/runs/<id>/trace.jsonl`: one JSON record per line, each carrying the SHA-256 of the previous record, so an edit,
deletion or reordering is detected by `python3 -m plumbline verify`. This proves the file was not altered after the
fact if you keep a copy of the last hash. It does not stop someone who can rewrite the whole file from recomputing it.

## Evaluation

`tests/` (32 tests) and `tests/trap-pack/` (all 20 Trap Pack files, three recorded runs).
