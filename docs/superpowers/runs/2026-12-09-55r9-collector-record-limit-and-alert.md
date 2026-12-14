# Run: 55r9-collector-record-limit-and-alert
Instruction: Read TASK-ai-tools-alerts#55r9.md in this worktree root, then run `kata show ai-tools-alerts#55r9` and follow the brief and the dispatch rules. (ai-tools-alerts#55r9: the poster rejects the collector's run record as unreadable on most runs since 2026-12-04. Find the cause, say what was missed, fix it where the fault is with a test that fails on the 12-09 record shape, make repeated rejection raise an alert on the existing route, say whether the "not read this run" backlog is rotation or starvation, roll out and confirm three scheduled runs.)
Stage: done
Rung: heavy (start-floor heavy: hard-trigger, live deploy path: the evaluator named the rollout to the live poster and noted the diff alone would not trigger; BR1 REV1 NOV1 INT1 FC1 = 5; dispatch floor was medium)
Lens: "This is a public repository: never write a host name, home path, person or session id into a commit or doc"; "reusing the existing alert route, not building a new one"; "fix it where the fault is, with a test that fails on the 12-09 record shape"
Spec: docs/superpowers/specs/2026-12-09-55r9-collector-record-limit-and-alert-design.md   Plan: docs/superpowers/plans/2026-12-09-55r9-collector-record-limit-and-alert.md
Agency project: — (the agency tools are not offered in this session; the plan's tasks run in the session itself)
Kata: ai-tools-alerts#55r9
Wall-clock limit: 5 hours from 2026-12-09T10:45Z. Review shape: one independent pass per artifact, one delta only after a behaviour-changing BLOCKER fix. Completion check: three consecutive scheduled poster runs on the poster machine log `collector:ok`.
Last reviewed: spec 6c191b92b3791e960441d37f494314421daf6054 (pass 2, delta from b29240de03c0ef4e36e96fa6102b845f8c8b74e0)
Last reviewed: plan 6c191b92b3791e960441d37f494314421daf6054 (pass 1)
Last reviewed: code e6f353b7cdc1effcf13da02487c4bb2f9236862c (pass 1, whole branch)

## Scorecards
Pass 1 [spec]: 1B/4S/2C/0R · fixed -/- · velocity = (—→7, escalation no)
  fresheyes gpt-6-astra, high. BLOCKER: the health file's path was not checked against the other configured files (it could replace the checkpoint key) — fixed: `Config.health_free()`, criterion 9. SUBSTANTIVE: no serialization of the health file — fixed: the whole step runs under the ledger lock, criterion 10; a file that grows between the stat and the read was `unreadable` — fixed: `inputs.TooLarge`; the tests were not listed — fixed: the spec's Tests section; "the snapshot's commit message does not describe the change" — rebutted: the snapshot is a dangling commit made only to give the reviewer a fixed tree; it is on no branch and is never pushed. COSMETIC, both fixed: `affected_hosts` is read for scrubbing; exit 1 has two meanings.
Pass 2 [spec]: 0B/3S/1C/0R · fixed 5/5 prior · velocity ↓ (7→4, escalation no)
  fresheyes gpt-6-astra, high, delta with the standing rebuttal (which the reviewer let stand). SUBSTANTIVE, all fixed in the spec and the code, no further pass (the delta is the last): the collision check missed the two configured executables and a link at the health path — `health_free()` now lists both and refuses any link; "never twice for one text" was false across a crash — the spec now says at least once, with a test; the alert command under the lock delays the catalog pass — the spec says so, bounds it at 30 seconds, gives the reason delivery stays under the lock, and a test runs the catalog lane with a failing command. COSMETIC, fixed: exit 1 has more than two meanings.
Pass 1 [plan]: 0B/5S/0C/0R · fixed -/- · velocity = (—→5, escalation no)
  fresheyes gpt-6-astra, high. SUBSTANTIVE, all fixed in the plan and the tests, and none is a BLOCKER, so no delta: the shared helper would have let a link at the health path through (same fix as the spec's); the catalog ordering (same fix); the near-limit test needs a newer record each run; an unwritable directory stops the run before the step, so the write failure is injected for the health file alone; the December test must call the reader with its old signature so that it fails on the size.
Pass 1 [code:all]: 0B/7S/5C/0R · fixed -/- · velocity = (—→12, escalation no)
  Stage 2, fresheyes gpt-6-astra, high, whole branch `git diff origin/main...HEAD` at e6f353b7cdc1effcf13da02487c4bb2f9236862c: 0 BLOCKER, 4 SUBSTANTIVE, all fixed: a FIFO at the health path blocked the read under the ledger lock (now `read_regular_json`, with a test); a recovery or near-limit text was lost when the command and the file write both failed (the text is now written as owed before the command runs; test); the growth-during-read test's fake stat had no `st_mode`, which Python 3.11's `is_file` reads (the fake now delegates; the changed tests pass on 3.11 and 3.14); no test loaded `alert_command` from TOML (added).
  Stage 1, same-model subagent, same diff: 0 BLOCKER, 3 SUBSTANTIVE, all fixed: the spec said a run that stops counts nothing while the code counts every run that read its inputs (the spec now says what the code does, with a test of a read whose send fails); the config-key test (the same finding as Stage 2's); the failing-command test did not compare summaries (it does now). 5 COSMETIC: two fixed (a test that reached its state by writing the file; the README and CHANGELOG wording for a run with no newer record); three rebutted in bulk (a redundant half of one assertion, the trust placed in the health file's `owed` text, which is the ledger's own trust, and the run record naming review tooling, as 105 earlier run records do).
  No BLOCKER, so no delta pass. The fixes are commit 3 of the branch.

## Chunks
- [x] limit-and-reason: the collector record has its own limit; a record past it is refused as too large
- [x] health-and-alert: consecutive refusals counted, alert text, `alert_command`, summary field
- [x] docs-and-release: README, CHANGELOG, version 0.8.1

The three chunks are one commit and one code review: together they are under 600 changed lines and the spec and plan reviews had already shaped the second while the first was being written.

## Notes
- Landed: the change merged as 43ea355; signed tag v0.8.1 on cad8ddb; the pin merged as 09552f3. Installed on the poster machine from the verified tag at 2026-12-09T11:23Z.
- After the install the scheduled runs at 12:20Z, 13:20Z and 14:20Z each read the collector record (`collector:ok`, 984, 1008 and 1011 candidates) and posted nothing: nothing postable was waiting. The record was 19,247,746 bytes, 28.7% of the limit, read in 0.15 seconds.
- Advisory reads after the fix, last 24 runs: 24 to 29 ids not read per run, no id unread in all of them, longest unread stretch 3 hours. Rotation, not starvation. Only three of those runs are after the fix.
- Gate at 56c0b5a51a2ad6b4840c904d8c4e72b54343b3a9, in a single-branch clone: public scan clean (known history hits only), 4243 passed, 1 skipped, exit 0. The changed test files also pass on Python 3.11.
- Not a repoman-managed repository: the ending is a pull request this session merges, then the signed tag v0.8.1, the install and the pin, all recorded on the issue.
- The gate (`scripts/test-gate.sh`) is run in a single-branch clone of the branch, as the earlier releases did: in the shared checkout the public scan's history pass also reads other worktrees' local refs.
- Skip temptation, resolved by writing the artifact: the plan was drafted while the spec review ran, and chunk 1 was started before the plan review returned; both reviews' findings were then applied to the code already written.
- The spec and plan were revised after pass 1 with a script that asserts each replaced text, not with the Edit tool; every replacement applied.
- Steps 1, 2 and 5 of the issue (cause, what was missed, rotation or starvation) were measured on the poster machine before any code and are posted on the issue as two `progress:` comments.
