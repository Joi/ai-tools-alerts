# Run: xm9j-readable-thread-ids
Instruction: Read TASK-ai-tools-alerts#xm9j.md in this worktree root, then run `kata show ai-tools-alerts#xm9j` and follow the brief and the dispatch rules (run as /do-it, starting rung floored at medium).
Stage: code-review:readable-ids
Rung: medium (start-floor medium: constraint-lens, BR2 REV2 NOV1 INT2 FC2 = 9, no hard trigger; the dispatch brief also floors it at medium)
Lens: "released readers v0.1.8 to v0.6.0 are shown not to break"; "the service runs with no human in the loop. Nothing you build may wait for a person to act"; "No rollout"
Last reviewed: spec bfefd8d3754ccca0a1ba2130b7faf5d3833fd660
Last reviewed: plan bfefd8d3754ccca0a1ba2130b7faf5d3833fd660
Spec: docs/superpowers/specs/2026-11-29-xm9j-readable-thread-ids-design.md   Plan: docs/superpowers/plans/2026-11-29-xm9j-readable-thread-ids.md
Agency project: — (the Agency tools are not offered to this session; the plan is executed directly)
Kata: ai-tools-alerts#xm9j
Limits: wall clock 5 hours from the 2026-11-28T20:36Z dispatch; one independent pass per artifact and one delta only after a behaviour-changing BLOCKER fix; three review rounds at most (the brief); completion check `scripts/test-gate.sh` green and the pull request merged with the no-reply author.

## Scorecards
Pass 1 [spec]: 1B/3S/0C/0R · fixed -/- · velocity = (—→4, escalation no)
Pass 1 [plan]: 5B/1S/0C/0R · fixed -/- · velocity = (—→6, escalation no)
Pass 1 [code:readable-ids]: 0B/0S/0C/0R · fixed -/- · velocity = (—→0, escalation no)   (fresheyes, whole branch `git diff origin/main...bb5ce8e`: passed)
Pass 1 [code:readable-ids, same-model]: 0B/3S/5C/0R
spec passes: 1 · plan passes: 1 · code passes: 1 (all fresheyes on gpt-6.1-sol, high; watchdog REASON=- for every run)
Last reviewed: code:readable-ids bb5ce8ecec996ddcf7571c85e4ef810ff0586c17 (whole branch)

## Chunks
- [x] readable-ids — the two patterns, the publishing rule, the member's reader, the audit script, tests, changelog. Commits bfefd8d (spec, plan, record), bb5ce8e (the change), then the commit that carries the same-model review's fixes and this record.

## Notes
- This repository has no `.repoman-managed` marker: the ending is a pull request this session merges (the brief's Landing section), not a repoman handoff.
- The spec and plan reviews were launched together on one commit; each artifact had its one pass. All ten findings are fixed, none rebutted; dispositions are in the spec. The rung stays medium: nothing is left standing and no hard trigger is in the diff.
- Code review. The independent whole-branch pass at bb5ce8e found nothing. The same-model pass found no blocker, three substantive and five cosmetic points; all three substantive and four cosmetic are fixed in the next commit, none rebutted: (1) the audit script failed on a curator's root and on a check thread, which no check targets: both are left out now, with tests; (2) the released-reader test covered a fix and a lowering only: a second test adds a raise to critical, the copy in the critical channel and a withdrawal, on every tag v0.1.4 to v0.6.0; (3) `spec/wire.md` and the spec disagreed on a released reader's handling of a lowering: both now say it is handled as one the check has not settled, and claim no more; (4) a reserved check id under a slug is refused at admission (`id shape`) and no longer planned and withheld every run; (5) `spec/wire.md` names admission's pattern and the rule separately; (6) a test whose name claimed more than it proved is split in two; (7) the "not judged" line leaves out a thread that is judged by its KEV mark. Not changed: (8) `Run.deliver` returns None on the new drop branch, as its two neighbouring drop branches do.
- Not seen by an independent pass: `git diff bb5ce8e..HEAD`, which is those fixes. One of them changes behaviour (4, admission); it answers a cosmetic finding, and the rule gives no further pass after a fix that is no blocker's.
- Proof that v0.6.0 publishes an id its parsers reject: a test file run in an unpacked v0.6.0 tree (not committed, it asserts the defect), 7 passed: `Run._item` journals a root under a twenty-digit CVE number, a slash key and a lead's key; `compose.catalog_post` composes a slash key and a lead's key; `BOT_ID` takes the twenty-digit number that `verify.norm_id` refuses. The branch's tests refuse each.
- Audit of the public files of 2026-11-28T20:35:27Z with `scripts/audit-thread-ids.py`: before, 14 of 29 feed threads and 14 of 33 catalog roots read by neither side; with this code, 0 that the poster or this release cannot read, 14 and 14 that only v0.1.8 to v0.6.0 cannot.
- `scripts/audit-thread-ids.py` is a new script. The capability search the global rules ask for before building a tool was not run: it lives in a private repository this seat may not read. `scripts/` holds no other audit of ids.
- Parts of the code and of the test files were edited with scripted replacements, each guarded by an assertion that the old text was there once. The spec, the plan and this record were edited with the Edit tool.
- Correction to the "underlying cause" comment: the last reply on any of the fourteen threads is dated 2026-11-20, not 2026-11-17 (that was the git thread's). Posted on the issue.
- Directive c:mxdnkf (Joi, 2026-11-29) acknowledged in the "underlying cause" comment, posted before any fix: cause, audit (14 threads, not seven), prevention, correction, in that order.
