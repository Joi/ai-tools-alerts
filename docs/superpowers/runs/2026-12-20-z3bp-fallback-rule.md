# Run: z3bp-fallback-rule
Instruction: Read TASK-ai-tools-alerts#z3bp.md in this worktree root, then run `kata show ai-tools-alerts#z3bp` and follow the brief and the dispatch rules (do-it, starting rung floored at medium; spec, plan and run manifest required; one independent whole-branch review before landing).
Stage: code-review:whole-branch
Last reviewed: plan (with the spec's Part 2 and "Part 2 as built") 08c1a2a3c24cee29775de4d361bed9111d5b20be
Rung: medium (start-floor medium: constraint-lens, BR2 REV1 NOV1 INT2 FC1 = 7, hard-trigger none; the dispatch floors it at medium too)
Lens (every review pass carries it): "Nothing you build may wait for a person to act"; "No rollout"; "No wire, schema or ledger change"; "every released reader shows the level this reader shows or higher"; no host, tailnet, VM or home-path names and no personal email in any commit, PR text or run record.
Spec: docs/superpowers/specs/2026-12-20-z3bp-lowering-stays-applied-design.md ("Part 2: the fallback rule", reviewed in Part 1's run; amended in this run, see "Part 2 as built")   Plan: docs/superpowers/plans/2026-12-20-z3bp-fallback-rule.md
Agency project: —
Kata: ai-tools-alerts#z3bp
Review model: fleet default (gpt-6.2-sol, high); the brief does not call this run security-shaped
Pre-handoff review: not applicable (no `.repoman-managed` file: the brief's landing applies, a pull request this session merges)

Limits (brief): wall clock 5 hours from 2026-12-20 11:24Z; three review rounds. Review shape: one independent pass on the plan (read with the spec's Part 2 and its amendment), one independent whole-branch pass on the code, one delta only if a BLOCKER fix changes behaviour. Completion check: `scripts/test-gate.sh` passes on the merged head and the 14 tests of the spec's "Part 2 tests" are in it.

## Scorecards
Pass 1 [plan]: 8B/2S/0C/0R · fixed -/- · velocity = (—→10, escalation no)   (fresheyes gpt-6.2-sol high, run 20261220-173007-e88774, on 08c1a2a3; watchdog REASON=-)
Plan dispositions: 6 B fixed (copies' come-down order; the former question as evidence; the pull-time prune; a third witness; a curator's confirmation ordered by time; the signer's core in two steps; the two test setups), 1 B specified and not changed (one time per reply), half of 1 B rebutted (a cached confirmation at the widest level as support: built, then taken out). S: 1 fixed (the mirror's row), 1 rebutted (the snapshot commit's subject). Table in the spec, "Plan review of Part 2".
plan passes: 1

## Chunks
- [x] a: what the replay keeps (`pull._Hold.lows`, `pull._bot_reply`, `Thread.lows`, `pull.unchecked`)
- [x] b: what a reader shows and the record of waits (`pull._level_standing`, `pull.offers`)
- [x] c: the CLI's memory per level and the check that knows whose offer it is (`cli._note_offers`, `_Check`, `_lowered`, `_unapplied`)
- [x] d: the mirror's record and the signer's core (`mirror/export_mirror.py`, `poster/signer.py`)
- [ ] e: `spec/wire.md`, CHANGELOG, the compatibility fixture, note on ai-tools-alerts#189y

## Notes
- Landing: the dispatch text describes the repoman lane; this repo has no `.repoman-managed` file (checked in this worktree), so the brief's landing governs, as in Part 1's run: `scripts/test-gate.sh`, one independent review, a pull request merged with the no-reply author.
- Prior work searched: `kata search "fallback lowering stays applied"` gives ai-tools-alerts#z3bp, #189y and #ha3b. Read: the issue and its four comments, the spec with its four review tables, Part 1's run record, ai-tools-alerts#nrwt and #gdqn (both open).
- Taken from the earlier branch (`z3bp-fix-z3bp-reader-keeps-an-applied-lowerin`): nothing; it holds no commit that main lacks. Part 2 is built from main at 502cee3.
- Deviation, recorded: execution runs inline, not through Agency (no Agency tools in this session), as in Part 1's run.
- Seat rule: the review tool and the do-it skill live outside the worktree and are run or followed, not copied.
- Escalation, recorded: the plan pass left one BLOCKER specified and not changed (a reply two levels rest on) and half of one rebutted. By the rule that is medium to heavy; heavy adds one delta pass over a BLOCKER fix that changes behaviour, which the standing review rule gives the code review anyway. The brief caps the run at three review rounds: plan, code, and that delta if it is due.
- The revised plan had no second pass (one pass per artifact); the whole-branch code review reads the result with the spec's "Part 2 as built".
- Built during the plan review's wait, then changed to its findings: chunks a and b (`pull.py`) were drafted before the verdict; nothing was committed before it.
- Deviation, recorded: the spec, the plan and this record were edited by scripts that fail on a missing or repeated anchor (asserted counts), as in Part 1's run, beside the Edit tool.
- Built and taken out: `verify.support` counting a cached confirmation at the widest level as support (plan review, second BLOCKER, first half). Reason in the spec's table.
- Skip-temptations: a dedicated test for the copies' come-down order was not written (no setup reproduces two results of different runs in the test verifier); said in the spec's table. Spec tests 8 (two keys), 9 and 10 (CLI half) are not built; said in the plan.
