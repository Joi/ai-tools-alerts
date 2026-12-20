# Run: z3bp-lowering-stays-applied
Instruction: Read TASK-ai-tools-alerts#z3bp.md in this worktree root, then run `kata show ai-tools-alerts#z3bp` and follow the brief and the dispatch rules (do-it, starting rung floored at medium; spec, plan and run manifest required; write the spec first and have it independently reviewed before any code; split per the 600-line rule if the review says so).
Stage: done (Part 1; Part 2 is ai-tools-alerts#z3bp's own run)
Rung: medium (start-floor medium: constraint-lens, BR2 REV1 NOV1 INT1 FC1 = 6, hard-trigger none; the dispatch floors it at medium too). Escalation to heavy is due by the rule (the plan pass left B5 rebutted, not fixed) and is recorded here; heavy's delta pass is not available: the brief caps the run at three review rounds, and the code review is the third. decided after the code review (kata comment on ha3b): its BLOCKER fixes change behaviour, so the one delta pass of the standing review rule runs over them; the brief's three rounds are read as the three whole-artifact reviews.
Lens (every review pass carries it): "The service runs with no human in the loop: nothing built may wait for a person to act."; "Reader-only change in a public repo of a security-alert service; no rollout in this run."
Spec: docs/superpowers/specs/2026-12-20-z3bp-lowering-stays-applied-design.md   Plan: docs/superpowers/plans/2026-12-20-ha3b-refusal-memory.md (Part 1; Part 2's plan is its own run's)
Agency project: —
Kata: ai-tools-alerts#ha3b (Part 1, built in this run); ai-tools-alerts#z3bp (Part 2, blocked by it)
Review model: fleet default (gpt-6.2-sol, high); the brief does not call this run security-shaped
Last reviewed: spec 4203faf92a739e0e88ae98bb68149b2f09003e9a
Last reviewed: plan 4bdcafeaa402d8875bcb713b70d0911fe59c73b6
Pre-handoff review: not applicable (no `.repoman-managed` file: the brief's landing applies, a pull request this session merges)

Limits (brief): wall clock 5 hours from 2026-12-20 09:11Z; three review rounds (spec, plan, code). Completion check: `scripts/test-gate.sh` passes on the merged head and the tests of finding 10 are in it.

## Scorecards
Pass 1 [spec]: 2B/11S/0C/0R · fixed -/- · velocity = (—→13, escalation no)   (fresheyes gpt-6.2-sol high, run 20261220-152111-f813a0, on 4203faf9; watchdog REASON=-)
Spec dispositions: both B fixed (evidence ordered by time; the shown state's result is evidence). S: 10 fixed, among them the split; 1 rebutted (the snapshot commit's subject: a dangling review commit). Table at the end of the spec.
spec passes: 1 · elapsed: ~8 min
Pass 1 [plan]: 7B/10S/0C/0R · fixed -/- · velocity = (—→17, escalation no)   (fresheyes gpt-6.2-sol high, run 20261220-153323-05c96e, on 4bdcafea; watchdog REASON=-)
Plan dispositions: 6 B fixed by a change of design (the entry itself refuses in `_Check`; level and time move forward separately; an entry comes down only to the level a later read allowed; support read before the lock is carried into the rewrite; a 0.8.5 id moves as the top level; clock rules stated), 1 B rebutted (B5, the unlocked first calculation: main's behaviour, a command that writes nothing). S: 9 fixed, 1 split out (S12, the pull-time prune: ai-tools-alerts#nrwt). Table at the end of the spec, "Plan review".
plan passes: 1 · elapsed: ~10 min
Pass 1 [code:part-1]: 5B/4S/0C/0R · fixed -/- · velocity = (—→9, escalation no)   (fresheyes gpt-6.2-sol high, run 20261220-160440-cc8069, on 163bbd05; watchdog REASON=-; Stage 1 same-model beside it: 0B/2S/4C)
Code dispositions: 4 B fixed (support from the command's own source check reaches the record; clock set back; narrowed list is evidence; channel copies refuse together), 1 B rebutted and filed (ai-tools-alerts#gdqn: v0.8.5's end condition and the alias limit). S: 4 fixed, and the same-model pass's 2 fixed. Table at the end of the spec, "Code review".
Pass 2 [code:part-1]: 0B/6S/1C/0R · fixed 8/9 prior · velocity ↓ (9→7, escalation no)   (delta: fresheyes gpt-6.2-sol high, run 20261220-161633-7c0e8e, --since 163bbd05 on 57be1e61 with rebuttals; watchdog REASON=-)
Delta dispositions: 4 S fixed, 2 S rebutted (a curator's lowering on one channel copy beside the other's refused offer; a concurrent run writing back a result dated after the clock), 1 C left. No further pass. Table in the spec, "Delta review of the fixes".
code passes: 2 · elapsed: ~25 min

## Chunks
Part 1 (ai-tools-alerts#ha3b):
- [x] a: the record (`state.py`)
- [x] b: what the cache says (`verify.support`, `verify.allowed_at`; `verify.lowering` unchanged)
- [x] c: the memory (`cli._note_offers`, `_Check`, `_floors`, `_matches`); tests in `tests/test_refusal_memory_cli.py`
- [x] d: CHANGELOG, spec/wire.md, note on ai-tools-alerts#189y

## Notes
- Landing: the dispatch text describes the repoman lane; this repo has no `.repoman-managed` file, so the brief's landing governs: `scripts/test-gate.sh`, one independent review, a pull request merged with the no-reply author.
- Prior work searched: `kata search "kept lowering offer replaced flash widest"` gives this issue only. Read: the first design and its review summary (branch 1qdg-out-and-nameless-threads-lower, commit 0077f83; ai-tools-alerts#1qdg comments), ai-tools-alerts#h29n (the 72-hour rule and its reason), #tavj, #3qyq, #jsje, #9mx8, #189y, spec/wire.md.
- Where the issue text predates the code: finding 11 says v0.2.1 has no unchecked path and v0.1.4 to v0.1.7 skip lowerings. By the tags, v0.1.8 skips them too (`is_lowering` refuses, no `offered`), and v0.2.0 has the same check-only rule as v0.2.1. The release notes name the cohorts as the tags show them.
- decided (kata comment on z3bp): split in two after the spec review; this run builds Part 1 and leaves Part 2, with its reviewed spec, for its own run. The brief's three review rounds are the spec's, Part 1's plan's and Part 1's code's. Part 1's design was not given a second spec pass: the plan review reads the revised spec with the plan.
- Deviation, recorded: execution runs inline, not through Agency (no Agency tools in this session; four small chunks).
- Seat rule: the review tool lives outside the worktree and is run, not read.
- notice (kata comment on ha3b): defect 3 of ha3b (the pull-time prune) is taken out of this change and filed as ai-tools-alerts#nrwt, after the plan review showed the first approach was not atomic with the checkpoint's acceptance. ha3b's acceptance is narrower by that one test.
- The plan was revised after its review and built as revised; the revised plan had no second pass (medium: one pass). The code review reads the result.
- Test found and fixed while building: the rewrite under the lock joined the command's whole earlier view into the record, which undid a come-down (level kept at the old one with the new time). Only support read is carried in now.
- Gate: `scripts/test-gate.sh` in the shared clone stops at the public scan on other sessions' refs (commit author lines of branches that are not this one). The gate is run in a clone of this branch alone.
- Spec and plan blocks were replaced by a script that fails on a missing anchor (`str.index`, asserted counts), not by silent replacement.
- Gate: `scripts/test-gate.sh` in a single-branch clone passed on 0b35436 (4387 passed, 1 skipped) and, after main was merged in (one conflict, CHANGELOG.md, both entries kept), on 95db60a (4443 passed, 1 skipped). This record's own commit follows 95db60a and changes this file only.
- Reviewed heads: whole branch at 163bbd0; delta at 57be1e6. 0b35436 holds the delta's fixes and had no further pass, by the rule.
- Size: 780 added lines of code and tests after the two rounds of fixes, over the 600-line guide; about two thirds are tests. Not split again: the fixes are to one rule.
- Landed by pull request 101. Follow-ups filed: ai-tools-alerts#nrwt, ai-tools-alerts#gdqn.
