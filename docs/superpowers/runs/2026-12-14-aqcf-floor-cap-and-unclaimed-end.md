# Run: aqcf-floor-cap-and-unclaimed-end
Instruction: start at medium. Task: ai-tools-alerts#aqcf — nine threads stand at high for good on sources that give notice. Brief: TASK-ai-tools-alerts#aqcf.md in the worktree root; issue body is the spec (points a-d, Acceptance). Unmanaged repo: PR + self-merge after gate and independent review; then release/rollout per 55r9 recipe; then 1qdg as its own branch.
Stage: plan-review
Rung: medium (start-floor medium: FC=2, BR1 REV2 NOV1 INT1 FC2 = 7, hard-trigger none, lens none; the brief floors it at medium too)
Spec: docs/superpowers/specs/2026-12-14-aqcf-floor-cap-and-unclaimed-end-design.md   Plan: docs/superpowers/plans/2026-12-14-aqcf-floor-cap-and-unclaimed-end.md
Agency project: —
Kata: ai-tools-alerts#aqcf
Review model: FRESHEYES_GPT_MODEL=gpt-6.3-astra (brief: this repo decides what a security alert tells its members)
Last reviewed: spec d13e82f5ca21136f909acbd587b7d27457333e97 · plan 336ac6a4bc514b505c849d46a911b9d9d4ad7d37
Pre-handoff review: —

## Scorecards
Pass 1 [spec]: 9B/7S/1C/0R · fixed -/- · velocity = (—→17, escalation no)   (fresheyes gpt-6.3-astra high, 20261214-153058-3a08a8; every B fixed, S fixed or rebutted, dispositions at the end of the spec)
spec passes: 1 · elapsed: ~20 min

## Chunks
- [ ] a: floor held to the product's class (Ruleset.ceiling, recompute.floor, main learn_floor)
- [ ] b: a thread with no claim ends by age and steps down (Run._renew, Ledger.end, ledger validation)
- [ ] docs: spec/wire.md, CHANGELOG

## Notes
- Deviation, recorded: the tests and code of both chunks were written test-first while the spec review ran, before the plan existed; the spec's BLOCKER fixes then changed chunk b (one step to notice) and dropped the learn_floor change. The plan was written anyway and reviewed before the code review. Execution ran inline, not through Agency (the chunks are two small edits each; recorded as a deviation from the skill's execution policy).
- Spec review decisions: one step to notice for an unclaimed thread (reader shows widest level while a second lowering waits: pull.py offer replacement); cap applied at use, Entry.floor unchanged as a record.
- Prior work: kata search "repository advisory" -> 92pz (point d), 19tb, 759h; "floor class cap unclaimed end" -> none. 1qdg is the sibling (threads for out-class and no-entry products), second deliverable of this session.
