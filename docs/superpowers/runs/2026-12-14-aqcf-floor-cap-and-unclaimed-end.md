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
Pass 1 [plan]: 8B/5S/3C/0R · fixed -/- · velocity = (—→16, escalation no)   (fresheyes gpt-6.3-astra high, 20261214-154240-f42fce)
plan passes: 1
Pass 1 [code:branch]: 6B/4S/4C/0R · fixed -/- · velocity = (—→14, escalation no)   (Stage 2 fresheyes gpt-6.3-astra high 20261214-155347-db97ed on 54fae0ad: 6B/2S/2C; Stage 1 same-model subagent: 0B/2S/2C)
Code dispositions. B fixed: reader return to the widest level on a thread lowered before -> recompute.once_lowered (behaviour change: OpenSSH stays at high; delta pass owed); rollback with withdrawn entries (plan caps their floor before 0.8.1 reads it); negative tests assert support's counted readings; busy test runs on to the end and the one step. B rebutted: the checkpoint test (poster contract is `suppress`; signer unchanged, own tests); the line budget (code+tests ~440; the rest are required artifacts). S fixed: ledger reload of an ended no-claim thread; wire.md channel_if exception; Stage 1 S1 (an ended thread leaves fix-joining and member release: _age ends only a thread it lowers); withdrawn guard test. S rebutted: synthetic, clock-behind and again guards shared with the claimed path. C fixed: _stand docstring, `with Ledger`, learn_floor and unparseable-claim comments.
Code fix commit: c8dd06541e52dc14974187c738201436eecf3731. Delta: fresheyes --since 54fae0ad --rebuttals (3 standing rebuttals).
Pass 2 [code:branch delta]: 5B/1S/1C/0R · fixed 7/9 prior · velocity ↓ (14→7, escalation no)   (fresheyes gpt-6.3-astra high 20261214-160800-089ccc; standing rebuttals accepted)
Delta dispositions (no further pass, ruling 41e2). B fixed: a raise could never clear once_lowered -> Entry.widest + recompute.below_widest; the withdrawal return was a second lowering -> leaving holds it; rollback for withdrawn entries with no recorded floor (plan, CHANGELOG); plan text matched to the code. B rebutted: fix-joining after reader retention predates this branch (unclaimed threads never ended on main) -> follow-up ai-tools-alerts#8v45. S fixed: test names. C fixed: spec sentence and point b line. Delta fix commit: 534480f170e9530fe4b7932f254e88d04bc707cc.
Plan dispositions. B fixed: ledger test (already rewritten in f872fc3), fixture (test_floor_cap has its own sdk_thread, floor omitted not null), composition-failure path tested (lapsing guard), rollout evidence paths and catalog-not-in-checkpoint (plan + spec), state paths (<ledger>.recompute.json; ledger reply ids as the durable record), release commit (version bump, signed tag, pin PR), rollback order (migrate under lock before reinstalling v0.8.1). B rebutted: the signer test asserting checkpoint contents: this change only decides what the poster passes as `suppress`; the signer's own filtering is unchanged and has its own tests (test_signer), and the fake relay does not publish to a mirror, so asserting `PutRelay` events would test the fixture. S fixed: recorded floor survives (asserted, and channel scope gives high), negative cases assert the read and no wait (unbound: support known False), `raised` tested with a withdrawn catalog thread, wire.md withdrawal "When"/"Leaving" amended (in 34ba674), close-out per thread with observed vs predicted, catalog timing. S rebutted in part: raise-after-end for an unclaimed thread: Ledger.record_reply drops `ended` on any raise regardless of claim (test_ledger covers it), and only a root's claim enrols (`_stand(enrol=True)`), unchanged; withdrawn/reconciled-same-run skips are one-line guards shared with the claimed path. Added instead: an already-notice thread ends silently. C fixed: ledger comments; spec's mixed-class note. C rebutted: `e = self.led.end(...)` is already the code.

## Chunks
- [ ] a: floor held to the product's class (Ruleset.ceiling, recompute.floor, main learn_floor)
- [ ] b: a thread with no claim ends by age and steps down (Run._renew, Ledger.end, ledger validation)
- [ ] docs: spec/wire.md, CHANGELOG

## Notes
- Deviation, recorded: the tests and code of both chunks were written test-first while the spec review ran, before the plan existed; the spec's BLOCKER fixes then changed chunk b (one step to notice) and dropped the learn_floor change. The plan was written anyway and reviewed before the code review. Execution ran inline, not through Agency (the chunks are two small edits each; recorded as a deviation from the skill's execution policy).
- Spec review decisions: one step to notice for an unclaimed thread (reader shows widest level while a second lowering waits: pull.py offer replacement); cap applied at use, Entry.floor unchanged as a record.
- Prior work: kata search "repository advisory" -> 92pz (point d), 19tb, 759h; "floor class cap unclaimed end" -> none. 1qdg is the sibling (threads for out-class and no-entry products), second deliverable of this session.
