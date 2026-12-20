# Run: 8nb4-cli-reads-catalog
Instruction: Read TASK-ai-tools-alerts#8nb4.md in this worktree root, then run `kata show ai-tools-alerts#8nb4` and follow the brief and the dispatch rules pasted after this sentence. (The dispatch rules: run as /do-it with the starting rung floored at medium; one independent whole-branch review; `scripts/test-gate.sh`; a pull request merged with the no-reply author; no rollout.)
Stage: verifying
Rung: medium (start-floor medium: constraint-lens, BR1 REV1 NOV1 INT2 FC1 = 7; the dispatch floors it at medium too)
Lens: "Nothing you build may wait for a person to act"; "A catalog-only match must tell the member on that member's machine and must never interrupt or post"; "Say in the spec what a reader trusts about catalog.json (what signs or checkpoints it) before any code reads it"; "No rollout"; "Signed commits, pull requests only"
Last reviewed: spec 0271fbb3b76a95ee173e2395ef331138b6597359
Last reviewed: plan 0d151169d39911bbc445833a75ec935c70ce55df
Spec: docs/superpowers/specs/2026-12-20-8nb4-cli-reads-catalog-design.md   Plan: docs/superpowers/plans/2026-12-20-8nb4-cli-reads-catalog.md
Agency project: 01a29318-5b11-79d4-9232-ae183d4cf06f
Kata: ai-tools-alerts#8nb4
Limits: wall clock 5 hours from the 2026-12-20T10:42Z dispatch; review shape one independent pass per artifact and one delta only after a behaviour-changing BLOCKER fix; three review rounds at most; completion check `scripts/test-gate.sh` green and the pull request merged with the no-reply author.

## Scorecards
Pass 1 [spec]: 6B/2S/1C/0R · fixed -/- · velocity = (—→9, escalation no)
spec passes: 1 · elapsed: 12 min (fresheyes, gpt-6.2-sol high, verdict FAILED)
Pass 1 [plan]: 6B/6S/0C/0R · fixed -/- · velocity = (—→12, escalation no)
plan passes: 1 · elapsed: 14 min (fresheyes, gpt-6.2-sol high, verdict FAILED, run 20261220-165513-5c6879)
Pass 1 [code:A+B]: 7B/4S/5C/0R · fixed -/- · velocity = (—→16, escalation no)
code passes: 1 · elapsed: 16 min (whole branch at 8717b5991c9cfed95ba108e2aac57e6f64a98b4b: fresheyes, gpt-6.2-sol high, verdict FAILED, run 20261220-172400-70cbca; a same-model pass beside it, 0B/2S/5C, its two S among the eleven)

Pass 2 [code:A+B]: 0B/7S/0C/0R · fixed 10/11 prior · velocity ↓ (16→7, escalation no)
code passes: 2 · elapsed: 30 min (the delta: b2da23f64de5934cf75148270e92a046e80fa55c since 8717b59, fresheyes, gpt-6.2-sol high, verdict FAILED, run 20261220-201423-c1652b; its seven findings are labelled major and none a blocker)

## Chunks
- [x] A: `aitools_alerts/catalog.py`: the catalog channel id, the pull of `catalog.json`, the stored catalog, the current entries
- [x] B: `check` and `run` report catalog-only matches; the hook's note; skills, README, design and changelog

## Notes
- Landing: the repository has no repoman marker at its root, so the brief's pull-request ending applies, not the repoman handoff the pasted dispatch rules describe for managed repositories.
- Prior work: ai-tools-alerts#q03f (the producer side and the format), ai-tools-alerts#0xq6 (package matching, `may apply`), the notes of ai-tools-alerts#m50q on this issue, design section 1 on ai-tools-alerts#9mx8. `kata search catalog` and `docs/design.md` "Catalog channel" read; no earlier reader of `catalog.json` exists in the repository.
- Spec review dispositions: 6 BLOCKER and 2 SUBSTANTIVE fixed in the spec, 1 SUBSTANTIVE (the snapshot commit's subject) rebutted; the list is at the end of the spec. Nothing with impact is left unfixed, so the rung stays medium.
- Plan review dispositions: 6 BLOCKER and 6 SUBSTANTIVE, all fixed, none rebutted; the list is at the end of the plan. Three BLOCKERs were plan text behind code that was already right. Nothing with impact is left unfixed, so the rung stays medium; the whole-branch review is the independent look at the fixes.
- A stray review: probing the review tool with `--help` started a detached review with that as its scope text; its process group was ended within a minute (TERM, by this session). No finding of it was read.
- Artifact edits: the spec's rewrite after its review and two manifest updates were made with a script's string replace, not the edit tool; each replacement was checked afterwards. This file was rewritten whole once, after the plan review.
- Size: about 450 lines of code and text and 700 of tests, over the 600-line guide. Kept as one pull request; see the plan's Size paragraph and the `decided:` comment on the issue.
- Code review dispositions: 7 BLOCKER fixed (6 changed behaviour or text a member's agent follows, 1 plan text), 3 SUBSTANTIVE fixed, 1 SUBSTANTIVE rebutted (two sessions starting together can both say the note); the list is in the spec. The fixes get the one delta pass, scoped from 8717b59 with the rebuttal carried.
- Delta dispositions: 6 fixed, 1 stated in the documents with no code change (the eviction floor governs over the rollback rule); the list is in the spec. No further pass: the rule is one review and one delta.
- Gate: the whole suite on the merged head 8717b59 passed (4515 tests, 36 minutes on a loaded machine) before the review fixes.
- After the merge of main (release 0.8.6) the spec, plan and changelog were corrected by script once more.
- Order: both chunks were built before the plan review returned, then changed by its findings; they are reviewed together by the whole-branch pass.
