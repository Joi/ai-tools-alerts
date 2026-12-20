# Run: m50q-vendor-advisory-level
Instruction: Read TASK-ai-tools-alerts#m50q.md in this worktree root, then run `kata show ai-tools-alerts#m50q` and follow the brief and the dispatch rules pasted after this sentence. (The dispatch rules: run as /do-it with the starting rung floored at medium; one independent whole-branch review; `scripts/test-gate.sh`; a pull request merged with the no-reply author; no rollout.)
Stage: executing
Rung: medium (start-floor medium: constraint-lens, BR2 REV2 NOV1 INT2 FC1 = 8; the dispatch floors it at medium too)
Lens: "Nothing you build may wait for a person to act."; "Stay inside this issue."; "No rollout. If the change needs an install, a signing step or a release, add a comment on the release issue and stop there."
Spec: docs/superpowers/specs/2026-12-20-m50q-vendor-advisory-level-design.md   Plan: docs/superpowers/plans/2026-12-20-m50q-vendor-advisory-level.md
Agency project: —
Kata: ai-tools-alerts#m50q
Limits: wall clock 5 hours from the 2026-12-20T09:15Z dispatch; review shape one independent pass per artifact and one delta only after a behaviour-changing BLOCKER fix; completion check `scripts/test-gate.sh` green and the pull request merged with the no-reply author.
Last reviewed: spec 8bf6f77f55c2713e631c5da88f3f78f645cb915a
Last reviewed: plan 9705a6d50a26a387181b384f65fc468d60b6f685

## Scorecards
Pass 1 [spec]: 11B/3S/0C/0R · fixed -/- · velocity = (—→14, escalation no)
spec passes: 1 · elapsed: 9 min (fresheyes, gpt-6.2-sol high, verdict FAILED)
Pass 1 [plan]: 11B/3S/0C/0R · fixed -/- · velocity = (—→14, escalation no)
plan passes: 1 · elapsed: 11 min (fresheyes, gpt-6.2-sol high, verdict FAILED)

## Chunks
- [ ] A: the poster reads the vendor's repository advisory where the database answers 404
- [ ] B: ruleset version 5 (CWE-88, CWE-347, CWE-426, CWE-494 in the channel rows)
- C: a catalogued notice is rated again and raised to a channel root — split out to ai-tools-alerts#ark8 before it was built

## Notes
- Landing: the repository has no repoman marker at its root, so the brief's pull-request ending applies, not the repoman handoff the pasted dispatch rules describe for managed repositories.
- Prior work: ai-tools-alerts#92pz (open) asks for chunk A and for one more decision (a repository reading tying an alias to a CVE first id). Chunk A is built here; that decision stays on 92pz.
- Agency: no agency tools are offered to this session (a tool search found none), so the chunks are built inline, test first, by this session. Stage 1 review is still a fresh subagent.
- Spec review dispositions: 9 of 11 BLOCKER findings fixed in the spec (1-7, 10, 11); 2 rebutted (8: a duplicate root after a lost acknowledgement with no mirror for 72 hours is jsje's decided rule for every root and this change adds no send path; 9: a notice that a fix group puts under another first id keeps its own catalog key, which a catalog reader must resolve by aliases, noted on 8nb4). SUBSTANTIVE: 2 fixed (12, 13), 1 rebutted (14: the snapshot commit is never pushed). The list is at the end of the spec. No finding with impact is left unfixed inside this issue's scope, so the rung stays medium.
- Found while fixing: the age rule (0dvh) keeps the live Cursor notice a notice, since it was 11 days old at first sight. Not exempted; decided in a kata comment.
- Plan review dispositions: BLOCKER 1 to 4 fixed in the plan and the code; BLOCKER 5 to 11 and SUBSTANTIVE 12 and 14 are all in chunk C, which is split out to ai-tools-alerts#ark8 with each finding in its body; SUBSTANTIVE 13 fixed. The list is at the end of the plan. Nothing with impact is left unfixed in what this branch lands, so the rung stays medium.
- Split: two reviews found 18 defects in chunk C and A and B alone reached the 600-line guide, so C is its own issue (the brief: split into separately landable issues if the work passes about 600 changed lines). This narrows what m50q lands against the coordinator's item 3; said in a `notice:` comment on the issue.
- Skip-temptation: none.
