# Run: 36r3-channel-authority
Instruction: ai-tools-alerts#36r3: a high Cursor advisory (GHSA-9c7f-cw7v-hw39) is skipped as "no authoritative source"; check every channel product's authority against where its vendor publishes.
Stage: verifying
Rung: medium, climbed to heavy (start-floor medium: BR=2 REV=1 NOV=1 INT=2 FC=1 total=7, hard trigger none, lens none; climbed because the independent pass left BLOCKER findings whose fixes changed behaviour, which earned the one delta pass)
Spec: docs/superpowers/specs/2026-12-14-36r3-channel-authority-design.md   Plan: docs/superpowers/plans/2026-12-14-36r3-channel-authority.md
Kata: ai-tools-alerts#36r3 (follow-up ai-tools-alerts#m50q)
Last reviewed: spec, plan, code: whole branch at 23bf2f3de73b2479e20d371428afe9b46a8abaae; delta 23bf2f3..d2e717fa36332736b2166660239f61f7826ca58d. The delta's fixes (6c8b3a0) had no further pass, per the review cycle.

## Scorecards
Pass 1 [code:chunk1, independent]: 8B/0S/3C/0R · fixed -/- · velocity = (—→11, escalation no)  (the reviewer called all eight "major" and "blocking"; counted as BLOCKER)
Pass 1 [code:chunk1, Stage 1]: 0B/2S/3C/0R · fixed -/- · velocity = (—→5, escalation no)
Pass 2 [code:chunk1, independent delta]: 5B/0S/1C/0R · fixed 9/10 prior (one rebuttal partly overturned) · velocity ↓ (11→6, escalation no)

## Chunks
- [x] scope, primary list, ruleset 4, poster rule, tests, changelog (squashed and rebased on origin/main as one commit)

## Notes
- The cause could not be stated without reading the advisory, the collector record and the rules, so the change was drafted during the investigation and the spec and plan were written to describe it. The spec, the plan and the code were then reviewed together in one whole-branch pass. Was tempted to skip the plan because the diff is small; wrote it anyway.
- The independent pass's first finding reversed a design decision: a scope change at ruleset version 3 fails the trust-root test, and a re-signed version-3 pin would put every older CLI out of date. The ruleset is version 4 instead; the spec's alternatives record why.
- The gate at 23bf2f3 failed tests/test_trust_root.py, confirming that finding, and one case of tests/poster/test_health.py's alert-command timing, which another suite running at the same time slowed.
