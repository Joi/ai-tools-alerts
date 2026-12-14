# Run: 36r3-channel-authority
Instruction: ai-tools-alerts#36r3: a high Cursor advisory (GHSA-9c7f-cw7v-hw39) is skipped as "no authoritative source"; check every channel product's authority against where its vendor publishes.
Stage: code-review:chunk1 (fixes)
Rung: medium (start-floor medium: BR=2 REV=1 NOV=1 INT=2 FC=1 total=7, hard trigger none, lens none)
Spec: docs/superpowers/specs/2026-12-14-36r3-channel-authority-design.md   Plan: docs/superpowers/plans/2026-12-14-36r3-channel-authority.md
Kata: ai-tools-alerts#36r3 (follow-up ai-tools-alerts#m50q)
Last reviewed: spec, plan, code: 23bf2f3de73b2479e20d371428afe9b46a8abaae (one independent whole-branch pass)

## Scorecards
Pass 1 [code:chunk1, independent]: 8B/0S/3C/0R · fixed -/- · velocity = (—→11, escalation no)  (the reviewer called all eight "major" and "blocking"; counted as BLOCKER)
Pass 1 [code:chunk1, Stage 1]: 0B/2S/3C/0R · fixed -/- · velocity = (—→5, escalation no)

## Chunks
- [ ] scope, primary list, ruleset 4, poster rule, tests, changelog

## Notes
- The cause could not be stated without reading the advisory, the collector record and the rules, so the change was drafted during the investigation and the spec and plan were written to describe it. The spec, the plan and the code were then reviewed together in one whole-branch pass. Was tempted to skip the plan because the diff is small; wrote it anyway.
- The independent pass's first finding reversed a design decision: a scope change at ruleset version 3 fails the trust-root test, and a re-signed version-3 pin would put every older CLI out of date. The ruleset is version 4 instead; the spec's alternatives record why.
