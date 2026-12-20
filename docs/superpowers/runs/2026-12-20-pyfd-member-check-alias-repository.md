# Run: pyfd-member-check-alias-repository
Instruction: the member's half of ai-tools-alerts#92pz item 2, split out when the whole came to about 800 changed lines (the dispatch brief of ai-tools-alerts#92pz: "Split into separately landable issues first if the work passes about 600 changed lines"). Run as /do-it floored at medium; one independent whole-branch review; `scripts/test-gate.sh`; a pull request merged with the no-reply author; no rollout.
Stage: code-review:branch
Rung: medium (start-floor medium: constraint-lens, BR2 REV1 NOV1 INT1 FC1 = 6; the dispatch floors it at medium too)
Lens: "the poster publishes no level a member's check of the same release cannot read"; "the service runs with no human in the loop; nothing you build may wait for a person to act"; "Stay inside this issue. No rollout: if the change needs an install, a signing step or a release, add a comment on the release issue and stop there."
Spec: docs/superpowers/specs/2026-12-20-92pz-repository-entry-beside-cve-design.md (section A, D)   Plan: docs/superpowers/plans/2026-12-20-92pz-repository-entry-beside-cve.md (chunk A, D)
Agency project: —
Kata: ai-tools-alerts#pyfd
Limits: the wall clock of ai-tools-alerts#92pz's dispatch (5 hours from 2026-12-20T15:54Z); review shape one independent pass per artifact and one delta only after a behaviour-changing BLOCKER fix; completion check `scripts/test-gate.sh` green and the pull request merged with the no-reply author.
Last reviewed: spec adc5ffd4f44a9a500e89bcb5ca73e8ad5b3ae6ae
Last reviewed: plan 7e7bbbb57fab8b5eff97d7470fc738e944c708da

## Scorecards
Pass 1 [spec]: 0B/9S/1C/0R · fixed -/- · velocity = (—→10, escalation no)
spec passes: 1 (fresheyes, gpt-6.2-sol high, verdict FAILED)
Pass 1 [plan]: 7B/0S/0C/0R · fixed -/- · velocity = (—→7, escalation no)
plan passes: 1 (fresheyes, gpt-6.2-sol high, verdict FAILED)

## Chunks
- [ ] A: the member's check asks the vendor's repository for an alias beside a CVE first id
- [ ] D (the member's part): README, changelog, the module docstring

## Notes
- One spec and one plan serve this issue and ai-tools-alerts#92pz: they were written and reviewed for item 2 whole, before the split. Their review dispositions are at the end of each file.
- Landing: the repository has no repoman marker at its root, so the pull-request ending of the brief applies.
- Spec review: nine findings rated major, eight fixed in the spec and the code, one rebutted (the eight aliases a machine counts for a CVE are nx25's rule and hold today for an alias the database ties). Plan review: seven findings rated blocking, all fixed; the second half of the first (a member whose read of CISA's file fails) is today's `unread` for every CVE-first thread and is not the poster's to answer. Nothing with impact is left unfixed, so the rung stays medium.
- Skip-temptation: none.
- Departure from the pipeline, recorded: Step 3 names Agency for execution, and its tools were available. The code was built inline by this session, test first, while the spec and plan reviews ran, and Agency was not used. Stage 1 review is a fresh subagent and Stage 2 the independent model, as the rung requires.
