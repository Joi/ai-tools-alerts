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
- [x] A: the member's check asks the vendor's repository for an alias beside a CVE first id
- [x] D (the member's part): README, changelog, the module docstring

## Notes
- One spec and one plan serve this issue and ai-tools-alerts#92pz: they were written and reviewed for item 2 whole, before the split. Their review dispositions are at the end of each file.
- Landing: the repository has no repoman marker at its root, so the pull-request ending of the brief applies.
- Spec review: nine findings rated major, eight fixed in the spec and the code, one rebutted (the eight aliases a machine counts for a CVE are nx25's rule and hold today for an alias the database ties). Plan review: seven findings rated blocking, all fixed; the second half of the first (a member whose read of CISA's file fails) is today's `unread` for every CVE-first thread and is not the poster's to answer. Nothing with impact is left unfixed, so the rung stays medium.
- Skip-temptation: none.
- Departure from the pipeline, recorded: Step 3 names Agency for execution, and its tools were available. The code was built inline by this session, test first, while the spec and plan reviews ran, and Agency was not used. Stage 1 review is a fresh subagent and Stage 2 the independent model, as the rung requires.
- Code review, whole branch at 86f97b03b42b44ad78b4c4acb29b1647c40fac6b (Stage 1 subagent and fresheyes gpt-6.2-sol high, FRESHEYES_DONE REASON=-): `Pass 1 [code:pyfd-member]: 2B/4S/3C/0R · fixed -/- · velocity = (—→9, escalation no)`.
  - BLOCKER, turn order starves a thread when the waiting list changes: fixed. The order is a hash of the hour and the thread's key; test_a_thread_comes_first_whichever_threads_wait_beside_it.
  - BLOCKER, a once-tied alias with no record keeps the read incomplete beside another alias's supporting entry: rebutted here as nx25's standing rule, and carried to ai-tools-alerts#92pz, where the poster must not raise in that case.
  - SUBSTANTIVE, more than 50 CVE ids refused a GHSA-first reading: fixed (`_repo_names` dedupes and returns none past MAX_NAMES).
  - SUBSTANTIVE, the deadline marked an already answered (id, repository) open: fixed (`vendor(ask=False)` uses the run's answer).
  - SUBSTANTIVE, a contradiction becomes unread while the repository is silent: rebutted as intended, pinned by a test, stated in the changelog.
  - SUBSTANTIVE, commit message of aaf8618: the fix commit and the pull request state the scheduling change and the retry.
  - COSMETIC: changelog wording of the old rotation corrected; the other two left.
- Delta: one pass, `--since 86f97b03b42b44ad78b4c4acb29b1647c40fac6b` with the rebuttals above, because a BLOCKER fix changed behaviour.
- Delta at 61e0114937524a682abf96f96ab1e1491c7786e1 (fresheyes gpt-6.2-sol high, FRESHEYES_DONE REASON=-): `Pass 2 [code:pyfd-member]: 0B/2S/0C/0R · fixed 4/6 prior · velocity ↓ (9→2, escalation no)`. No standing rebuttal overturned. Both findings fixed in the commit after 61e0114, with no further pass:
  - the hourly hash order could be ground by a signer: the order is drawn from the run's time to the second, which a signer does not know. Equal chance each run, no promised run; said so in the code.
  - a GHSA-first thread dropped an answer the run already had once the seconds were over: `vendor(t, None, not late)`; test_a_ghsa_first_thread_reads_an_answer_the_run_has_after_its_seconds_are_over.
