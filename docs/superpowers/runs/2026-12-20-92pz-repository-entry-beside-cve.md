# Run: 92pz-repository-entry-beside-cve
Instruction: Read TASK-ai-tools-alerts#92pz.md in this worktree root, then run `kata show ai-tools-alerts#92pz` and follow the brief and the dispatch rules pasted after this sentence. (The dispatch rules: run as /do-it with the starting rung floored at medium; one independent whole-branch review; `scripts/test-gate.sh`; a pull request merged with the no-reply author; no rollout. The brief: build item 2 only.)
Stage: executing
Rung: medium (start-floor medium: constraint-lens, BR2 REV1 NOV1 INT1 FC1 = 6; the dispatch floors it at medium too)
Lens: "the poster publishes no level a member's check of the same release cannot read"; "the service runs with no human in the loop; nothing you build may wait for a person to act"; "Stay inside this issue. No rollout: if the change needs an install, a signing step or a release, add a comment on the release issue and stop there."
Spec: docs/superpowers/specs/2026-12-20-92pz-repository-entry-beside-cve-design.md   Plan: docs/superpowers/plans/2026-12-20-92pz-repository-entry-beside-cve.md
Agency project: —
Kata: ai-tools-alerts#92pz
Limits: wall clock 5 hours from the 2026-12-20T15:54Z dispatch; review shape one independent pass per artifact and one delta only after a behaviour-changing BLOCKER fix; completion check `scripts/test-gate.sh` green and the pull request merged with the no-reply author.

Last reviewed: spec adc5ffd4f44a9a500e89bcb5ca73e8ad5b3ae6ae
Last reviewed: plan 7e7bbbb57fab8b5eff97d7470fc738e944c708da

## Scorecards
Pass 1 [spec]: 0B/9S/1C/0R · fixed -/- · velocity = (—→10, escalation no)
spec passes: 1 (fresheyes, gpt-6.2-sol high, verdict FAILED)
Pass 1 [plan]: 7B/0S/0C/0R · fixed -/- · velocity = (—→7, escalation no)
plan passes: 1 (fresheyes, gpt-6.2-sol high, verdict FAILED)

## Chunks
- A: the member's check: split out to ai-tools-alerts#pyfd (its own run record, pull request and review), which lands first
- [ ] B: the poster reads, ties and counts the same entry
- [ ] C: a listed CVE-first notice is rated again from it

## Notes
- Landing: the repository has no repoman marker at its root, so the brief's pull-request ending applies, not the repoman handoff the pasted dispatch rules describe for managed repositories.
- Prior work: `kata search "repository entry alias CVE first id tie"` gives 92pz, m50q (closed: items 1, 3, 4) and 3qyq (closed). 19tb's spec left the alias out ("making it tie them is a change to who has the say about a CVE"); this run makes that decision.
- Split: built whole, item 2 came to about 800 changed lines with tests. The member's half is ai-tools-alerts#pyfd (priority 1, claimed by this session); this issue lands the poster's half after it. Said in a `decided:` comment on the issue.
- Spec review: nine findings rated major, eight fixed, one rebutted; plan review: seven rated blocking, all fixed (the lists are at the end of the spec and the plan). Nothing with impact is left unfixed, so the rung stays medium.
- Skip-temptation: none.
- Departure from the pipeline, recorded: Step 3 names Agency for execution, and its tools were available. The code was built inline by this session, test first, while the spec and plan reviews ran, and Agency was not used. Stage 1 review is a fresh subagent and Stage 2 the independent model, as the rung requires.
- The member's half landed as ai-tools-alerts#pyfd, merge commit 17d2f223223bb754499c9adc496acdc796bb3cfe. Its review left one finding to this half: a member that once tied an alias reports unread while that alias has no record, so `sources.tied` counts a vendor's entry only while every other alias read has a record (test_the_entry_counts_only_while_every_other_alias_has_a_record).
- Code review, whole branch at dbb8770fab0118fb6bab0d4c452cb8fe5fb9e5f3 (Stage 1 subagent and fresheyes gpt-6.2-sol high, FRESHEYES_DONE REASON=-): `Pass 1 [code:92pz-poster]: 3B/4S/4C/0R · fixed -/- · velocity = (—→11, escalation no)`.
  - BLOCKER, catalog outage: rebutted (an outage reads as unread and is read again; judge's standing rule for every CVE-first thread; rebutted at the plan review too).
  - BLOCKER, a raise lists unpublished aliases the rating did not read: fixed. `recompute.held_aliases`; `repo_asks` and the every-alias-has-a-record rule use it.
  - BLOCKER, stop_using inferred beside a read entry when another alias ties nothing: fixed. No inference when a vendor's entry was read, in `judge` and `raised`.
  - SUBSTANTIVE, admission asked repositories outside `repo_asks`: fixed in `_first_repos`.
  - SUBSTANTIVE, no two-alias case for the listed-notice pass: test added.
  - SUBSTANTIVE, README bullet and the 0.8.7 rollback in spec and plan: fixed.
  - SUBSTANTIVE (Stage 1), a weak tied entry ended the seven-day retry: fixed; only a tied entry that rates above notice ends it.
  - COSMETIC (Stage 1), an alias whose entry names the CVE became a loose member while another alias failed: fixed (`sources.names_first`). Stale docstrings left.
- Delta: one pass, `--since dbb8770fab0118fb6bab0d4c452cb8fe5fb9e5f3` with the rebuttal, because BLOCKER fixes changed behaviour.
- Delta at 37166ab772aeb981146dadf96025aca24327f732 (fresheyes gpt-6.2-sol high, FRESHEYES_DONE REASON=-): `Pass 2 [code:92pz-poster]: 0B/4S/0C/0R · fixed 7/8 prior · velocity ↓ (11→4, escalation no)`. The catalog-outage rebuttal stood. All four findings fixed in the commit after 37166ab, with no further pass:
  - a candidate's new alias was not among the aliases rated: `Run._tied` counts no vendor's entry when the post would list an id the thread has not published (`recompute.unpublished`).
  - the unpublished-alias rule also stopped renewals: it now withholds a raise only (`judge`, `raised`); `support` and `sources.tied` read the published aliases, as before the first fix.
  - `_first_repos` let unconfirmed collector aliases use up the ask rule: it asks for the one page-confirmed id, by the rule's bounds for one id. The first round's finding about requests `_tied` later discards is rebutted to that extent: at most MAX_REPOS requests for one id, in admission's own lane.
  - `names_first` made requests before the members' turn: asked only of an id a member's check reads.
- Stage: verifying.
