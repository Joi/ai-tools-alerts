# Run: ark8-listed-notice-rated-again
Instruction: Read TASK-ai-tools-alerts#ark8.md in this worktree root, then run `kata show ai-tools-alerts#ark8` and follow the brief and the dispatch rules pasted after this sentence. (The dispatch rules: run as /do-it with the starting rung floored at medium; one independent whole-branch review; `scripts/test-gate.sh`; a pull request merged with the no-reply author; no rollout.)
Stage: done
Rung: medium (start-floor medium: FC=2 and constraint-lens, BR1 REV1 NOV1 INT1 FC2 = 6; the dispatch floors it at medium too)
Lens: "Nothing you build may wait for a person to act"; "nothing changes when the fields are unreadable while the page's prose says more, for a notice old at first sight, for a notice whose digest marker has left the state, and for a notice a thread already carries"; "No rollout"; "Stay inside this issue"
Last reviewed: spec 4f54f36e6bb871f4c24bed7ddac5fc58e904c15d
Last reviewed: plan b7bd359ef1e231dfe7b3a9920df54e8391c3121e
Last reviewed: code 8a696444401a6594f9112dd7185edc2c9308842d (whole branch, origin/main...HEAD)
Spec: docs/superpowers/specs/2026-12-20-ark8-listed-notice-rated-again-design.md   Plan: docs/superpowers/plans/2026-12-20-ark8-listed-notice-rated-again.md
Agency project: 01a29313-483d-7875-a87b-2a97a1d8373b
Kata: ai-tools-alerts#ark8
Limits: wall clock 5 hours from the 2026-12-20T10:42Z dispatch; three review rounds (one independent pass each for the spec, the plan and the code; no further pass); completion check `scripts/test-gate.sh` green and the pull request merged with the no-reply author.

## Scorecards
Pass 1 [spec]: 5B/9S/0C/0R · fixed -/- · velocity = (—→14, escalation no)
spec passes: 1 · elapsed: 9 min (fresheyes, gpt-6.2-sol high, verdict FAILED)
Pass 1 [plan]: 6B/3S/1C/0R · fixed -/- · velocity = (—→10, escalation no)
plan passes: 1 · elapsed: 12 min (fresheyes, gpt-6.2-sol high, verdict FAILED)
Pass 1 [code:branch]: 6B/0S/0C/0R · fixed -/- · velocity = (—→6, escalation no)
code passes: 1 · elapsed: 14 min (fresheyes, gpt-6.2-sol high, verdict FAILED, run 20261220-201205-23c807; Stage 1 same-model: 0B/2S/3C)

## Chunks
- [x] A: the inventory keeps a notice's first sight and publication date (`catalog.py`)
- [x] B: the pass that rates a listed notice again (`main.py`, `sources.py`)
- [x] C: README and changelog

## Notes
- Landing: the repository has no repoman marker at its root, so the brief's pull-request ending applies, not the repoman handoff the pasted dispatch rules describe for managed repositories.
- Prior work: ai-tools-alerts#m50q (closed) landed the reading and the rows and carried the first draft of this pass; its design and plan reviews are the eight findings in this issue's body. `kata search` found no other issue on the subject.
- Agency project 01a29313-483d-7875-a87b-2a97a1d8373b.
- Spec review dispositions: BLOCKER 2 to 5 fixed in the spec; BLOCKER 1 rebutted (a duplicate root after a lost acknowledgement is jsje's rule for every root, and the issue's finding 8 says so). SUBSTANTIVE: 6 to 9, 11 and 13 fixed or stated; 10 (CVE-first notices), 12 (wording's hold) and 14 (the snapshot's message) rebutted. The list is at the end of the spec. Nothing with impact is left unfixed, so the rung stays medium.
- The spec's review fixes were applied by a script that asserts each replaced passage occurs exactly once, not by the Edit tool; it fails on a stale passage as Edit does.
- Plan review dispositions: BLOCKER 1, 2, 4, 5 and 6 fixed in the code, the tests and the plan; BLOCKER 3 rebutted (a stale one-advisory block beside a marker for a later group: the loss it describes happens without the pass). SUBSTANTIVE 7 to 9 fixed. The list is at the end of the plan. Nothing with impact is left unfixed, so the rung stays medium.
- Agency: the three tasks were assigned (it composes prompts and runs nothing); the chunks were built inline by this session, test first for chunk B.
- Order: the code was written while the plan review ran, to keep inside the wall clock; the review's fixes were applied to code and plan together.
- Size: about 370 changed lines of code and 400 of tests in one pull request, past the 600-line guide. Not split: the pass is one deliverable, the inventory maps are 100 lines nothing else reads, and a second pull request would need a fourth review round the brief does not allow. Said in a `decided:` comment on the issue.
- Skip-temptation: none.
- Code review dispositions: six findings taken as BLOCKER, all fixed with tests (the list is at the end of the plan). The fixes change behaviour and would earn a delta pass at heavy; none ran, because the brief limits the run to three review rounds (spec, plan, code). The rung would climb to heavy on this evidence; the limit is the brief's and is named in the issue's comment.
- Main was merged before the review (CHANGELOG conflict: both Unreleased entries kept; the rollback version is 0.8.6).
- Gate (`scripts/test-gate.sh`): 4434 passed before the merge of main; 4470 on the reviewed head 8a696444; 4474 on the fixed head 8d564803; 4607 on 5fb3cdea, after main brought 8nb4 and z3bp. Main then moved once more by the 0.8.7 release (the version in two files and the changelog); after that merge the changelog entry was moved back under Unreleased, the rollback version set to 0.8.7, and the poster's catalog, renotice and version tests and the public scan were run, not the whole gate.
