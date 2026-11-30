# Run: 19tb-member-check-reads-repository-advisories
Instruction: Read TASK-ai-tools-alerts#19tb.md in this worktree root, then run `kata show ai-tools-alerts#19tb` and follow the brief and the dispatch rules (run as /do-it, starting rung floored at medium).
Stage: done
Rung: medium (start-floor medium: constraint-lens, BR1 REV1 NOV1 INT1 FC1 = 5, no hard trigger; the dispatch brief also floors it at medium)
Lens: "Nothing you build may wait for a person to act"; "under the same host allow-list, bounds and parsing discipline"; "No rollout"; "Never print a secret value"; "No host, tailnet, VM or home-path names and no personal email in any commit, PR text or run record"
Last reviewed: spec afe8a8bdb760196a511e31bedf294dc1f11c1692
Last reviewed: plan afe8a8bdb760196a511e31bedf294dc1f11c1692
Spec: docs/superpowers/specs/2026-11-30-19tb-member-check-reads-repository-advisories-design.md   Plan: docs/superpowers/plans/2026-11-30-19tb-member-check-reads-repository-advisories.md
Agency project: — (the Agency tools are not offered to this session; the plan is executed directly)
Kata: ai-tools-alerts#19tb
Limits: wall clock 5 hours from the 2026-11-30T02:29Z dispatch; one independent pass per artifact and one delta only after a behaviour-changing BLOCKER fix; three review rounds at most (the brief); completion check `scripts/test-gate.sh` green and the pull request merged with the no-reply author.

## Scorecards
Pass 1 [spec]: 3B/0S/0C/0R · fixed -/- · velocity = (—→3, escalation no)
Pass 1 [plan]: 5B/0S/0C/0R · fixed -/- · velocity = (—→5, escalation no)
spec passes: 1 · plan passes: 1 (fresheyes on gpt-6.1-sol, high; watchdog REASON=- for both)
Pass 1 [code:repository-read]: 1B/1S/1C/0R · fixed -/- · velocity = (—→3, escalation no)   (fresheyes, whole branch `git diff origin/main...5863766`)
Pass 1 [code:repository-read, same-model]: 0B/4S/5C/0R
code passes: 1 (fresheyes on gpt-6.1-sol, high; watchdog REASON=-)
Last reviewed: code:repository-read 586376627db9cdb82b536c17f0b44ab9ae863710 (whole branch)

## Chunks
- [x] repository-read — the member's check asks the vendor's repository for a GHSA first id GitHub's database lacks; tests; README, wire text and changelog.

## Notes
- Gate: `scripts/test-gate.sh` in a clone holding this branch alone: exit 0 at 5863766 (4195 passed, 1 skipped) and at 480238b (4203 passed, 1 skipped). The commit after 480238b changes this record only. Pull request 84.
- Code review at 5863766. The independent whole-branch pass: one blocker (the plan's verification command named a test file that does not exist: a document, fixed, no behaviour), one substantive (the two "both orders" tests did not change the run's order, which goes by level: they now set the order by level and assert the order seen), one cosmetic (the changelog said nothing a repository says is stored; the result's version ranges are: reworded). The same-model pass: no blocker, four substantive, five cosmetic. Fixed: (S1) the second pass started with the same threads every run, so five whose repository read always fails took its five requests for good: it now takes turns by the hour, with a test; (S2) the order tests, as above; (S3) tests added for the CWE fields, a response of another shape, the timeout a repository request gets, and a state asked about as a lowering; (S4) the spec says the vendor's ranges are kept with the result and a test checks `fixed_stated` on such a thread; (C1) the default config's comment; (C2) a repository part of `.` or `..` in the scope file is not asked; (C3) `spec/wire.md` names no endpoint and is not touched; (C4) README wording. Not changed: (C5) with two repositories the first record ends the read; a GHSA id belongs to one repository. Nothing rebutted. The rung stays medium.
- Not seen by an independent pass: `git diff 5863766..HEAD`, which is those fixes. One changes behaviour (S1, the order of the second pass); it answers a substantive finding of the same-model pass, and the rule gives a further pass only after a blocker's fix that changes behaviour.
- Size: about 1,600 added lines, of which about 600 are the fixture (twelve JSON responses), 500 tests, 250 spec, plan and this record, 200 code. One deliverable, not split.
- Skip-temptation: none acted on. The Agency tools are not offered to this session, so the plan was executed directly, as the run before this one did.
- The spec and plan reviews were launched together on afe8a8b; each artifact had its one pass. Eight findings, six distinct, all blockers, all fixed, none rebutted; dispositions are in the spec. Two changed the design: repository reads are a second pass with their own five requests, so none of today's requests is displaced, and nothing a repository answers is put in the run's shared memo or stored, so an alias beside a CVE first id is judged as before. The rung stays medium: nothing is left standing and no hard trigger is in the diff.
- The counts in the spec were corrected, and the code and one test helper edited, with scripted replacements, each guarded by an assertion that the old text was there once. The plan and this record were edited with the Write and Edit tools.
- Replay of `verify.run` over the public feed of 2026-11-30 with a fetch that answers only from responses saved that day (not committed): the twelve GHSA-first threads the database lacks are read in three runs, five repository requests at most in each; seven confirmed at high, five `unknown`, `reading` with the source at notice.
- GitHub's limit of 60 requests an hour for one address was reached while the evidence was read; four of the nine database advisories of the issue's first group were read after it reset (see the issue comment).
- This repository has no `.repoman-managed` marker: the ending is a pull request this session merges (the brief's Landing section), not a repoman handoff.
- Prior-work search: `kata search "repository advisory member check"` (19tb itself; fv4g, 3qyq, xm9j, h29n are the closed or parent designs, read), `kata search "floor unenrolled thread high for good"` (no hit), `kata search "upstream severity wording"` (no open issue). The capability search the global rules ask for before building a tool was not run: it lives in a private repository this seat may not read, and this run adds no tool or script.
- Live evidence, read on 2026-11-30 without credentials: `api.github.com/advisories/GHSA-4fc4-wcmh-4g86` answers 404; `api.github.com/repos/modelcontextprotocol/inspector/security-advisories/GHSA-4fc4-wcmh-4g86` answers 200 with 12 KB of JSON. The eleven GHSA-first threads' repository advisories all answer 200 (5 to 24 KB each).
