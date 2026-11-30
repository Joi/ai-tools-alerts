# Run: 19tb-member-check-reads-repository-advisories
Instruction: Read TASK-ai-tools-alerts#19tb.md in this worktree root, then run `kata show ai-tools-alerts#19tb` and follow the brief and the dispatch rules (run as /do-it, starting rung floored at medium).
Stage: spec-review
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

## Chunks
- [ ] repository-read — the member's check asks the vendor's repository for a GHSA first id GitHub's database lacks; tests; README, wire text and changelog.

## Notes
- The spec and plan reviews were launched together on afe8a8b; each artifact had its one pass. Eight findings, six distinct, all blockers, all fixed, none rebutted; dispositions are in the spec. Two changed the design: repository reads are a second pass with their own five requests, so none of today's requests is displaced, and nothing a repository answers is put in the run's shared memo or stored, so an alias beside a CVE first id is judged as before. The rung stays medium: nothing is left standing and no hard trigger is in the diff.
- The counts in the spec were corrected, and the code and one test helper edited, with scripted replacements, each guarded by an assertion that the old text was there once. The plan and this record were edited with the Write and Edit tools.
- Replay of `verify.run` over the public feed of 2026-11-30 with a fetch that answers only from responses saved that day (not committed): the twelve GHSA-first threads the database lacks are read in three runs, five repository requests at most in each; seven confirmed at high, five `unknown`, `reading` with the source at notice.
- GitHub's limit of 60 requests an hour for one address was reached while the evidence was read; four of the nine database advisories of the issue's first group were read after it reset (see the issue comment).
- This repository has no `.repoman-managed` marker: the ending is a pull request this session merges (the brief's Landing section), not a repoman handoff.
- Prior-work search: `kata search "repository advisory member check"` (19tb itself; fv4g, 3qyq, xm9j, h29n are the closed or parent designs, read), `kata search "floor unenrolled thread high for good"` (no hit), `kata search "upstream severity wording"` (no open issue). The capability search the global rules ask for before building a tool was not run: it lives in a private repository this seat may not read, and this run adds no tool or script.
- Live evidence, read on 2026-11-30 without credentials: `api.github.com/advisories/GHSA-4fc4-wcmh-4g86` answers 404; `api.github.com/repos/modelcontextprotocol/inspector/security-advisories/GHSA-4fc4-wcmh-4g86` answers 200 with 12 KB of JSON. The eleven GHSA-first threads' repository advisories all answer 200 (5 to 24 KB each).
