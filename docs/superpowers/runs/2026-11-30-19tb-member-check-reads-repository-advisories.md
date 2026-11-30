# Run: 19tb-member-check-reads-repository-advisories
Instruction: Read TASK-ai-tools-alerts#19tb.md in this worktree root, then run `kata show ai-tools-alerts#19tb` and follow the brief and the dispatch rules (run as /do-it, starting rung floored at medium).
Stage: spec
Rung: medium (the dispatch brief floors it at medium; the evaluator's line is added below when it returns)
Spec: docs/superpowers/specs/2026-11-30-19tb-member-check-reads-repository-advisories-design.md   Plan: docs/superpowers/plans/2026-11-30-19tb-member-check-reads-repository-advisories.md
Agency project: — (the Agency tools are not offered to this session; the plan is executed directly)
Kata: ai-tools-alerts#19tb
Limits: wall clock 5 hours from the 2026-11-30T02:29Z dispatch; one independent pass per artifact and one delta only after a behaviour-changing BLOCKER fix; three review rounds at most (the brief); completion check `scripts/test-gate.sh` green and the pull request merged with the no-reply author.

## Scorecards

## Chunks
- [ ] repository-read — the member's check asks the vendor's repository for a GHSA first id GitHub's database lacks; tests; README, wire text and changelog.

## Notes
- This repository has no `.repoman-managed` marker: the ending is a pull request this session merges (the brief's Landing section), not a repoman handoff.
- Prior-work search: `kata search "repository advisory member check"` (19tb itself; fv4g, 3qyq, xm9j, h29n are the closed or parent designs, read), `kata search "floor unenrolled thread high for good"` (no hit), `kata search "upstream severity wording"` (no open issue). The capability search the global rules ask for before building a tool was not run: it lives in a private repository this seat may not read, and this run adds no tool or script.
- Live evidence, read on 2026-11-30 without credentials: `api.github.com/advisories/GHSA-4fc4-wcmh-4g86` answers 404; `api.github.com/repos/modelcontextprotocol/inspector/security-advisories/GHSA-4fc4-wcmh-4g86` answers 200 with 12 KB of JSON. The eleven GHSA-first threads' repository advisories all answer 200 (5 to 24 KB each).
