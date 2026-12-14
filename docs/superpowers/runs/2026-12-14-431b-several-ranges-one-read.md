# Run: 431b-several-ranges-one-read
Instruction: start at medium. Task: ai-tools-alerts#431b — feed reply for GHSA-pw3x-g8v8-fvj2 states one affected range with the other range's fix; fix the compose path so a several-range advisory yields a reply the member's verify check confirms and 2026.11.2 still matches; correct the standing thread via the next scheduled run; list every narrowing_refused thread. Not repoman-managed: PR, merge own PR after gate + independent review (FRESHEYES_GPT_MODEL=gpt-6.3-astra).
Stage: plan-review
Rung: medium (start-floor medium: constraint-lens; evaluator BR=1 REV=2 NOV=1 INT=2 FC=1 total=7; brief also floors at medium)
Lens: "a several-range advisory yields a reply the member's verify check confirms and 2026.11.2 still matches"
Spec: docs/superpowers/specs/2026-12-14-431b-several-ranges-one-read-design.md   Plan: docs/superpowers/plans/2026-12-14-431b-several-ranges-one-read.md
Agency project: —
Kata: ai-tools-alerts#431b
Last reviewed: spec b897368ec3af83c9382691e87208a5c559470622 (pass 1); spec+plan db557ec8f9af4f555cc85b6284bc876624d936f0 (plan pass 1)
Pre-handoff review: —

## Scorecards
Pass 1 [spec]: 0B/10S/2C/0R · fixed -/- · velocity = (—→12, escalation no)   (fresheyes gpt-6.3-astra high, run 20261214-153056-6a0f1f, verdict FAILED)
  Disposition: spec redesigned (c.fixed unchanged; only publication changes). Fixed: S1 actions/publishable (actions: [] in patch), S2 groups (plain branch only), S4 critical cap (critical keeps today's publication), S5 floor (c.fixed unchanged), S6 fallback/`*` (no hull → today's statement; `*` defined), S7 acceptance (sequence test + refusal first + signed feed in rollout), S8 named expectations, S9 rollback note, C2 parse-distinct. S3 (old fix beside new range on a no-fix read): rebutted for this issue — the feed's "never lowers a fix" rule, not this advisory's shape; filed as follow-up. S10 (snapshot commit message vague): rebutted — the snapshot is a dangling review artifact, never on the branch. C1 (schema allows several entries): accepted, wording corrected.
  passes: 1 · elapsed: ~20 min

## Chunks
- [ ] evidence: covering range, no single fix
- [ ] reply: range and fix from one read; reply wording

## Notes
- Review model: DO_IT_REVIEW_GPT_MODEL=gpt-6.3-astra (brief: the repo decides what a security alert tells members).
