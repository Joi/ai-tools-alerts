# Run: 431b-several-ranges-one-read
Instruction: start at medium. Task: ai-tools-alerts#431b — feed reply for GHSA-pw3x-g8v8-fvj2 states one affected range with the other range's fix; fix the compose path so a several-range advisory yields a reply the member's verify check confirms and 2026.11.2 still matches; correct the standing thread via the next scheduled run; list every narrowing_refused thread. Not repoman-managed: PR, merge own PR after gate + independent review (FRESHEYES_GPT_MODEL=gpt-6.3-astra).
Stage: verifying
Rung: medium (start-floor medium: constraint-lens; evaluator BR=1 REV=2 NOV=1 INT=2 FC=1 total=7; brief also floors at medium). No escalation: no pass left a BLOCKER, and every SUBSTANTIVE finding was fixed or rebutted.
Lens: "a several-range advisory yields a reply the member's verify check confirms and 2026.11.2 still matches"
Spec: docs/superpowers/specs/2026-12-14-431b-several-ranges-one-read-design.md   Plan: docs/superpowers/plans/2026-12-14-431b-several-ranges-one-read.md
Agency project: 01a27382-9ef6-76ca-98d1-4021a352bcc7 (two tasks, both evaluated)
Kata: ai-tools-alerts#431b
Last reviewed: spec b897368ec3af83c9382691e87208a5c559470622 (pass 1); spec+plan db557ec8f9af4f555cc85b6284bc876624d936f0 (plan pass 1); code c512fef63ca318d9bcb4c39681ec1a73cb445f54 (whole branch, git diff origin/main...HEAD)
Pre-handoff review: not a repoman repo; the whole-branch review above is the one independent review.

## Scorecards
Pass 1 [spec]: 0B/10S/2C/0R · fixed -/- · velocity = (—→12, escalation no)   (fresheyes gpt-6.3-astra high, run 20261214-153056-6a0f1f, verdict FAILED)
  Disposition: spec redesigned (c.fixed unchanged; only publication changes). Fixed: S1 actions/publishable (actions: [] in patch), S2 groups (plain branch only), S4 critical cap, S5 floor (c.fixed unchanged), S6 fallback/`*`, S7 acceptance (sequence test, refusal first, signed feed in rollout), S8 named expectations, S9 rollback note, C2 parse-distinct. S3 (old fix beside new range on a no-fix read): rebutted for this issue, follow-up. S10 (snapshot commit message): rebutted, the snapshot is a dangling review artifact. C1: wording corrected.
  passes: 1 · elapsed: ~20 min
Pass 1 [plan]: 1B/13S/0C/0R · fixed -/- · velocity = (—→14, escalation no)   (fresheyes gpt-6.3-astra high, run 20261214-153849-ce562b, verdict FAILED)
  Disposition: all fixed in the plan and spec amendments: B1 rollback reinstalls the executable only; S deferred-candidate validator, test 410, _merged carries the flag, new groups (_fix_group), held-group partial read, btqg lookup (stated as accepted), root_fixed/level (one rule via fix_unexpressed), Japanese, bare_high setup, fresh snapshots, explicit verify.narrowing True, shared-fix stale range (one-read rule), rollout survey.
  passes: 1 · elapsed: ~15 min
Pass 1 [code:whole-branch]: 0B/8S/2C/0R · fixed -/- · velocity = (—→10, escalation no)   (fresheyes gpt-6.3-astra high, run 20261214-163840-a10343, verdict FAILED) ∥ Stage 1 general-purpose: 0B/4S/2C
  Disposition (fresheyes): fixed — S5 hull order and validation, S3 Do line when a root had no action (English), S4 standing critical keeps its fix (_per_range_ok), S7 repeat run asserts admission and read, S8/S9 plan text, C1 docstring, C2 run record. Rebutted — S1 joined thread before the correcting read (the live thread is not joined; joined threads publish as before; follow-up), S2 group with several ranges sharing one fix (group widening rule predates this; follow-up), S6 replay builds its events (the integration test asserts the exact block products/actions the replay uses; product identity does not enter the range logic).
  Disposition (Stage 1): fixed — S1 group raise rated with its one fix (_rate), S2 standing critical, S4 new root through main.run; S3 no posted-group test: rebutted (guard covered by _per_range_ok unit test and ledger/held tests). C5 fixed, C6 copy-recovery Do line rebutted (high threads go to the feed only; same gap predates this for unexpressed fixes).
  passes: 1 · elapsed: ~25 min

## Chunks
- [x] evidence: covering range, no single fix (c512fef)
- [x] reply: range and fix from one read; reply wording (c512fef, review fixes in the next commit)

## Notes
- Review model: DO_IT_REVIEW_GPT_MODEL=gpt-6.3-astra (brief: the repo decides what a security alert tells members).
- Both chunks were reviewed as one whole-branch diff (one review boundary), not per chunk.
- The spec and plan amendments after the plan review were appended with shell heredocs, not the Edit tool; content checked by reading the files.
- Size: about 700 changed lines, about 360 of them the spec, plan and this record; code and tests about 340.
- tests/poster/test_health.py FileNotFoundError case fails on this host on origin/main as well; not this change.
- Step 4 survey: run by a background agent with a clean v0.8.1 reader; results go in the close-out.
