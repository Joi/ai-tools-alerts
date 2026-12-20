# ha3b: the memory of a refused lowering keeps its level and time: plan

Spec: `docs/superpowers/specs/2026-12-20-z3bp-lowering-stays-applied-design.md`, Part 1. Issue: ai-tools-alerts#ha3b. Part 2 (ai-tools-alerts#z3bp) is not in this plan.

One pull request. Tests are written first in each chunk and seen to fail. Every command runs from the worktree root.

Revised 2026-12-20 after the plan review (fresheyes run 20261220-153323-05c96e, 7 BLOCKER and 10 SUBSTANTIVE; dispositions in the spec, "Plan review"). Chunks b and c below are the plan as revised and as built; chunk a stood.

## Chunk a: the record (`aitools_alerts/state.py`)

- [x] `_load_unverified`: a record whose keys are the earlier sets gains `"refusals": {}` (after the `supported` and `probation` defaults, the same way). The accepted key set becomes `_UNVERIFIED_KEYS | {"supported", "probation", "refusals"}`.
- [x] Validation: a dict of at most `MAX_UNVERIFIED_ENTRIES` entries; each key `ident`; each value a list of two, a level among `("notice", "high", "critical")` and a `when`. Anything else: the file is damaged (None), as for the other keys.
- [x] `State.refusals: dict` (default empty); loaded in `State.load`; refreshed in `locked`; written by `save_unverified`.
- [x] `cli._start_again` empties it.

Tests (`tests/test_unchecked_lowering.py`, beside the record's existing tests):
- round trip; a record without the key loads with none; a bad level, a bad time, a non-list value and a bad key are each "damaged"; `MAX_UNVERIFIED_ENTRIES` entries load and one more does not.

Acceptance: `python3 -m pytest -q tests/test_unchecked_lowering.py tests/test_never_supported_cli.py tests/test_probation_cli.py` passes (the last two write the record by hand and must still load).

## Chunk b: what the cache says (`aitools_alerts/verify.py`)

`verify.lowering` is unchanged (the first draft's `after=` is withdrawn: plan review B3, B6).

- [x] `support(adv, level, cache, rs=None, stated=None, pin=None, floor="notice", also=()) -> tuple[str, int] | None`. `adv` is `pull.widest` of the thread, `level` its offer, `floor` what the offer brings it to. Reads the cached result of `at_level(adv, level, claimed(...))` and of each state in `also`. A result counts only when it is of the state's own products; from it, each product whose `why` is `below-source` and whose `source` is a known level above `floor`. Returns (the highest such level, the `at` of the newest result that shows it), or None. `cache` None: None.
- [x] `allowed_at(adv, level, cache, now, rs=None, stated=None, pin=None) -> int | None`: the `at` of the question's result when `lowering(...)` or `lowering(..., whole=True)` is True; else None.
- [x] `__all__` gains both.

Tests (`tests/test_withdrawn.py`): `allowed_at` for a lowering and a withdrawal (no cache, nothing read, fresh, stale, dated after the clock, contradicted); `support` from the question, from a state in `also`, not from a state that was not passed, not from a result of other products, equal to the floor, and for a withdrawal on a critical and on a notice thread.

Acceptance: `python3 -m pytest -q tests/test_withdrawn.py tests/test_verify.py tests/test_unchecked_lowering.py` passes.

## Chunk c: the memory (`aitools_alerts/cli.py`)

- [x] `_to(t)`: the level the offer brings the thread to (notice for a withdrawal). `_lowered(t, wide)`: the widest state and the state as posted, at `_to(t)`. `_evidence(t, wide)`: those, and the same two at the level they stand at.
- [x] `_floors(raw, refusals, legacy=()) -> dict`: `{verify.state_key(pull.widest(t)): level}` for each thread with an entry (the higher when two share a widest state); a root id in `legacy` (`State.refused`) with no entry counts as `critical`. Threads with `wide` None are skipped.
- [x] `_Check.__init__(cache, rs, pin, floor=None)`; `__call__` answers None where `verify.lowering` says True for a level below the floor of that widest state; `allowed_at` and `support` pass through. `_lowering_check` builds every check with `_floors(a.raw, st.refusals, st.refused)`, so `cmd_verify` and `_source_lines` report by it.
- [x] `_refuses(t, refusals) -> bool`: the thread has an entry, `pull.unchecked_level(t)` is a level, and that level's rank is below the entry's.
- [x] `_note_offers.step(check, raw, now, listed, seed=None)` returns `(want, refused, refusals, saw)`:
  1. Move: every root id in `refused` that is a stored relay-bot thread's becomes `["critical", clock]` unless an entry exists. With or without a checkpoint.
  2. `seed` (support the command read before the lock) is joined in: the higher level, the later time.
  3. Every time after the clock becomes the clock.
  4. Under a checkpoint only: `refused` is pruned to the narrowing keys and marks; `refusals` to stored roots.
  5. `check.floor = _floors(raw, refusals)`.
  6. For each thread with `offered_by` set and `offered` not in `(None, NONE)`: `seen = check.support(wide, offered, stated, to, _evidence(t, wide))`.
     - `seen`: the entry becomes [the higher level, the later time, never after the clock]; `saw[root]` records it.
     - else, under a checkpoint, with an entry above `to`: `at = check.allowed_at(...)`; when `entry time < at <= now` the entry becomes `[to, at]`, and is removed when `to` is notice.
     - under a checkpoint, when `offered_by in want` and (the entry refused before this step, or refuses now, or the reply is barred and not confirmed): `want[offered_by] = int(now)`.
  7. `check.floor` again, then the narrowing half, unchanged.
- [x] The compare uses the first three; the locked rewrite calls `step(..., seed=saw)`; the `OSError` fallback and `held` use `refusals`.
- [x] `_matches`: `a.asked` gains `_lowered(t, w)` for every thread with an entry and a relay bot's offer, so those states stay in the cache and are read again daily.
- [x] No change to `cmd_pull` (plan review S12: ai-tools-alerts#nrwt).

Tests: `tests/test_refusal_memory_cli.py`, the spec's Part 1 tests 1 to 9. The restated assertions: every `State.load().refused == {root["id"]}` on a lowering becomes `set(State.load().refusals) == {root["id"]}`; `refused == set()` after a refusal ended becomes `refusals == {}`.

Acceptance: `python3 -m pytest -q tests/test_refusal_memory_cli.py tests/test_unverified_cli.py tests/test_withdrawn.py tests/test_narrowing_cli.py tests/test_probation_cli.py tests/test_curator_hold_cli.py tests/test_never_supported_cli.py tests/test_verify_cli.py` passes.

## Chunk d: words

- [x] `CHANGELOG.md`: an `Unreleased` section: what was wrong (the five), what changed, the record's new key and what a downgrade does. No version bump: the release is ai-tools-alerts#189y's.
- [x] `spec/wire.md`, "A relay-bot level-only lowering": after "A lowering the check refuses does not apply", one paragraph: the refusal is remembered with the level of support read and the time of the read; no cached answer applies a lowering below that level; it comes down only on a result read later; the 72 hours start in the run that ends it.
- [ ] A comment on ai-tools-alerts#189y: this change adds a key to `unverified.json` on members' machines (no migration step; a downgrade restarts the record); no poster, mirror or wire change; nothing to install on the poster host for it; Part 2 follows under ai-tools-alerts#z3bp and the release should carry both.

## Whole-result verification

`scripts/test-gate.sh` (the public scan, then every test), run on the committed head in a clone that holds this branch alone: `git clone --single-branch --branch <branch> <the repository> <dir>`, then the script there. The scan reads every ref of the clone it runs in, and the shared clone holds other sessions' branches; it also needs its terms file, which the script reports when it is missing. Then one independent review of `git diff origin/main...HEAD`, the pull request, and the merge with the no-reply author.

## Rollback

Revert the merge commit. A reader that ran this change leaves `refusals` in `unverified.json`; the reverted code calls the file damaged and starts it again (waits restart, refusals are asked again), which is the safe side and what the spec states for a downgrade.

## Not in this plan

The pull-time prune of the record of waits (ai-tools-alerts#nrwt). Part 2: `pull.py`'s replay and standing, `pull.offers`, the mirror, the signer's `_core`, `tests/test_wire_compat.py`.
