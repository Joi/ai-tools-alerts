# z3bp: the fallback rule: plan

Spec: `docs/superpowers/specs/2026-12-20-z3bp-lowering-stays-applied-design.md`, "Part 2: the fallback rule" with "Part 2 as built". Issue: ai-tools-alerts#z3bp. Part 1 (ai-tools-alerts#ha3b) is on main and is not changed here except where named.

Revised 2026-12-20 after the plan review (fresheyes run 20261220-173007-e88774, 8 BLOCKER and 2 SUBSTANTIVE; dispositions in the spec, "Plan review of Part 2"). The spec's "Part 2 as built", points 4 to 11, is the plan as revised and as built; the chunks below stand except where those points differ: `pull.fetch` prunes the record (point 4), `_Hold.run` (5), the evidence (6), the two passes of `_note_offers.step` (7), `_Check.plain` and `_Check.at` (8), `_core` in two steps (10), the mirror's row (11). Tests as built: `tests/test_fallback.py`, `tests/test_fallback_cli.py`, two in `tests/mirror/test_export.py`, one in `tests/test_wire_compat.py`. Not built as tests: the narrowing pair of spec test 9 and the two-key probation case of test 8 (the paths are separate per reply and per list; the root's key is tested), and staggered copies through the CLI (the mirror's is tested).

One pull request, built from main at 502cee3. Tests are written first in each chunk and seen to fail. Every command runs from the worktree root. No wire, schema, ledger or state-file change; no release (ai-tools-alerts#189y).

Levels are ordered withdrawn < notice < high < critical. "A relay bot's offer" means `Thread.offered_by` is set.

## Chunk a: what the replay keeps (`aitools_alerts/pull.py`)

- [x] `_Hold` gains `lows: dict`, `{level: [first reply id, newest reply id]}`, keys among `withdrawn`, `notice`, `high`, always below `wide.level`.
- [x] `_Hold.word(q, reply)`, called by `_bot_reply` for a withdrawal (`q` is `WITHDRAWN`) and for a level-only lowering (`q` is the level), in place of the two blocks that set `offered` and `offered_by` today:
  1. every entry below `q` is removed;
  2. every entry left gets `reply` as its newest;
  3. the entry for `q` is created as `[reply, reply]` when there is none;
  4. for a withdrawal, when `wide.level` is above notice and there is no entry for notice, one is created as `[reply, reply]`;
  5. `offered = q`, `offered_by = lows[q][0]`.
- [x] `_Hold.clear(offered=None)`: `lows` emptied, `offered` set, `offered_by = None`. Called where `offered_by` is cleared today: a relay-bot block that applied and names a level (`_bot_reply`, the `level is not None` branch); a curator's retraction (`offered = NONE`), `level:` line and patch that names a level (`threads_from`). A curator's reply that names no level calls nothing.
- [x] `Thread` gains `lows: tuple = ()`: `((level, (ids)), ...)` for the entries at notice and high, lowest first, ids `(first,)` or `(first, newest)`; set in `threads_from` with the other hold fields (so `()` for a curator's own thread and one the manifest retracts).
- [x] `unchecked(t) -> tuple`: `t.lows` when `t.wide` and `t.offered_by` are set, else `()`. In `__all__`.

Tests (`tests/test_unchecked_lowering.py`, replay section), spec test 1:
- critical, high (R1): `lows == (("high", (R1,)),)`, `offered_by == R1`.
- then notice (R2): `(("notice", (R2,)), ("high", (R1, R2)))`, `offered == "notice"`, `offered_by == R2`.
- then high (R3): `(("high", (R1, R3)),)`, `offered_by == R1`.
- critical, withdrawn (R1): `(("notice", (R1,)),)`, `offered == WITHDRAWN`, `offered_by == R1`; then high (R2): `(("high", (R2,)),)` (finding 8: a new wait).
- critical, high (R1), withdrawn (R2): `(("notice", (R2,)), ("high", (R1, R2)))`; then notice (R3): `(("notice", (R2, R3)), ("high", (R1, R3)))`, `offered_by == R2`.
- critical, notice (R1), withdrawn (R2): `(("notice", (R1, R2)),)`, `offered_by == R2`.
- notice root, withdrawn: `lows == ()`.
- high (R1), notice (R2), then each of: a curator's `retract`, `level: notice`, a curator's patch `{"level": "high"}`, a relay-bot `{"level": "critical"}`: `lows == ()`. A curator's title-only patch: `lows` unchanged.
- The existing assertion in `tests/test_withdrawn.py` for withdrawn then notice is restated: `offered_by` is the withdrawal's reply.

Acceptance: `python3 -m pytest -q tests/test_unchecked_lowering.py tests/test_withdrawn.py tests/test_pull.py tests/test_curator_hold.py tests/test_bot_patch.py tests/poster` passes.

## Chunk b: what a reader shows, and the record of waits (`aitools_alerts/pull.py`)

- [x] `_level_standing`, after the hold branch. `bot = t.offered_by is not None`.
  - `says(level, mine)`: `check(...)` when `mine`, else `getattr(check, "plain", check)(...)`. The hold's question and a curator's offer are asked with `mine` False; a relay bot's offer with True.
  - `floor`: `check.floor_of(widest(t))` when the check has `floor_of` and `bot`, else None.
  - The withdrawal's first two returns and `said is True` are as today.
  - Otherwise, unless `said` is False and `floor` is None, each `(level, replies)` of `unchecked(t)` from the lowest: skipped when `said` is False and `level` is the offer's (`unchecked_level(t)`), or when `floor` is set and `level` is below it; applies when any of `replies` has stood (`_stood`). The first that applies: the widest state at `level`, `refused` the offer when `said` is False, `waiting` as below.
  - `waiting`: the lowest entry's level when `said` is None, that entry did not apply and is not below `floor`, and `since` holds one of its replies.
  - Nothing applied: the widest state, `refused` and `waiting` as today.
- [x] `offers`: a time is kept for `offered_by` (when `offered` is not None or `NONE`), `narrowed_by` and every reply of `unchecked(t)`, each under today's condition (the checkpoint lists the reply and the root).
- [x] Docstrings of `Thread`, `_Hold`, `_bot_reply`, `offers`, `standing`, `_level_standing` say the rule.

Tests (`tests/test_unchecked_lowering.py`, `tests/test_withdrawn.py`), with `says(...)` functions and a small check class that has `floor_of`:
- spec 2: critical, high stood, notice listed 10 hours: `("high", waiting "notice", None)`; at notice's 72 hours: notice.
- spec 3: high (R1, stood), withdrawn (R2): unsettled gives high with `waiting` notice, then notice at R2's 72 hours; `says(True)` hides; `says(False)` with no memory gives critical and `refused` `WITHDRAWN`; with `floor_of` high gives high and `refused` `WITHDRAWN`. Withdrawn (R1) then notice (R2): notice at R1's 72 hours. A confirmed withdrawal then a level: shown again.
- spec 4: high listed at T, notice at T + 10 hours: critical before T + 72h, high from T + 72h, notice from T + 82h.
- spec 5, first half: `since` and `listed` without R1, with R2 listed since T: high stands at T + 72h by R2 (through `pull.active`, which drops unlisted replies); `offers` under that checkpoint drops R1's time.
- `says(False)`: no entry applies (critical, `refused` notice). A check with `floor_of` critical and `says(None)`: nothing applies and `waiting` is None. `floor_of` high, `says(False)`: high, `refused` notice. `floor_of` high, `says(True)` through a check whose call is held back to None: high.
- A curator's lowering after its hold, asked through a check whose call says None and whose `plain` says True: applied (the note from Part 1's delta review).
- `offers`: every reply of the entries, the listed condition per reply.

Acceptance: the chunk a command, plus `tests/test_expiry.py tests/test_channels.py`.

## Chunk c: the CLI (`aitools_alerts/cli.py`)

- [x] `_Check.plain(adv, level, stated=())`: `verify.lowering` alone. `_Check.floor_of(adv)`: `self.floor.get(verify.state_key(adv))`. `__call__` unchanged.
- [x] `_lowered(t, wide)`: the bases at `_to(t)` and at every level of `pull.unchecked(t)`. `_evidence` and what `_matches` keeps asked follow from it.
- [x] `_held_back(t, floors) -> list`: the replies of the entries of `pull.unchecked(t)` whose level is below the floor of the thread's widest state.
- [x] `_note_offers.step`, the pin: for each thread with a relay bot's offer, every reply among `offered_by` and those of `pull.unchecked(t)` that is in `want` has its time set to the checkpoint's when it is held back by `before` or by `floors` (`_held_back`; `offered_by` also by `_refuses`), or when it is barred and the offer is not confirmed. Per reply and per level.
- [x] `_note_offers`, what it returns: left out are `offered_by` where `_refuses`, the replies of `_held_back`, every barred reply among `offered_by`, `narrowed_by` and those of `pull.unchecked(t)`, and a refused narrowing's reply, as today.
- [x] `_unapplied(t, floors)`: also when the thread shows a fallback's level (a level of `pull.unchecked(t)` above `_to(t)`), so a lowering the memory refuses is reported while a higher one stays applied.
- [x] `cmd_verify`'s count of lowerings asked about: a curator's question (a hold's, or an offer with no `offered_by`) is counted by `check.plain`.

Tests (`tests/test_fallback_cli.py`, the served mirror and the real verifier over a fake network, helpers from `tests/test_refusal_memory_cli.py`):
- spec 6: high stood, notice offered, the source gives high: `run --json` (or `check --json`) shows high and `lowering_refused` notice; `refusals` is `[high, t]`. The source gives critical: critical. The shown state at high reads critical while the lowering's question cannot be read: critical, and that state stays asked.
- spec 7: a lowering to high refused (the source gives critical), replaced by notice, every read failing, through 72 hours and more: critical; each entry's replies are pinned to the checkpoint.
- spec 8: probation of the key that signed one reply of an entry (the other reply still counts) and of the root's key (nothing counts).
- spec 9: a refused narrowing with a stood fallback: the fallback applies. A refused lowering with a narrowing that has stood: the narrowing applies.
- spec 10 (CLI): two channel copies with replies listed at different checkpoints: each copy has its own times; the copies' levels differ for the stagger and the CLI lists each.
- spec 11: a continuing reader shows high while notice waits; a clean reader on the same feed shows critical, then notice, never above the continuing one after its own 72 hours.
- the delta-review note: a curator's lowering on one channel copy applies when its check confirms it while the other copy's relay-bot offer stays refused.
- single-lowering behaviour is covered by the existing files, which must pass unchanged except the one restated assertion of chunk a.

Acceptance: `python3 -m pytest -q tests/test_fallback_cli.py tests/test_refusal_memory_cli.py tests/test_unverified_cli.py tests/test_withdrawn.py tests/test_narrowing_cli.py tests/test_probation_cli.py tests/test_curator_hold_cli.py tests/test_never_supported_cli.py tests/test_verify_cli.py tests/test_cli.py` passes.

## Chunk d: the mirror page and the signer

- [x] `mirror/export_mirror.py`, where the carried-over record is cut to what the bound checkpoint listed: the reply-to-root map takes every reply of `pull.unchecked(t)` beside `offered_by` and `narrowed_by`. `pull.standing` and `pull.offers` bring the rest.
- [x] `aitools_alerts/poster/signer.py` `_core`: a relay-bot reply that is a withdrawal (`wire.is_withdrawal` of its block) is core, as one that names a level is.

Tests:
- spec 12 (`tests/mirror`): two runs of the exporter; the page shows high while notice waits, and the record holds each entry's replies with their first served times.
- spec 10 (mirror): staggered channel copies: the row takes the higher copy.
- spec 13 (`tests/poster`): the checkpoint of a thread with a withdrawal followed by a level lists the withdrawal; a reader of the listed events builds the thread the poster holds (`lows` equal).

Acceptance: `python3 -m pytest -q tests/mirror tests/poster` passes.

## Chunk e: words and the compatibility fixture

- [x] `spec/wire.md`, the paragraph on a relay-bot lowering and "A withdrawal": a level the relay bot named stays applied, by its first or newest reply's 72 hours, while a lower one waits or is refused; which replies a thread's waits rest on; the old-readers table of the spec.
- [x] `CHANGELOG.md`, `Unreleased`: what was wrong, what changed, the cohorts table (v0.1.4 to v0.1.8; v0.2.0 and v0.2.1; v0.3.0 to v0.8.6; with this change), that the poster's hold on a second lowering stays until ai-tools-alerts#1qdg.
- [x] spec 14 (`tests/test_wire_compat.py`): a feed with a lowering to high and then one to notice; at each time every released reader shows the level this reader shows or a higher one.
- [x] A comment on ai-tools-alerts#189y: nothing to install or sign for this change beyond the release itself; the release notes carry the cohorts table; the poster's hold stays until #1qdg. A comment on ai-tools-alerts#nrwt: its prune covers a fallback's replies.

## Verification

- `scripts/test-gate.sh` in a clone of this branch alone (the shared clone's public scan reads other sessions' refs), after main is merged in.
- One independent whole-branch review (`git diff origin/main...HEAD`), every BLOCKER fixed, every SUBSTANTIVE finding fixed or rebutted in one kata comment; one delta pass only if a BLOCKER fix changes behaviour.

## Rollback

Revert the pull request. No state shape changes: `unverified.json` holds reply ids and times as before, more of them per thread; an older reader reads the same file and drops the ids that are no thread's standing offer.

## Size

About 150 lines of code and 400 of tests. If the code and tests pass 600 changed lines, chunk d (mirror and signer) lands as its own pull request after this one.
