# Plan: aqcf floor cap and unclaimed end

Spec: docs/superpowers/specs/2026-12-14-aqcf-floor-cap-and-unclaimed-end-design.md
Branch: aqcf-poster-nine-threads-stand-at-high-for-go. Budget: under about 600 changed
lines, tests included. TDD: each chunk's tests first, seen failing, then the code.

## Chunk a: the floor is held to the product's class

Files:
- `aitools_alerts/ruleset.py`, beside `capped` (about line 414): add
  `Ruleset.ceiling(product) -> str | None`: `None` when `stands_for(product)` is empty;
  else the highest of `self.capped("critical", e)` over `self._index.values()` whose
  `e.name` is in that set. `_index` maps identities to entries, so one entry appears
  under several keys; the max makes duplicates harmless.
- `aitools_alerts/poster/recompute.py`:
  - `floor(entry, rs, scope=None)` (line 236): compute as today, then
    `cap = rs.ceiling(scope.name) if scope is not None else None`; return
    `min(low, cap, key=rs.rank)` when `cap` is set. Docstring names aqcf.
  - `leaving(entry, found, known, counted, rs, scope=None)` (line 443): pass `scope`
    to `floor`. `raised` (line 468) and `judge` (line 510) pass their `scope`.
  - `judge` line 518: `floor(entry, rs, scope)`.
  - Module docstring paragraph on the floor: one sentence, the floor is held to what
    the product's class can carry (aqcf).
- `aitools_alerts/poster/main.py` line 1550 (`Run.one`): unchanged. The cap is applied
  where the floor is read; `Entry.floor` stays the record (spec, point a).

Tests (new file `tests/poster/test_floor_cap.py`, reusing `test_former_names` and
`test_advisory_recompute` helpers):
1. Unit: `RS.ceiling("MCP TypeScript SDK") == "notice"`, `("MCP Python SDK")` notice,
   `("git")` high, `("MCP Inspector")` high, `("MCP servers and clients")` critical,
   `("Claude Code")` critical, `("OpenSSH")` notice, `("no such product")` None.
2. Unit: `recompute.floor` of an entry with no floor at high under the TS SDK scope is
   notice; with a recorded floor high also notice; under git high; no scope given:
   high (unchanged).
3. Acceptance (`main.run`, hourly): a ledger entry recorded under "MCP TypeScript SDK",
   level high, `floor=None`, no claim, its GHSA the vendor's own reviewed advisory
   (TypeScript SDK repository, package `@modelcontextprotocol/sdk`) stating what the
   ruleset gives a catalog product: notice. No feed reply in hours 1 to 24; the lowering
   to notice in the run after 24 hours held; the ledger then reads `level == "notice"`,
   `lowered is True`, no floor recorded (no candidate came), no `claim`, no `ended`.
   Nothing raises it back in the next day. 3b: the same under "MCP Python SDK" with a
   recorded floor of high. 3c: a recorded floor of high and a withdrawn advisory: the
   state `withdrawn` after 24 hours, back to notice in the run that reads it published.
4. The same thread whose advisory names only a package no scope entry binds
   (`@modelcontextprotocol/server`): unknown, nothing sent for 48 hours, level high
   (point c).
5. A git thread with no floor (out, `channel_if`) whose advisory reads whole: floor
   stays high, nothing lowers below high.

Verification: `python3 -m pytest tests/poster/test_floor_cap.py tests/poster/test_recompute.py tests/poster/test_advisory_recompute.py tests/poster/test_former_names.py tests/test_ruleset.py -q`.

Acceptance: tests 1-5 pass. One existing test changes its expectation:
`test_recompute.py::test_the_openssh_thread_is_lowered_to_high_with_no_human` becomes
`..._to_notice_...` (OpenSSH is out: its floor is held to notice).

## Chunk b: a thread with no claim ends by age

Files:
- `aitools_alerts/poster/ledger.py`:
  - entry check (line 208): `"ended" not in e or (isinstance(e["ended"], str) and
    e["ended"] in schema.LEVELS)`, dropping `and "claim" in e`.
  - `Ledger.end` (line 427): drop the claim requirement; docstring says an unclaimed
    thread ends by age too (aqcf).
- `aitools_alerts/poster/main.py` `Run._renew` (line 2463): an entry with no claim
  (`e.claim is None`) goes to a new `Run._age(e, steps)`: skip synthetic, `gone`, a
  thread at notice, one `recompute.below_widest` holds and one in `self.again` (none of
  these is ended: there is nothing to lower); then skip a clock behind
  `t = max([posted_at, *(changed or ())])` and busy; if `e.ended is None` and
  `now - t >= RENEW_DAYS * 86400`, end it; once ended, queue `(None, e, None)` in
  `steps`. (Amended after the code review: the guards before ending, and
  `below_widest` with `Entry.widest` in `ledger.py` and `recompute.py`, also checked
  in `judge` and in `leaving` for a withdrawn thread.) The steps loop calls `lapsing` on a
  failed step only when `old` is not None.
- `Run._step_down(e, old)`: with `old` None the lower level is notice (one step); the
  ended path is otherwise unchanged (`days` from `posted_at`, `AGED`, `_checked` gives
  no claim).
- `renew`'s docstring and the module docstring (line 80): an unclaimed thread ends
  and steps the same way; it is never renewed.
- `spec/wire.md` lines 37 and 41: a root with no claim never expires on a reader, and
  the poster still ends the thread at 90 days and steps it down by level-only replies
  with no claim, which a reader applies as a lowering its check cannot settle (72
  hours of checkpoints) unless the member's own read refuses it.
- `CHANGELOG.md`: an Unreleased entry for a and b.

Tests (in `tests/poster/test_renew.py`):
1. Replace `test_a_thread_whose_root_carries_no_claim_never_ends` with
   `..._ends_at_90_days_and_steps_down`: ROOT_CLAIMS off, a high posted at day 0
   (`post`), runs to day 130: no renewal ever; `ended` absent through day 89 (one run at
   day 89 hours 23), `ended == "high"` at day 90 and one step to notice that day in each
   channel, line `Level is now notice. This alert is 90 days old and is no longer
   renewed.`, block `{"level": "notice"}`, no claim tag; nothing after.
2. Amend `test_a_thread_whose_root_carries_no_claim_is_never_renewed_or_stepped`
   (renamed `..._stepped_unconfirmed`): runs to day 89: no renewal and no 45-day step;
   at day 90 one step, critical straight to notice, in both channels; nothing after.
3. A no-claim thread with work in flight at day 90 ends on a later run.
4. A level change on day 50 moves the end to day 140.
5. With the signer: a step that fails to send leaves `suppress` empty, and the retry
   sends it.
6. Ledger: `Ledger.end` works on a thread with no claim, and the ledger loads after.

Verification: `python3 -m pytest tests/poster/test_renew.py tests/poster/test_ledger.py tests/poster/test_signer.py -q`.

## Whole-result gate

Repo is not repoman-managed (no `.repoman-managed`) and has no CI workflow: the gate is
`scripts/test-gate.sh` (public scan, then the full suite), run once on the committed
head in a single-branch clone, as 55r9 did.

## Release commit (on this branch, last, before the merge)

Fetch origin and its tags, rebase on origin/main, read the newest tag and take the next
free patch version (another session may have taken one today). Set it in
`pyproject.toml` and `aitools_alerts/__init__.py`, rename the CHANGELOG's `Unreleased`
heading to `<version> — <date>`, and run the gate again on that commit. The README's
pinned tag and commit stay at v0.8.1 until the pin pull request.

## Rollback

Order matters: v0.8.1's `Ledger` validates the ledger as soon as it takes the lock, so
it cannot itself remove the key it refuses.

1. Stop the poster's schedule (its LaunchAgent), so no run holds the lock.
2. With the new release still installed, under the ledger lock (`fcntl.flock` on
   `<ledger>.lock`, as `Ledger` takes it), write `<ledger>.aqcf-ended.json`
   (`{root_event_id: ended}` for every entry with `ended` and no `claim`), then remove
   those keys and write the ledger atomically. Before 2027-02-05 the set is empty.
   In the same write remove `widest` from every entry (0.8.1 refuses an unknown key),
   saving it in the same file. And for every entry in the state `withdrawn`, compute
   0.8.1's floor (`floor` if recorded, else the lower of `level` and the ruleset's
   `reading_cap`); where it is above `Ruleset.ceiling` of the product, save whether
   `floor` was present and its value, and write `floor` as the ceiling: 0.8.1 reads the
   floor uncapped, and its `leaving` would raise such a thread back to that floor while
   its advisory is still withdrawn.
3. Reinstall the v0.8.1 executable from the tool backup made at install. Never restore
   the state directory from a backup (spec).
4. Check that v0.8.1 loads the ledger (`aitools-alerts-poster pending`), restart the
   schedule, read the next run's summary line.
5. Say in the rollback's comment which threads lost `ended` and may be raised again.

## Rollout (after merge)

The 55r9 recipe: a signed tag on the release commit, its signature verified; on the
poster, back up the tool environment, the state directory and the config; install from
the verified tag's export; `aitools-alerts-poster pending` before and after; read the
next scheduled runs. A `notice:` comment names the rollback first. Then the pin pull
request (README, mirror page, VM page name the new tag and commit).
Verify per thread (spec, Evidence after the rollout): the waits start (`<ledger>.recompute.json`:
`dwell`, `recent`, `tripped`, captured while present), the trip, then each lowering from
the ledger (level, `lowered`, the reply's event id per channel, which is the durable
record of an acknowledged send: the journal item is removed on success) and the signed
checkpoint that lists that reply. A catalog root is never in a checkpoint: read it from
`<ledger>.catalog.json` (the key, a fingerprint matching the thread, and a non-null
event id; a refusal is recorded with a null one). The trip can hold the lowerings for
seven days and more: the close-out names each of the nine with what was observed and,
apart, what is still predicted (the February age steps, any wait not yet ended).
