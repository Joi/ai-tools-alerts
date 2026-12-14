# Plan: several-range advisory, one confirmable range and fix (ai-tools-alerts#431b)

Spec: docs/superpowers/specs/2026-12-14-431b-several-ranges-one-read-design.md (revised after the spec review:
`c.fixed` stays the highest fix; only publication changes).

Budget: under about 600 changed lines including tests and the three documents.
Chunk verification: `python3 -m pytest -q tests/poster/test_rules.py tests/poster/test_compose.py tests/poster/test_main.py tests/poster/test_catalog.py tests/test_narrowing.py tests/test_verify_narrowing.py`.
Whole result: `scripts/test-gate.sh` (public scan, then the whole suite).

## Chunk 1 — evidence: `per_range` and the hull

Files: `aitools_alerts/poster/rules.py` (`Evidence` dataclass; `_highest` ~603; `evidence` ~747-760),
`tests/poster/test_rules.py`.

- [ ] Tests first, in `tests/poster/test_rules.py` next to
      `test_ranges_of_one_package_pair_with_their_patched_versions_by_place` (~455), using `advisory_page(G1,
      blocks=[...])` and `served`:
  - OpenClaw's two rows on the `@anthropic-ai/claude-code` package (the test scope's GitHub-located product):
    `>= 2026.9.2, < 2026.10.33` / `2026.10.33`, `>= 2026.11.1, < 2026.11.4` / `2026.11.4` →
    `ev.per_range`, `ev.affected == ">=2026.9.2,<2026.11.4"`, `ev.fixed == "2026.11.4"`.
    With `p = (ev.affected, None)`: `verify._states(Product-like(p), r, f)` for both source pairs (pairs taken
    without spaces as `verify._pair` gives them), `versions.check("2026.11.2", *p)` True,
    `versions.check("2026.11.4", *p)` False.
  - hull: `<= 1.0.6` + `>= 2.0.0, <= 2.16.0` → `<=2.16.0`; `< 2` + `>= 3` → `*`; `>= 1.0, < 2.0` + `> 1.0, <= 2.0`
    (fixes 2.0.1, 2.1) → `>=1.0,<=2.0`.
  - not per-range: the same fix in both blocks; `2.1` and `2.1.0`; one block with no patch (fixed None as today);
    an unsayable range `>= 1.0 || < 0.5`; a block with no range — each keeps today's `(fixed, UNEXPRESSED)`.
  - a single block whose patched text is `"1.2.9, 2.1.251"` with range `< 2.0`: per_range (two versions), hull
    `<2.0`, fixed `2.1.251`.
- [ ] Implement: `Evidence.per_range: bool = False`; `_distinct_fixes(patched) -> list | None` (versions in
      `versions.parse` order, deduplicated by parse key; None when any block states none or one is not a
      version); `_hull(ranges) -> str | None` over `compose.schema_affected` strings, splitting comparators with
      `versions._COMPARATOR` and comparing `(versions.parse(v), inclusive)` like `versions._bounds`, returning
      `"*"` when both sides are open and None when a range cannot be read; in `evidence`, when `len(mine) > 1`
      or the one block's patched text holds several versions: `fixes = _distinct_fixes(...)`, and when
      `fixes` has 2+ entries and `_hull` gives a range, set `affected = hull`, `per_range = True`.
      `fixed` is computed as today.
- [ ] Verify: `python3 -m pytest -q tests/poster/test_rules.py`.

Acceptance: chunk 1 tests green; every existing `test_rules.py` assertion unchanged except the two-range
xkbf case (~460) and `two` in ~621, whose `affected` becomes the hull (reason comment: 431b).

## Chunk 2 — carry it and publish it

Files: `aitools_alerts/poster/candidates.py` (`Candidate` ~101-135), `aitools_alerts/poster/main.py`
(`admit` return ~1264; `plan_known` `k = replace(...)` ~1831), `aitools_alerts/poster/compose.py`
(`root_post` ~361-407; `_change_line` ~618; `_change_line_ja` ~528; `reply_post` ~634-662; `reply_post_ja`
~545), `tests/poster/test_compose.py`, `tests/poster/test_main.py`, `tests/poster/test_catalog.py`,
`tests/test_narrowing.py` (or the module that already replays relay-bot replies through `pull`).

- [ ] Tests first:
  - `test_compose.py`: `root_post` of a `fix_per_range` candidate at high → products `(hull, None)`,
    `actions == []`, Do line "upgrade <product> to the fixed release the source names"; at critical with reason
    `fields` → today's publication (fixed = highest, upgrade action). `reply_post` from a prev with fixed
    2026.11.4 and an upgrade action to a merged product with fixed None for a `fix_per_range` candidate → patch
    `actions == []`, text has the Do sentence, not "No action listed now"; Japanese the same.
  - `test_main.py`: the live state. Collector finding for a GHSA id on Claude Code whose page states the first
    row only and no patch → root `>=2026.9.2,<2026.10.33` / null. Then the page states the first row with patch
    2026.11.4 (as the 12-04 read did) → reply with fixed 2026.11.4 and the upgrade action (assert, so the test
    reproduces the bug's state). Then the two-row page → one reply: block products
    `[{"affected": ">=2026.9.2,<2026.11.4", "fixed": None, ...}]`, `actions == []`; text has the Do sentence.
    Then one more run → `replies=0`. Ledger level unchanged (high).
  - member replay: build the three events (root, 12-04 reply, correction) as the poster sent them (take the
    texts from the test above's relay calls, or compose them with `compose.root_post` / `compose.reply_post`),
    run them through the member's pull thread builder, and `pull.standing` with a check object whose
    `narrowing` calls `verify.narrowing` over a cache with the two ranges (`ranges` for the scope product, read
    whole, `at` = now). Before the correction: `narrow_refused`. After: `narrowed is None`, `narrowed_by is
    None`, not `narrow_refused`; `check.match` (or `versions.check` on the standing product) matches 2026.11.2
    and not 2026.11.4. Reuse the fixtures in `tests/test_verify_narrowing.py` / `tests/test_narrowing.py`.
  - fix group: in a held or posted faxq group, a member whose read is per-range publishes as today (fixed kept).
- [ ] Implement:
  - `Candidate.fix_per_range: bool = False`, dropped in `to_dict` like `readings`; `inputs.py` loading needs no
    change (absent key → default). Check `Candidate(**d)` in `inputs.py:578` tolerates it.
  - `admit`: `fix_per_range=ev.per_range` in the `replace`.
  - `plan_known`: `fix_per_range=c.fix_per_range and not (joined or group)` in `k`, where `group` is the existing
    `compose.covers(prev)[0] not in (0, 1) or entry.joined` condition (name it once, use it in both places).
  - `root_post`: `per = c.fix_per_range and level != "critical"`; `fixed = None if per else schema_fixed(c.fixed)`
    for the product and actions; the Do line uses `unexpressed=fix_unexpressed(c) or per`. The critical check
    keeps using `schema_fixed(c.fixed)`.
  - `reply_post` / `reply_post_ja` / `_change_line(_ja)`: an `unexpressed` flag for the actions line
    (`c.fix_per_range` or `fix_unexpressed(c)`) gives the Do sentence when no fixed version is stated.
- [ ] Update expectations with reasons: `test_catalog.py` ~168 (Inspector: `(<=2.16.0, None)`), `test_main.py`
      ~1940-1942 (held Inspector: hull, no fix, `actions == []`, 1.0.5 matches), ~1969 (group: as today, since
      the group path keeps its fix — confirm by running).
- [ ] Verify: the chunk verification line, then `scripts/test-gate.sh`.

Acceptance: the spec's success criteria 1-5.

## Size check

`git diff --stat origin/main...HEAD` under about 600 lines before review. If over: move the member replay test
into the smallest form that still shows refusal then clearance, and drop duplicated hull cases.

## After the chunks (not code)

- Gate, one independent whole-branch review (fresheyes, gpt-6.3-astra), fixes, PR, merge.
- Follow-ups filed (three, from the spec), `--priority 2 --label repo:ai-tools-alerts --label discovered-from:431b`.
- Release: next free tag after fetching (v0.8.2 unless a sibling took it), signed, per 55r9's recipe; backup and
  rollback named first; install on the poster; verify a scheduled run sends the correction (log + mirror) and a
  clean reader with `verify = "all"` shows no refusal line for the thread. Pin PR as 55r9 did.

## Rollback

Code: revert the merge commit. Live: reinstall the backed-up uv tool env only; never restore the state dir (it
holds the journal, checkpoint obligations and signed-event history of everything sent since). After the correction
has been sent, see the spec's rollback note.

## Amendments after the plan review (fresheyes run 20261214-153849-ce562b)

Chunk 1 also updates `test_rules.py` ~410 (real Inspector page: hull `<=2.16.0`, per_range).

Chunk 2 changes and tests, in addition to the above:
- `compose.fix_unexpressed(c)`: `or getattr(c, "fix_per_range", False)`. `root_post`: product `fixed` and
  actions use `None if c.fix_per_range else schema_fixed(c.fixed)`; no critical special case (level_for caps it).
  Test: a per-range candidate with readings that support critical rates high, reason `no-action`.
- `inputs.candidate_from`: add `fix_per_range` to the never-kept set; test a state written before (no key) and a
  round trip of a deferred per-range candidate.
- `ledger._merged`: `fix_per_range=fix.fix_per_range`; `_fix_group`: `fix_per_range=False`. Tests: both member
  orders of a fieldless and a per-range sighting merge to per-range; a new group with a per-range member publishes
  the group's fix.
- held-notice merge (`main.py` ~1717-1722): a partial read composes `new` from `replace(c, fix_per_range=False)`;
  the existing `test_main.py` ~1969 group case becomes `("2.17.0", "<2.17.0")` (the read's covering range is now a
  stated range, so `_cover` widens the group to everything before its highest fix, which covers both members), and
  the whole-read Inspector case (~1940) becomes hull / null / `actions == []`.
- `plan_known` plain branch: `affected = c.affected if own_fix or schema_affected(c.affected) else (was.affected
  or c.affected)`. Test: thread `<2` no fix, then a read of `<2` and `>=3,<4` both fixed in 4 → reply products
  `(None, "4")`, and `versions.check("3.5", None, "4")`.
- Japanese: assert the whole emitted Japanese text of the correction (no "修正版が出るまで" alongside an upgrade).
- Integration test: start from `bare_high`-style evidence so the root posts high; a fresh collector snapshot for
  every transition, the last one identical; assert `withheld=0` and the admission on each run.
- Member replay: assert `verify.narrowing(widest_before, correction_products, shown_before, ...) is True`
  explicitly, then the replayed thread clears `narrowed`/`narrowed_by`, and `check.match` on an installed
  2026.11.2 (and not 2026.11.4) with the scope's product identity.

After the chunks: rollback reinstalls the uv tool env only (never the state dir); rollout evidence as the spec's
last amendment.
