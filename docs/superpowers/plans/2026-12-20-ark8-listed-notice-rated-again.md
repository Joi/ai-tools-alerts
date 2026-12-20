# Plan: a listed notice is rated again (ai-tools-alerts#ark8)

Design: `docs/superpowers/specs/2026-12-20-ark8-listed-notice-rated-again-design.md`. Tests first in each
chunk; `python3 -m pytest tests/poster -q` after each; `scripts/test-gate.sh` at the end.

## Chunk A: the inventory keeps first sight and publication date (`aitools_alerts/poster/catalog.py`)

- [ ] `published(adv) -> int | None`: the earliest `published_at` among the block's sources that are
  primary (`schema.is_primary`), whatever their URL (changed by the code review). The date is parsed as `main._epoch` parses it (the function moves to `inputs` as
  `epoch`, and `main._epoch` becomes that name, so `catalog` does not import `main`).
- [ ] `first_sights(held, waiting) -> dict`: per valid held notice, `min` of the `int` values `waiting`
  holds under `<scope>|<id casefolded>` for the block's id and aliases; no entry when it holds none.
- [ ] `remember(path, snap, at=0, seen=None)`: reads the maps `seen` and `published`; `seen[k]` becomes
  the minimum of what is stored and what is given; `published[k]` the minimum of what is stored,
  `published(block)` of the block the file held before the snapshot is merged, and of every block kept; both are cut to the keys written and each is written only when
  not empty.
- [ ] `inventory(path) -> (known, seen, published)`: valid blocks; `seen` for keys among them; `published`
  from the map, else `published(block)`; keys with neither are absent.
- [ ] `send_pass(..., seen=None)` passes `seen` to `remember`.
- [ ] Module docstring: the two maps; `main.run` reads the file once before it takes the ledger lock,
  without the catalog lock (the file is replaced by a rename).
- [ ] `main.run`: `cat_seen = catalog.first_sights(state["held"], state["waiting"])` beside the snapshot;
  `send_pass(..., seen=cat_seen)`.
- [ ] Tests (`tests/poster/test_renotice.py`): `first_sights` (own key, an alias key, another product's
  key ignored, a non-int ignored); `remember` keeps the earliest of each map across three merges, a later
  block with a later date moves nothing, a withdrawn key drops both; a file without the maps reads as
  before. `tests/poster/test_catalog.py::test_no_catalog_file_is_touched_under_the_ledger_lock`: its fake
  `remember` takes the new argument.

Accept: the catalog tests pass; an inventory written by this code is read by `catalog._read` of 0.8.6's
shape (`v`, `known`, `at`, optional others).

## Chunk B: the pass (`aitools_alerts/poster/main.py`, `aitools_alerts/poster/sources.py`)

- [ ] `sources.LANES` gains `"notice"`; the module docstring names four lanes.
- [ ] `Run._admitted(c, scope, ev, read)`: lines 1275 to 1326 of `admit` (the aliases, `kind`, `kept`,
  `trusted`, the title, severity and text, `readings_for(c, ev, read)`, the `replace`), with no write to
  `confirmed`, `boxed`, the state or `deferred`. `admit` keeps `confirmed`, `boxed` and the 3qyq block
  and calls it; the 3qyq test reads `a.readings`.
- [ ] `Run._root_items(c, scope, level, reason, ids, floor)`: `plan_new` from the claim to the returned
  items, with the wording, `compose.root_post` and the title; `plan_new` calls it for a level above
  notice and keeps composing the notice itself.
- [ ] `Run._pointer(i, scope, sources)`: the candidate `_judge_id` builds; `_judge_id` calls it.
- [ ] `Run.__init__`: `self.listed = ({}, {}, {})`, `self.sighted = set()`.
- [ ] `main.run`: before `with Ledger`, when `cat_id`, `listed = catalog.inventory(config.catalog_known)`
  inside `try/except Exception` (one line said); `r.listed = listed`. Before `admit_all`:
  `r.sighted = {"<scope>|<id>" for the pairs}`; after it, the admitted candidates' ids and aliases are
  added. After the loop over `merged`: `r.renotice()` inside `try`, re-raising `_Stop` and `LedgerError`,
  any other exception said in one line.
- [ ] `Run._free(scope, ids) -> bool`: no id or its base in `gone` or the bases of `gone`; no thread under
  `scope.name` or a former name; `_former(scope, ids) is scope`; no held notice with one of the ids; not `busy(ids, scope.name, learn=False)`;
  no `"<scope>|<id>"` in `sighted`.
- [ ] `Run._listed(key, adv, seen, published, life)`: the eligibility of the design in its order (marker
  and not held; level, id shape, GHSA; the product a current name of class channel or with `channel_if`,
  found in `rules._default_index()` so it has its match texts, and `key == catalog.key(name, id)`;
  dates; `_free`). Returns `(scope, adv, first)` or None.
- [ ] `Run.renotice()`: the ring, the start at the hour's place, the two; for each,
  `Run._renotice(scope, adv, first)`.
- [ ] `Run._renotice`: the read in lane `notice` with `_repos(scope.name)`; `Ruleset.level` of that
  reading above notice; the pointer; `rules.evidence` through a page function that serves `self.pages`
  and fetches at most `RENOTICE_PAGES` new URLs into a dict of its own; `ev.structured` and
  `ghsa_lookup(ev.ghsa) == first`; `_admitted`; exactly one reading, `ghsa`, whose `ghsa_id` is `first`;
  every id of the block among the admitted ids by base; `rules.level_for` on the cleared copy with
  `source_ok=False`; `_free` again with the admitted ids and `Read.names`, which all become the item's ids;
  `_root_items(..., "notice")`
  (a `ValueError` counts `withheld`); one line said; `enqueue`.
- [ ] Tests (`tests/poster/test_renotice.py`, through `main.run` with the catalog lane on, from a state
  rewritten to hold only the digest marker):
  - the raise: root at high, claim, the member's check confirms, catalog block at high under the same
    key, state empty of the notice, no second root an hour later; the same from a vendor's entry;
  - nothing changes, the state file compared field for field but for `kev_since`, which every run moves
    to its own day, in runs that read no new input record: prose on the page with fields unreadable
    (500, 404, a timeout, a broken body) or stating a notice; old at first sight; no marker; still held;
    a thread under another id of the block; a thread under a CVE only the reading names; the page fails,
    does not parse or is another advisory's; a retracted id; a candidate of the run names it; a notice
    that holds a second advisory;
  - first sight: seen on day 6 with its page failing, composed on day 8, raised; without the `seen`
    entry, not raised; a later block with a later date does not make an old notice young;
  - scheduling: two reads a run over five notices and the hourly order; six hours less a second and six
    hours; 90 days less a second and 90 days; twelve new candidates take the admit lane's ten reads and
    every page of a run capped at their number, and the pass still reads and posts; an unreadable
    inventory; the inventory read with the ledger lock free; a failed send journals one root, sent once
    by the next run; a refused send is withheld and nothing is planned while it waits; two roots a run.

Accept: every test above passes; `tests/poster` passes unchanged apart from the one fake in
`test_catalog.py`; `git diff --stat` shows no test of `admit` or `plan_new` edited.

## Chunk C: documents

- [ ] `README.md`: in the poster's account of notices, the pass, its limits (a marker, GHSA first id,
  channel products, a week at first sight, six hours, 90 days, two a run, fields only, the whole notice)
  and the `posted_at` stand-in.
- [ ] `CHANGELOG.md`, Unreleased: what was wrong, what changed, what does not, the inventory's two maps,
  rollback. The line "Not in this release: rating again a notice..." goes.
- [ ] A comment on ai-tools-alerts#r5jw for the release session; a follow-up issue for finding 5.

## Verification

`scripts/test-gate.sh` exits 0. Then one independent review of `origin/main...HEAD` after merging main.

## Rollback

Revert the commits. The inventory's two maps are ignored and dropped by 0.8.6.

## Review dispositions (plan review, fresheyes, gpt-6.2-sol high, snapshot b7bd359)

Six findings rated BLOCKER, three SUBSTANTIVE, one COSMETIC.

1. BLOCKER, an expired notice could be raised with its expiry gone: fixed. A block that states
   `expires_at` is not eligible; test.
2. BLOCKER, a file written before the `published` map loses its block's date when a snapshot replaces
   the block: fixed. `remember` dates the block it finds before it merges; test. The minimum does not
   depend on the order of merges.
3. BLOCKER, a stale inventory block (one advisory) beside a digest marker for a group formed later:
   rebutted. That sequence needs the catalog pass skipped in the very run whose digest lists the group,
   and it loses the group's second advisory from the inventory with or without this pass (the next
   snapshot carries only notices still held). The root the pass posts is the first advisory's own, from
   its own page and fields. Nothing the pass reads can tell it; noted in the follow-up issue.
4. BLOCKER, the second check left out held notices: fixed (`_free` asks `_held_for`).
5. BLOCKER, two listed notices whose readings name one CVE: fixed. The root's item carries the ids the
   reading names, so the thread keeps them; test over one run and the next.
6. BLOCKER, a byte-for-byte state comparison through `main.run`: fixed in the plan's wording and the
   tests (quiet runs, every field but `kev_since`).
7. SUBSTANTIVE, with four notices two are always second: fixed (the ring starts at the hour's place).
8. SUBSTANTIVE, a trailing slash in a source URL: handled (`rstrip("/")`), with a test.
9. SUBSTANTIVE, the refused-send test stopped before the recovery: extended past the three days.
10. COSMETIC, the changelog's 92pz clause: kept.

## Review dispositions (code review, whole branch, fresheyes, gpt-6.2-sol high, head 8a696444)

Six findings, all rated major and taken as BLOCKER; all fixed, none rebutted.

1. `inventory()` read the file three times, so two passes' maps could mix: one read (`catalog._doc`); test.
2. The publication date kept depended on the order two passes merged in: every valid block of a
   snapshot dates its key, the losing one too; test of both orders and of a withdrawal.
3. A date on a vendor page whose URL does not end in the id was ignored: every primary source's date
   counts, the earliest kept; test.
4. Two other sources before the advisory's page spent the two-page budget every turn: the page whose
   URL ends in the first id is read first; test through `main.run`.
5. A reading too large for a claim posted a root with none: the pass posts nothing then; test.
6. Two tests passed with their guards removed (the same-model review found the same): both rewritten,
   and each fails with its guard taken out.

The same-model review (Stage 1) found no blocker; its cosmetic finding (one notice's failure costing the
other its read) is fixed by catching per notice. No delta pass: the brief allows three review rounds
and this was the third. The gate ran on the fixed head.
