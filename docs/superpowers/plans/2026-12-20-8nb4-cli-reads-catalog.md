# Plan: the CLI reads the catalog (ai-tools-alerts#8nb4)

Spec: `docs/superpowers/specs/2026-12-20-8nb4-cli-reads-catalog-design.md` (criteria 1 to 13 are named C1 to C13 here). Two chunks, each test first.

Size: the spec review added the hook line, the told-record, the separate lock and the event-history precedence. The estimate is about 300 lines of code, 450 of tests and 70 of documents: over the 600-line guide. The parts are not separately landable (a reader without the precedence rules shows what a curator retracted; without the hook line the unattended member is not told), so it stays one pull request, said in a `decided:` comment, as ai-tools-alerts#q03f did.

## Chunk A: the catalog reader

Files:

- `aitools_alerts/catalog.py` (new, about 300 lines): `SpecError`, `Entry`, `channel_id()`, `fetch(base_url, state, get, root, now)`, `current(state, root)`, `unseen(state, root, event_ids)`, `mark_told(state, root, event_ids)`.
- `aitools_alerts/pull.py`: no change.
- `tests/mirror_helpers.py`: `Mirror.catalog_post(sec, adv, created_at, h=..., tags=..., content=..., store=True)` signs a root bound to the catalog id and appends it to `self.events["catalog.json"]` (created on first use; `honest_ids` and `checkpoint` read the two alert files by name, so no checkpoint lists a catalog event). `Mirror.fetch` and `Mirror.write` serve `catalog.json` when a test posted to it or set `raw["catalog.json"]`; otherwise `fetch` raises `pull.FetchError("http 404")`.
- `tests/test_catalog_reader.py` (new).

Order inside `catalog.fetch` (C1 to C3):

1. `channel_id()`: `off`, `bad spec`.
2. The catalog lock: `<state dir>/.catalog.lock`, `flock(LOCK_EX | LOCK_NB)`; held elsewhere: `busy`. Never `state.locked()`.
3. The read policy needs the manifest: `pull.effective_manifest(state)` with `state.manifest_root == root`; none: `error`.
4. `absent` for a `file://` URL whose path does not exist; then the GET in a daemon thread joined for `TIMEOUT` (10 s): still alive is `timeout`. `len(data) > pull.MAX_FETCH_BYTES` is `too large`. `pull._events_file` failing is `bad event file`. `pull._kind` names any other failure; `http 404` is `absent`.
5. Fetched events newest first; one that lacks any of the seven fields or has one of another type is `malformed` (extra fields are allowed and never stored). Passed over unverified: one whose block gives a key already held at the same or a newer `(created_at, id)`. Then, in this order, each without a signature check: `evicted` (dated at or before the root's `floor`), `future-dated`, `unknown-poster`, `not-catalog-post`, `not-a-root`, `no-block`. Then `bad-signature` for a digest in the record's `refused` list (no check), `deferred` once `VERIFY_BUDGET` (5 s, `catalog._clock`) is spent, and `bad-signature` when the check fails (its digest is kept). Kept: the seven fields, deep-copied.
6. Newest per key over held and kept; cut to `MAX_ENTRIES`; then the whole document is brought under `MAX_BYTES`: other roots' records go first, then the `refused` list, then this root's oldest entries by tenths. `floor` becomes the newest `created_at` among what was cut, never lower than it was; `told` keeps only ids still stored; `refused` keeps only digests served in this fetch.
7. One `state.write_json` of the whole document.

`current(state, root)` (C5, C7, C8): `[]` unless `state.manifest_root == root`, a spec id and an effective manifest exist. Stored events pass the manifest, the channel binding and the root rule again on every read (`_newest`). The governing map is built by `_spoken(state, m)`: the applied alert events (`state.applied_for(root)`, all stored when it is None) bound to an alert channel and signed by a manifest key; a thread is one of them that is a root with a valid block (`schema.parse_post`), with the replies whose `pull._thread_ref` names it; each event's block (`pull._patch`) gives ids (`id` and each string of `aliases`) and products (each dict of `products` with string `name` and `ecosystem`); every product of a thread is mapped to every id of the thread. A product's identity is `(ecosystem, check.scope_name(name, ecosystem) or name)` case-folded. Then the stored entries newest first are grouped per product into connected groups by shared ids; a group whose ids meet the manifest's `retracted` or the product's spoken ids shows nothing, any other shows its newest entry.

Steps:

- [ ] A1. Tests for `channel_id` (the spec's first test group), with `schema.SPEC_DIR` pointed at a temp directory holding a copy of `channels.json`.
- [ ] A2. Tests for the fetch: stored and `ok`; `absent`; truncated file; `TimeoutError`; `http 500`; a fetcher that blocks on an event is cut off by `TIMEOUT` (monkeypatched to 0.2 s) as `timeout`; the lock held by another descriptor is `busy`; `VERIFY_BUDGET` at 0 keeps nothing, counts `deferred`, and the next pull with the budget back stores the entry.
- [ ] A3. Tests for each refusal by its counter, and a catalog root served in `feed.json`.
- [ ] A4. Tests for the store: newest wins; replayed older file; emptied file; eviction floor; no verification on a second pull (count `nostr.verify_event` calls for kind 9); damaged store; another root's record kept; an unsigned extra field not stored; `events.json`, `checkpoint.json`, `seen.json` and `last_pull.json` byte-identical across a catalog fetch.
- [ ] A5. Tests for the read policy and precedence (the spec's fifth and sixth groups), including: the manifest that revokes the key arrives with a pull that fails at the checkpoint (`raw["checkpoint.json"] = b"{"`), and the entry is gone on the next read with no catalog fetch; a curator patch that replaces `aliases` and `products` before a retraction; an mcp product named by its package in the catalog and by its scope name in the thread.
- [ ] A6. Write `catalog.py`; run `python3 -m pytest tests/test_catalog_reader.py tests/test_pull.py tests/test_checkpoint_pull.py -q`.

Acceptance: every A test passes; `git diff --stat` shows no change under `aitools_alerts/` except the new file.

## Chunk B: the CLI, the hook and the texts

Files:

- `aitools_alerts/cli.py`: `_matches` sets `a.inv` (line 318); new `_catalog_pull`, `_catalog`, `_catalog_lines`, `_catalog_json`; `cmd_check` gains `catalog_lines: bool = True` and prints the lines before its summary line (line 1197), text form only; `cmd_pull` fetches the catalog after a pull without error and adds it to its line (line 197); `cmd_run` (line 1563): calls `cmd_check(..., catalog_lines=False)`, fetches the catalog after the last `correct(...)` and the final `pending`, only when that is empty, the pull had no error and the alerts are neither stale nor unverified (one reading, taken before the sends, which the JSON also prints); a run with `pending` does no catalog work at all; prints the catalog lines last in the text form, inside `_catalog_print`'s failure boundary, adds `catalog` and `catalog_unseen` to the JSON object, and, when `AITOOLS_ALERTS_CATALOG_TOLD` is `1`, calls `catalog.mark_told` after printing it.
- `hooks/claude-code/session-start.sh`: the `catalog_unseen` case and its fixed line; the header comment.
- `skills/claude-code/aitools-alerts/SKILL.md`, `skills/hermes/aitools-alerts/SKILL.md`, `snippets/AGENTS.md`.
- `README.md`, `docs/design.md` ("Catalog channel"), `CHANGELOG.md` (Unreleased).
- `tests/test_catalog_reader.py` (CLI tests: the default `Mirror`, dated at the suite's fixed clock, which `tests/conftest.py` gives `pull.time`, written to a directory; the released-reader test uses `mirror_now`), `tests/test_templates.py` (the hook line; the agent texts' catalog rules).

Steps:

- [ ] B1. CLI tests (the spec's seventh group), test first.
- [ ] B2. Write the CLI code; run `python3 -m pytest tests/test_catalog_reader.py tests/test_cli.py -q`.
- [ ] B3. Hook tests in `tests/test_templates.py` (`"catalog_unseen": 2` prints the note; 0 prints nothing; a forged title prints nothing; with exit 2 both lines print); then the hook.
- [ ] B4. Skills, snippet, README, design, changelog; an anchor test for the catalog rules in the three agent texts.
- [ ] B5. `python3 -m pytest -q` whole; commit; `scripts/test-gate.sh` on the committed head.

Acceptance: every B test passes; the whole suite passes; a catalog-only critical gives exit 0, no `notify.send`, and empty `matches`, `unseen_critical` and `held_critical`.

## Verification

`scripts/test-gate.sh` (the public scan, then the whole suite) on the committed head; in a fresh single-branch clone if the shared clone's scan fails on objects of other refs (as ai-tools-alerts#q03f recorded).

## After the chunks

Merge `origin/main`; one independent review of `git diff origin/main...HEAD` beside a same-model Stage 1; fixes; the pull request; merge `origin/main` again; merge with the no-reply author; the note on ai-tools-alerts#r5jw; follow-up issues (the catalog checkpoint; the source check for catalog matches).

## Rollback

Revert the merge commit. A member returns by installing 0.8.6; that reader ignores `catalog.json` and `.catalog.lock` in the state directory, and the earlier hook ignores `catalog_unseen`.

## Plan review (fresheyes, gpt-6.2-sol, high, snapshot 0d15116, run 20261220-165513-5c6879): dispositions

1. BLOCKER, the catalog fetch came before the second send and the corrections: fixed. It is the last step of `cmd_run` before the output; a test wraps `_notify`, `_correct`, `_source_check` and `_catalog_pull` and finds the fetch last in text, JSON and quiet runs.
2. BLOCKER, a hook copied before this release would use the note up without saying it: fixed. The told-record needs `AITOOLS_ALERTS_CATALOG_TOLD=1`, which only the new hook sets, and is written after the JSON is printed. Remaining and stated in the changelog: a hook stopped between the record and its own line loses that one note; `check` still lists the entry.
3. BLOCKER, stored events must pass the manifest and the channel on every read: the code did (`_newest`); the plan now says so.
4. BLOCKER, the test file's name clashed with `tests/poster/test_catalog.py`: fixed, `tests/test_catalog_reader.py`.
5. BLOCKER, the CLI tests' clock: the plan's text was wrong, the tests were not. They use the default `Mirror` under the suite's fixed clock; the plan now says so.
6. BLOCKER, malformed served events: the code counts them as `malformed` and a test covers it; the plan now says so.
7. SUBSTANTIVE, `_spoken` took any event as a thread: fixed. Only a recognised applied alert root and the replies to it; a test with an orphan reply and an unmarked mention.
8. SUBSTANTIVE, three entries linked through the oldest: fixed. Connected groups per product; a test with the three entries and each retraction.
9. SUBSTANTIVE, bad events could spend the budget on every fetch: fixed. Every check but the signature comes first; a failed signature is remembered by digest while served; a test reaches the good entry on the second fetch.
10. SUBSTANTIVE, the mirror helper's checkpoint loops: they read the two alert files by name; a test shows a catalog event changes no checkpoint.
11. SUBSTANTIVE, the size cap was per root: fixed. It is on the whole document, another root's record goes first; two tests.
12. SUBSTANTIVE, released readers and lock isolation: a test runs v0.1.4, v0.1.7, v0.8.5 and v0.8.6 against a mirror that serves the catalog with the store and lock in their state directory; the lock test holds each lock while the other side proceeds.
