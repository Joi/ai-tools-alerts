# The CLI reads the catalog; a catalog-only match tells that member only (ai-tools-alerts#8nb4)

Date: 2026-12-20. Consumer side of ai-tools-alerts#q03f (design section "1. Two outputs" on ai-tools-alerts#9mx8). Main at 645521b, after release v0.8.5.

## Problem

The poster posts every in-scope advisory's block to the catalog channel and the mirror serves the channel as `catalog.json`. No reader exists: the CLI fetches `feed.json` and `critical.json` only. An advisory that stays a notice (a catalog-class product, an advisory older than the age rule allows, a CVE first id) therefore reaches no member's machine. On 2026-12-20 that was the case for Cursor GHSA-9c7f-cw7v-hw39: a member who runs Cursor below 3.32.25 is told nothing.

## What a reader trusts about `catalog.json`

This section comes before any code, as the brief asks.

Covered, by what already exists:

- **Who wrote an entry.** Each catalog event carries a BIP-340 signature. The reader accepts an event only when the signature verifies and its key is a poster in the current manifest, which the trust root signs. The mirror cannot write or alter an entry.
- **Where it was posted.** The reader accepts an event only when it is kind 9 with exactly one `h` tag, and that tag names the catalog channel id in the packaged `spec/catalog-channel.json`. The id ships inside the release, whose tag the member verified at install. An alert-channel event served in `catalog.json` is dropped; a catalog event served in `feed.json` is already dropped by `pull._filter`.
- **Removal by the trust root.** An entry whose id or alias is in the manifest's `retracted` list is not shown.

Not covered:

- **Completeness and freshness.** No signed checkpoint lists catalog events (released readers v0.1.6 and v0.1.7 refuse a checkpoint that names an event outside the two alert files). The mirror can withhold a catalog entry, or serve an older `catalog.json`, and no reader detects it.

What this slice does about the gap:

- The reader keeps the catalog events it has accepted in its own state and merges each fetch into them. Within what the store retains (the 4,000 newest entries, 16 MiB), an entry the member's machine has held is never replaced by an older one and never removed because the mirror stopped serving it. When the cap evicts entries, the store records the date of the newest one evicted and admits nothing dated at or before it, so an evicted entry's older copy cannot come back. A member who has never seen an entry can still have it withheld.
- The consequence of the gap is bounded by what a catalog entry may do. It never interrupts: no notification, no exit 2, nothing in `unseen_critical`, nothing auto-applied. Withholding returns a member to today's behaviour, in which the catalog is not read at all.
- One case stays open and is named: alert retention drops a whole thread 400 days after its newest event, its retraction included. A catalog entry that thread governed can then show again while the store still holds it.
- The limit is named in the README and in `docs/design.md`. A catalog checkpoint is a later slice (follow-up issue filed by this run).

A catalog checkpoint is not the first thing to build. The brief asks for it only "if nothing covers it"; authorship and channel binding are covered, and the uncovered part cannot raise or hide an alert.

## Success criteria

1. `aitools-alerts pull` and `run` fetch `catalog.json` beside the alert files when the packaged `spec/catalog-channel.json` exists. No file, HTTP 404, or any other catalog failure never makes the pull an error and never changes what the alert files gave.
2. Catalog work never delays an alert. It takes no part in `pull.fetch` and never holds the state lock that pulls and notifications share: it has its own lock file, taken without waiting. In `run` it starts after every notification and correction of the run was sent (the first pass, the pass after the source check, and the corrections), and a run that interrupts, or whose pull failed, reads no catalog at all. The GET is cut off after 10 seconds of wall clock, and signature checks stop after 5 seconds; what was not reached waits for the next pull. Every other check is made before the signature and costs no budget, and an event whose signature failed is remembered by digest while the mirror serves it, so bad events cannot use the budget up on every fetch.
3. A catalog event is kept only when: its signature verifies; its key is in the current manifest; it is bound to the catalog channel id alone; it is a root (no `e` tag); it is not dated more than `MAX_AHEAD_S` ahead; its block validates and names exactly one product. Each refusal is counted by reason. Only the seven NIP-01 fields are stored. The file is parsed by `pull._events_file` (at most `MAX_EVENTS`) and refused over `MAX_FETCH_BYTES`, whatever fetcher brought it.
4. The current entry of a key (product ecosystem, product name, first id, names and ids compared case-folded) is its newest root by `(created_at, id)`.
5. Every read of the store applies the trust policy as it is then, whether or not a fetch succeeded: the effective manifest (`pull.effective_manifest`: a newer bundled manifest, or one accepted by a pull that then failed, governs), the catalog channel id of the installed release, the trust root the state was pulled under, and the manifest's `retracted` list. With the spec file removed or damaged nothing is shown.
6. `check` and `run` match the current entries against the inventory with `check.match`, so package matching and `may apply` (ai-tools-alerts#0xq6) apply unchanged.
7. An alert thread governs. A catalog entry is not shown when a thread among the applied alert events names its product and any of its ids. What a thread names is read from its events, not from its current state: the root's block and every reply's block by a manifest key, each id, alias and product any of them has stated. A curator's patch that drops an alias or a product therefore releases nothing, and a retracted, expired or manifest-retracted thread still governs. Products are compared as the matcher does: by `check.scope_name` where the name is a scope product, else by the case-folded name.
8. Suppression follows a chain. Entries for one product that share any id, directly or through another entry, are one advisory (a connected group). Of one advisory the newest entry shows, and none shows when any id of the group is retracted or governed. So when the newest is retracted, no older entry linked to it shows, also when the link runs through a third entry.
9. A catalog-only match is printed by `check` and `run` under its own heading, and carried by `run --json` under a new key `catalog`. It is never in `matches`, `unseen_critical` or `held_critical`, never sets exit 2, never calls `notify.send`, and is never planned for auto-apply.
10. The unattended path tells the member, once and quietly. `run --json` carries `catalog_unseen`: the number of catalog matches, `may apply` included (changed by the code review: an unattended member with an unreadable version was told nothing), whose root is not recorded as told. The session-start hook prints one fixed, non-urgent line when the number is not zero. The CLI records the counted roots as told only when its caller sets `AITOOLS_ALERTS_CATALOG_TOLD=1`, which the hook does inside its empty environment, and only after the JSON was printed: a hook copied before this release, a skill and a person at a prompt use nothing up. A hook stopped between the record and its own line loses that one note; `check` still lists the entry. No prompt, no acknowledgement, no notification, no post. The hourly job's text `run` records nothing as told.
11. Nothing is posted anywhere: the reader makes one GET more and writes one state file more.
12. Released readers are unaffected: no change to `events.json`, `checkpoint.json`, `seen.json`, the alert files, the manifest or the checkpoint, and no wait on a lock they take.
13. `scripts/test-gate.sh` passes, with the tests listed below in it.

## Approach

### `aitools_alerts/catalog.py` (new)

- `channel_id()`: the id from `schema.SPEC_DIR / "catalog-channel.json"`. `None` when the file is absent. `SpecError` when it is not exactly `{"catalog": <lowercase uuid>}` or names an alert channel. Same rule as `poster.inputs.load_catalog_channel`, with no import of the poster package. A FIFO at the path does not block.
- `fetch(base_url, state, get, root, now) -> dict`: called by the CLI, never by `pull.fetch`. Returns `{"result": ..., "entries": n, "dropped": {...}}`. `result` is `off` (no spec file), `bad spec`, `absent` (HTTP 404, or a `file://` path that does not exist, tested before the fetch because `default_fetch` reports both as `unreachable`), `busy` (another process holds the catalog lock), `ok`, or a fixed error string: one of `pull.PULL_ERRORS`, `http <status>` or `error`. It never raises. On anything but `ok` the stored catalog is left as it is.
- The GET runs in a daemon thread joined for 10 seconds, so a body that trickles cannot hold the command; the fetcher is the injected one or `pull.default_fetch`.
- The store is `catalog.json` in the state directory, written whole and atomically by `state.write_json`: `{"v": 1, "roots": {<trust root>: {"at": <time of the last accepted fetch>, "floor": <date of the newest evicted entry>, "told": [<event ids>], "events": [...]}}}`. Read with the state files' size limit. Released readers ignore a file they do not know. A missing, unreadable or malformed file is an empty catalog: it holds no manifest floor and no record of what was notified, so starting empty loses nothing a fetch does not bring back (an entry is then told once more).
- Merge: the stored events of this root that pass the read policy, plus each fetched event that passes criterion 3 and is dated after `floor`. Stored events are not verified again, as `events.json` is not. A fetched event older than the entry held for its key cannot become current and is passed over unverified, so a pull that brings nothing new verifies nothing. Then the newest root per key; then the caps, newest first.
- `current(state, root) -> list[Entry]`: criteria 5, 7 and 8. `Entry` is `(event_id, created_at, adv)`; `adv.posted_by` is the manifest role of the key. Never raises: a damaged store or spec shows no catalog and the alerts stand.
- `unseen(state, root, event_ids) -> list`: the ids not in `told`; reads only. `mark_told(state, root, event_ids) -> bool`: under the catalog lock, adds them; with the lock busy or the store unwritable nothing is written and they stay unseen.
- The size cap (16 MiB) is on the whole store as written: another trust root's record is dropped before an entry of this root is. The record also holds `refused`, the digests of served events whose signature failed, kept only while the mirror serves them (at most 8,000).
- `_spoken` counts a thread only when its root is an applied alert root this reader recognises (a manifest key's root, bound to an alert channel, with a valid block), and only that root and the replies to it: an orphan reply or an event that mentions another speaks for nothing.

### `aitools_alerts/pull.py`

No change.

### `aitools_alerts/cli.py`

- `_matches` keeps the inventory it collected on `a.inv`, so the catalog is matched without a second collection.
- `_catalog_pull(a, st, s, url)`: `catalog.fetch` with the mirror URL, when the alert pull had no error.
- `_catalog(a, st)`: `[(Entry, Match)]` from `catalog.current` and `check.match`; empty when the state was pulled under another trust root.
- `cmd_check` (text): after the alert lines, a heading and one line per match: `CATALOG <LEVEL>: <title> [<installed> <version>: <reason>] (id <id>, catalog <event id, 12 chars>)`, then the source line and one line per action from `check.describe`. The actions are planned with an empty member config, so none is ever under auto-apply. The heading says these are catalog advisories, that they do not interrupt, and that they are not checked against their source from this machine.
- `cmd_pull` fetches the catalog after the alert pull and adds `; catalog: <n> entries` or `; catalog: <result>` to its line.
- `cmd_run`: the catalog is fetched after the last correction of the run, and only when nothing is pending and the pull had no error; one stderr line when its result is an error; the catalog lines are printed once, at the end of the text output. The exit code is as before. In the JSON form the told-record (`catalog.mark_told`, under the environment variable above) is the last act, after the object was printed.
- `run --json` gains `"catalog"`: a list of objects with `event`, `id`, `aliases`, `level`, `title`, `posted_by`, `reason`, `source`, `source_primary`, `sources`, `installed`, `product`, `actions`; and `"catalog_unseen"`. `check --json` stays a list of alert matches: a catalog object in that list would read as an alert to the skills, which treat a `critical` entry of `matches` as urgent.

### `hooks/claude-code/session-start.sh`

One more fixed line, when stdout holds `"catalog_unseen": ` followed by a digit 1 to 9: `AITOOLS-NOTE: an advisory in the catalog matches this machine (not urgent); run aitools-alerts check`. As with `stale_since`, post text cannot forge the match: JSON writes a quote inside a string as `\"`. The hook passes `AITOOLS_ALERTS_CATALOG_TOLD=1` to the CLI in its `env -i` call. A member with the earlier hook file sees catalog matches through `check`, `run` and the skill until they copy the new file (a note for the release session on ai-tools-alerts#r5jw).

### Text for the member's agent

`skills/claude-code/aitools-alerts/SKILL.md`, `skills/hermes/aitools-alerts/SKILL.md` and `snippets/AGENTS.md` describe `catalog` and the hook's note: report catalog matches after the alerts, as not urgent, with the source link; never treat one as a critical, never run `plan` for it, never ask to apply anything on its account beyond what the person asks.

### Documents

README (a section on the catalog and its limit), `docs/design.md` "Catalog channel" (the reader's rules), `CHANGELOG.md` under Unreleased.

## Tests

`tests/test_catalog_reader.py` (new), with `tests/mirror_helpers.py` serving `catalog.json`; `tests/test_templates.py` for the hook and the agent texts.

- The spec file: the packaged id; absent; each malformed form; an alert channel's id; a FIFO.
- The fetch: a signed root is stored; no file is `absent`; a truncated file, a timeout, HTTP 500, a stalled fetcher (cut off by the wall clock) each leave the store and the pull as they were; the lock held elsewhere is `busy`; the verification budget stops the pass and the next pull goes on.
- Each refusal by its counter: bad signature, unknown key, an alert-channel event in `catalog.json`, two `h` tags, a reply, dated ahead, no block, two products, malformed. A catalog root served in `feed.json` is no alert and is in no checkpoint.
- The store: the newest root of a key wins; a replayed older file and an emptied file change nothing; eviction sets the floor and the evicted entry's older copy is not admitted; a second pull verifies nothing; a damaged store reads empty and refills; another trust root's record is kept; unsigned extra fields are not stored; `events.json`, `checkpoint.json` and `seen.json` are byte-identical before and after a catalog fetch.
- The read policy: a key removed from the manifest loses its entries on the next read, also when the pull that brought the manifest then failed and when the newer manifest is the bundled one; a changed or removed spec file shows nothing; state under another trust root shows nothing.
- Precedence: a thread with the same product and id hides the entry, by an alias on either side, when retracted, and after a curator patch dropped the alias or the product; a thread for another product does not; a package name and its tool name are one product; the manifest's `retracted` hides by id or alias; a retracted newer entry keeps its older linked entry hidden; of two visible linked entries the newer shows; three entries linked only through the oldest are one advisory; an orphan reply and an unmarked mention govern nothing.
- Added by the plan review: failed signatures are not verified twice, so a good entry behind them is reached on the second fetch; the size cap drops another root's record first; a catalog event changes no checkpoint; released readers v0.1.4, v0.1.7, v0.8.5 and v0.8.6 show the same with the served catalog and the store in their state directory.
- The member's entry points, with a signed catalog-only block at critical: `check` and `run` print it and exit 0; `notify.send` is never called; `run --json` has it under `catalog` with `matches`, `unseen_critical` and `held_critical` empty; `catalog_unseen` is 1 on the first `run --json` under the hook's variable and 0 on the second, and stays 1 without the variable; the record is written after the JSON is printed; the catalog fetch is the last of `_notify`, `_correct`, `_source_check` and itself in text, JSON and quiet runs; text `run` records nothing as told; `check --json` is unchanged; `plan` refuses the id; `auto_apply` in the member's config changes nothing; a `may apply` match shows with that reason and is counted unseen like any other; a run with an unseen critical alert reads no catalog and still exits 2 with its notification sent.
- The hook prints the note for `"catalog_unseen": 2`, nothing for 0, and a title that quotes the key cannot forge it. The agent texts carry the catalog rules.

## Decisions

- **No exit code and no notification for a catalog-only match.** The issue text says "reported to that member (the CLI's output and exit code)"; the brief, which is newer, says it "must never interrupt". Exit 2 is the interrupt: the session-start hook prints its alert line on it. So the report is the output; the exit code does not change.
- **The unattended surface is the session-start hook, once per entry.** A changed advisory is a new root and is told once more. The line is fixed text in the session's context; it asks for nothing and nothing waits on it.
- **The level word is the block's, behind the word CATALOG.** A catalog entry at high or critical with no alert thread is possible (a thread aged out of the store). It is shown, labelled as catalog, and still never interrupts.
- **No source check of catalog entries in this slice.** The member's source check is built on alert threads (`Entry`, `_source_check`, the memory of support). Running it over catalog entries is a second deliverable; the output says the entry is not checked, and gives the source link. Follow-up issue filed.
- **`plan <id>` does not take a catalog id.** The check output already prints the action lines; `plan` can auto-apply, and a catalog entry never may.

## Alternatives considered

- **Catalog events in `events.json`.** Rejected: the released v0.1.4 reader refuses a record there with a key it does not know, and catalog events in the alert store would need every reader of `state.events` to filter them.
- **The catalog fetch inside `pull.fetch`, under the state lock.** Rejected after the spec review: it would sit between the alert pull and the interrupt, and released readers wait on that lock.
- **No store, read `catalog.json` at check time.** Rejected: `check` works offline from state, and a replayed older file would roll the member back.
- **Catalog matches inside `matches`.** Rejected: the skills treat any `critical` there as urgent, and `unseen_critical` is computed from the same pairs.
- **A catalog checkpoint now.** Rejected for this slice: it changes the poster, the exporter, the certificate's meaning and the wire rules, well past the 600-line split line.

## Blast radius and rollback

One GET more per member pull, at most 10 seconds, after the alert state is saved and the interrupts are sent. One new state file and one new lock file. One more fixed line from the session-start hook. No change to what an alert does. Rollback: install the release before this one (0.8.6 since the merge of main); the older reader ignores `catalog.json` in the state directory.

## Release

No install, signing step or release from this session. A note on ai-tools-alerts#r5jw says what the release session must do: the three agent texts and the hook file changed, so members who copied a skill, the snippet or the hook copy them again.

## Open questions

None that block. Follow-ups to file: the catalog checkpoint; the source check for catalog-only matches.

## Spec review (fresheyes, gpt-6.2-sol, high, snapshot 0271fbb): dispositions

1. BLOCKER, the unattended path never tells the member: fixed (criterion 10, the hook line, `catalog_unseen`).
2. BLOCKER, catalog work can delay an alert: fixed (criterion 2: out of `pull.fetch` and the state lock, after the interrupts, wall-clock bounds, none on a run with an unseen critical).
3. BLOCKER, a curator correction can expose the stale catalog copy: fixed (criterion 7: what a thread names is read from every event of it; products compared as the matcher does).
4. BLOCKER, cached entries need the effective trust policy on every read: fixed (criterion 5).
5. BLOCKER, filtering before alias resolution can undo a retraction: fixed (criterion 8).
6. SUBSTANTIVE, the replay claim is wider than the cache: fixed (the claim is bounded to what the store retains; the eviction floor; the aged-out thread named as an open case).
7. SUBSTANTIVE, input and result contracts: fixed (criterion 3; the store's read limit and atomic write; `absent` for a `file://` mirror tested before the fetch).
8. BLOCKER, the gate could pass without a catalog test: fixed (the Tests section; criterion 13).
9. SUBSTANTIVE, the snapshot commit's subject: rebutted. The snapshot is a dangling commit made for the reviewer and is never pushed.

## Code review (whole branch at 8717b59: fresheyes gpt-6.2-sol high, FAILED, 7 BLOCKER and 4 SUBSTANTIVE; a same-model pass beside it, 2 SUBSTANTIVE, both among the eleven): dispositions

1. BLOCKER, catalog work could hold back the hook's alert or stale line: fixed. A run that interrupts does no catalog work, not even a read of the store; a stale or unverified run makes no request; the store is opened without blocking, so a FIFO there holds nothing.
2. BLOCKER, a failure in showing the catalog could cost the alert output: fixed. Matching, rendering and printing are inside one boundary in `check`, `run` and `run --json`; tests break each step.
3. BLOCKER, a `may apply` match was never told unattended: fixed. It counts in `catalog_unseen`.
4. BLOCKER, a pull finished by another process during the catalog request did not govern: fixed. The manifest is read from the state directory after the GET and at every `current`.
5. BLOCKER, the skill's step 3 ran `plan` for a catalog entry: fixed in the three texts. Steps 3 to 7 are for `matches` only.
6. BLOCKER, the ordering test sent nothing: fixed. `tests/test_catalog_order_cli.py` uses a real notification and a real correction.
7. BLOCKER, the plan named the `cmd_check` parameter `catalog`: fixed in the plan (`catalog_lines`).
8. SUBSTANTIVE, removing a signer can bring an older root back: kept, and now stated as the contract (the reviewer's second option). A dropped key's word on what is newest is not kept; README, changelog, design and a test say so.
9. SUBSTANTIVE, a reply the alert reader ignores could hide an entry: fixed. A relay-bot's reply on a curator's thread and a patch naming `id` or `posted_by` govern nothing.
10. SUBSTANTIVE, two sessions starting together can both say the note: rebutted. Counting and recording under one lock before printing would lose the note when the hook is stopped after the record; twice is the cheaper error for a non-urgent line. Stated in the changelog.
11. SUBSTANTIVE, `mark_told` could pass the 16 MiB cap: fixed. The merge measures the store with every entry told, and `mark_told` checks the same cap.

Also from the same-model pass: the changelog and README now say where a fetch failure is printed; an entry's own `expires_at` is not applied (an entry shows until replaced, retracted or governed); the budget wording is "at a cost too small to count".

## Delta review (b2da23f since 8717b59: fresheyes gpt-6.2-sol high, FAILED, 7 findings labelled major, taken as SUBSTANTIVE): dispositions

1. `_spoken` and the alert replay differed: fixed. A `lang:` reply governs nothing; a reply's `id` is ignored and its aliases and products count.
2. A pull finished by another process during the request could drop an advisory from both lists of one command: fixed. The manifest is read fresh; the alert events that govern are the command's own.
3. The JSON's stale reading and the fetch decision could differ: fixed. Both come from one reading, taken before anything is sent.
4. Room for told ids was kept for one root only: fixed. `mark_told` drops another root's record when the cap is met, as a merge does.
5. The rollback rule and the eviction floor overlap: stated. The floor is a date with no signer and governs; module text and changelog say so. No code change.
6. The spec's test list and the plan's `cmd_run` step were behind the code: fixed in both.
7. No test made the write of a catalog line fail: fixed, a fourth case of the isolation test.

No further review pass: the gate and the patrol follow.

## Amended after the plan review

Criteria 2, 8 and 10 and the approach above carry the plan review's fixes (snapshot 0d15116): the fetch after every send and correction, connected groups, the told-record behind the hook's variable, recognised roots only in `_spoken`, cheap checks before the signature with a digest record of failed ones, the size cap on the whole store. The dispositions are at the end of the plan.
