# A listed notice is rated again (ai-tools-alerts#ark8)

Date: 2026-12-20. Main at `645521b` (ai-tools-alerts#m50q landed, not released). Standing ruling
(2026-11-23): no person acts in any path.

## Problem

A notice leaves the poster's held list when a digest lists it. From then on only the catalog inventory
(`Config.catalog_known`) holds it, and nothing reads its source again unless the collector sends the
finding again. Admission retries a missing advisory reading for 7 days from first sight
(`RETRY_DAYS`, 3qyq); after that the candidate leaves the state too.

Live case: Hermes GHSA-8hwc-9vw4-p6q9. Admitted on 2026-12-03 while GitHub's database answered 404;
GitHub reviewed it on 12-10, day 8 (CWE-78, CWE-862: high by the rules). The state holds no held notice,
no deferred candidate and no first-sight record for it. The inventory holds its block at notice.

Not raised by any design here, by rules that stand: Cursor GHSA-9c7f-cw7v-hw39 (11 days old at first
sight, 0dvh) and Hermes CVE-2026-153026 (a CVE first id, 92pz item 2).

## Success criteria

1. A notice the inventory holds and no thread carries is rated again with no input record. When its
   source's fields support more, a root is posted in the channel and the catalog entry under the same key
   takes the new level. Test through `main.run` from a state where the held notice, the deferred
   candidate and the waiting record are gone and only the inventory holds it; a member's check of the
   root answers `confirmed`.
2. Nothing is posted, held, listed or written to the state when: the fields are unreadable while the
   page's prose says more; the notice was old at first sight; no digest marker in the state names it
   (whatever its fields say); a thread already carries it. Tests.
3. The pass leaves nothing in the state file when it plans no root: the file is byte for byte what it
   was. A root it plans is journaled before it is sent, as every root is, and a send that fails or is
   refused leaves that item to the journal's own rules (jsje). Tests for both.
4. Scheduling and failure, each with a test: at most two notices are read a run; the two change each
   hour over a stable order; a notice past the notice lifetime (`ttl_days.notice`, 90 days) is not read;
   one first seen less than six hours ago is not read; admission makes the same advisory reads and page
   fetches with the pass as without; an unreadable inventory costs the pass and nothing else.
5. No person acts at any step. `scripts/test-gate.sh` exits 0.

## The two designs weighed

**The simpler one the issue names: keep a listed notice's candidate in the retry list for the notice's
lifetime, at a low cadence.** It has the first-sight record and takes the existing path. Rejected as the
whole answer, for three reasons.

- It cannot start from the inventory. The done-when's test starts from a state that holds nothing of
  the notice, and that is the live case: Hermes GHSA-8hwc left the retry list on day 7. Every notice
  already listed needs a second mechanism that builds a candidate from the inventory, which is the
  drafted design.
- The retry list is state the ordinary path owns. `state["deferred"]` is rebuilt each run from what
  `defer` kept, `waiting` is pruned by what is deferred, and a deferred candidate is merged into fix
  groups with fresh ones. A candidate kept for 90 days meets every one of findings 2 to 5 below on each
  of about 2,000 runs, and takes a page fetch and an advisory read from admission's share each time it
  is admitted.
- It reads prose. A deferred candidate is rated by `_rate`, where the page's title and severity word can
  give high (`fix-rce-tier1`). The issue wants a raise on fields alone.

**The drafted one: a pass builds a pointer candidate and sends it down the ordinary path** (page,
admission, `_rate`, `plan_new`). Rejected for the same cause as its eight findings: the ordinary path
writes to the state at seven places (`defer`, `saw`, `_end`, `plan_new`'s wait, `hold`, `confirmed`,
`boxed`) and decides by prose at two (`_rate`, the fix-thread join). Each finding is one of those places.
Guarding each is seven guards that the next change to the path must know about.

**Chosen: a pass that shares the ordinary path's readers and builders and none of its decisions.** What
the two designs get right is kept: the inventory is the source (the simpler design cannot provide it),
the page gives the range, fix and wording (rejected before: a root from the API alone), and the first
sight is the real one where it was recorded.

## Approach

### A. The inventory keeps a notice's first sight (`poster/catalog.py`, `main.run`)

`plan_new` and `saw` record a candidate's first sight in `state["waiting"]` under `<product>|<id>` for
one of its ids (`_seen_key`: the first id, or an alias the record was made under), and keep it a week.
`catalog.first_sights(held, waiting)` gives `{key: first sight}` for each held notice: the earliest the
map holds under any id of the notice. `main.run` takes it with the snapshot (same place, in memory,
under the ledger lock) and `send_pass` passes it to `remember`, which keeps it in a new map `seen` of
the inventory file: for keys the inventory holds, the earliest value given.

`remember` also keeps a map `published`: per key, the earliest publication date any block merged under
the key has stated (`catalog.published(adv)`: the earliest `published_at` among the block's primary
sources, whatever their URL; a block that loses a merge to a later snapshot dates its key too). A later block under the same key, with a later
date or none, never moves it. So the two inputs of the age decision are each the earliest the inventory
has seen, and a notice judged old stays old whatever a later sighting states. Both maps are written
only when they have an entry.

`catalog.inventory(path)` returns `(known, seen, published)`: the valid blocks and the two maps for keys
among them (for a key the `published` map lacks, a file written before this change, the block's own date). `main.run` calls it once, before it takes the ledger lock, and only when the catalog lane is on.
The file is replaced whole by `inputs.write_json` (a rename), so a read without the catalog lock sees
one pass's inventory or the next's. `catalog.py`'s contract (no catalog file read or written under the
ledger lock) stands, and a test asserts the read is made with the ledger lock free.

Rollback: 0.8.6 reads `known`, `at` and `gone` and writes the file without `seen`. The state file's
shape is unchanged (a held entry with a new key would be refused by 0.8.6's `_held_ok`).

### B. The pass (`Run.renotice`, `poster/main.py`; a lane in `poster/sources.py`)

Called by `main.run` after the run's own candidates are planned and before the recompute, the snapshot
and the digest. Any exception but a stopped send or a ledger error is said in one line and the run goes
on.

**Eligible**, decided from the inventory and the ledger with no request:

- a digest marker names it: its key is in `state["digested"]`, and no held notice has any of its ids.
  A notice still held is the ordinary path's until its digest lists it (within a week); one whose marker
  is gone is left alone;
- the block's level is notice, its id is a bot id (`BOT_ID`, publishable) whose lookup form
  (`recompute.lookup_id`) is a GHSA id. A CVE-first notice is not rated again: which reading may tie to
  a CVE first id is ai-tools-alerts#92pz;
- its product is a scope entry's current name, of class channel or with `channel_if` (the only products
  whose fields can give more than notice). A notice under a product's former name is not rated again;
- the inventory has a publication date for the key (section A), and `seen - published <= AGE_LIMIT`,
  where `seen` is the inventory's first sight, or the block's `posted_at` when it has none, and never
  later than `posted_at`;
- `now - seen >= HOLD_SECONDS`, `now - posted_at < ttl_days.notice`, and the block states no
  `expires_at` (the poster composes none; a block with one is not rated again);
- no id of the block is retracted (`Run.gone`), no thread carries any of its ids under the product's
  name or a former one, no notice still held has one, no journaled or withheld work names them (`busy`,
  learning nothing), and no candidate of this run names them (the run's input and deferred candidates, by id before admission and
  by id and aliases after).

**Order and cap.** The eligible keys, sorted, are a ring; the run starts at `(now // 3600) % n` and
takes the first `RENOTICE = 2` (each a different one). In `n` hourly runs every eligible notice is read
twice, once first and once second, so none is always behind another's requests (the plan review found
that a start at twice the hour leaves two of four notices always second). No turn is kept in a file.
Capacity: a notice is read at least once in its 90 days while `n` is under about 4,000, and once a
week while it is under 336. The set is the
channel products' GHSA notices of the last 90 days that were news at first sight and that a digest has
listed. Past the capacity a notice is read less often, never wrongly.

**The read.** The first id is read in a lane of its own, `notice` (`sources.LANES`), with the product's
repositories (`Run._repos`), as a thread's first id is read (m50q). The lane has the same share as the
others; two notices cost at most eight requests, and four lanes of ten stay under GitHub's 60 an hour.
No read, or fields that give notice for the product (`Ruleset.level` of that one reading): nothing more
is done for this notice, and no page is fetched.

**The page.** When the fields give more, the pointer (`Run._pointer`: the block's id, the scope's own
match text, the block's sources with their dates; `_judge_id` builds its pointers with it too) is read by
`rules.evidence` through a page fetch of the pass's own: a URL the run already fetched is served from the
run's cache, and at most `RENOTICE_PAGES = 2` new ones are fetched for each notice, counted apart from
`MAX_RUN_PAGES` and kept apart from the run's cache, so one notice cannot spend the other's.
Admission ran before and loses none; the pass is never starved by it. The evidence must be a repository
advisory page (`structured`) whose GHSA id is the first id. Anything else (a failed fetch, a page that
does not parse, another id): nothing is done, and the notice comes round again.

**The candidate.** `admit`'s builder is split out as `Run._admitted(c, scope, ev, read)`: the aliases the
page assigns, the kept sources, the title, the fix and range, the readings. `admit` calls it and keeps
its own side effects (`confirmed`, `boxed`, the 3qyq retry). The pass calls it with the `notice` lane's
read and has none of them.

**The level, by fields alone.** The candidate must carry one `ghsa` reading whose `ghsa_id` is the first
id. It is rated by `rules.level_for` on a copy with `advisory_severity`, `trojanized`, `injection_exec`
and `exploited` cleared and `source_ok` false, so the prose clauses return notice and the level is what
the reading gives, held by the action rule (9kgk) as any root's. A notice here ends the work. The root's
prose floor is recorded as notice: its level rests on fields, and the recompute may lower it by ny5g's
rules when the fields come to state less.

**The whole notice, or nothing.** Every id of the block must be one the page assigns. A notice that
holds other advisories (a fix group listed as one notice, faxq) is not raised: the root would cover its
first advisory alone and take the group's inventory key with it. Said in the README as a limit.

**The checks again, with every id a source gave.** The ids the page assigned and the ids the reading
names (`Read.names`: a CVE GitHub assigned since) are checked as the block's were: retracted, a thread,
a held notice, journaled work, a candidate of this run. Any of them ends the work. A notice a thread
carries under another first id stays as it is. The root's journal item carries all of these ids, so the
thread keeps the reading's among its ids (never published), and a second listed notice whose reading
names the same CVE finds the thread.

**The root.** `plan_new`'s tail (wording, `compose.root_post`, the claim, the Japanese body, the items
per channel) becomes `Run._root_items`, which `plan_new` calls for a level above notice and the pass
calls directly. The pass never calls `plan_new`, `hold`, `defer`, `saw`, `_lapsed`, `_end`, `_rate`,
`_thread_for` or `plan_known`. It posts its own root and joins no thread by its fix (btqg): a joined
advisory's ids are never published, so the catalog entry could not be resolved to the thread. `enqueue`
journals and sends the items as any root's. A refused or failed send is the journal's from there
(jsje); the next run's `busy` check keeps the pass from planning the notice again while it waits.

After the root is recorded, the snapshot of the same run finds the thread under the notice's key
(`<product>|<id>`), where a thread wins over a notice, and the catalog lane posts the block at its new
level. A notice still held is retired by the next digest as posted (`_posted`), and the digest lists the
root.

One line on stderr names each notice raised. The summary line is unchanged.

### C. Documents

README (the poster's section on notices and the catalog lane) and the changelog's Unreleased entry.

## The eight findings

1. **First sight.** Kept for new notices in the inventory's `seen` (section A), read from the record
   `plan_new` and `saw` already keep, under whichever id of the notice it was made; a notice first seen
   on day 6 and composed on day 8 is judged from day 6. For a notice listed before this change, and for one whose first sight the `waiting` map did not
   hold (the map half full, or the record older than a week when the notice was composed), the block's
   `posted_at` stands in. It is never earlier than first sight, so the only error is that a notice
   composed more than a week after its publication is treated as old. Said in the README.
2. **The age decision survives a later sighting.** The pass decides from the inventory alone: the
   earliest publication date and the earliest first sight it has kept for the key (section A), which a
   later block under the key cannot move. No collector record and no fix
   group takes part: the pass skips a notice any candidate of the run names, and its pointer is never
   merged (`ledger.merge` ran before it; `Run.groups` has no entry for it).
3. **Fields only.** The pass does not call `_rate`. The level is computed with the prose inputs cleared,
   so no title, severity word or flag can give it. An alias learned from the page that finds a thread ends
   the work before anything is composed; `make_way` and `_clears` ran before the pass and never see the
   pointer.
4. **Nothing of a pointer persists.** The pass calls none of `defer`, `saw`, `_lapsed`, `_end`,
   `plan_new` or `hold`, and its pointer is in no fix group. It writes to the state only by journaling a
   root (`enqueue`). Criterion 3 tests the state byte for byte.
5. **`hold` and an evicted digest marker.** The pass rates only a notice a marker names and never calls
   `hold`, so a notice whose marker is gone is neither rated, held nor listed by it (criterion 2). What a fresh collector sighting does
   once a marker has left the 5,000 kept is unchanged by this issue: it is held and listed again. The
   drafted fix, `hold` treating every inventory key as known, was weighed and left out: the inventory
   keeps the block of a notice a retraction split (9je7), of an unlisted lead (8ke5) and of a retired
   thread (z360), and each of those rules holds a notice again on purpose. It is filed as a follow-up
   with the three cases.
6. **A notice a fix group puts under another thread's first id** keeps its own catalog key at notice. The
   pass leaves it (a thread carries it). A catalog reader resolves by aliases: ai-tools-alerts#8nb4.
7. **Scheduling and failure.** Criterion 4. The inventory is read before the ledger lock is taken, so
   `catalog.py`'s contract stands; its docstring says who reads the file and when, and a test asserts the
   lock is free at the read.
8. **A duplicate root after a lost acknowledgement** with no usable mirror for 72 hours is jsje's rule
   for every root. The pass adds no send path: its root is journaled and sent by `enqueue` and settled by
   `settle`.

## Alternatives considered

The two designs above. Also:

- **Join the open thread of the same fix (btqg).** Rejected: section B, "The root".
- **A turn file for the rotation, as admission's.** Rejected: one more file, for an order the clock gives.
- **Read every eligible notice each run.** Rejected: unauthenticated requests are 60 an hour for the
  address.
- **Take pages from the run's 40.** Rejected: admission could use them all every run.
- **Keep first sight in the held entry.** Rejected: 0.8.6 refuses a state file whose held entry has a key
  it does not know.

## Blast radius and rollback

- Poster only. At most 10 more requests to `api.github.com` a run (40 in all), at most 4 more page
  fetches, at most 2 more roots a run. Under the ledger lock, in the worst case: 20 seconds for the
  lane, 10 a page, and for each root what any root costs (a send per channel with the transport's
  deadline, a wording call inside the run's 60-second wording budget). A send that stops ends the run's
  English work there, as a stopped send of any root does: the recompute and the digest wait for the next
  run.
- A root the pass posts for a GHSA id that has a published CVE alias and only a vendor's entry is raised
  by the recompute and never lowered by it: m50q's stated limit, unchanged.
- Wording: the pass's root takes the model headline as any root does (c6ak), inside the same budget; a
  refused key turns wording off by the hold that exists today. No new condition.
- A root the pass posts is an ordinary thread: renewed, recomputed, lowered by ny5g's rules.
- `admit` and `plan_new` are refactored without a change of behaviour; the existing tests cover them.
- No wire format, schema, manifest, ledger or state-file change. The inventory file gains an optional map.
- Rollback: install 0.8.6. Roots already posted stay.
- Release: nothing beyond the tag and the installs. A comment on ai-tools-alerts#r5jw says that the first
  hourly runs after the install rate the listed notices again, and that Hermes GHSA-8hwc-9vw4-p6q9 is
  expected to post at high.

## Open questions

None that a person must answer.

## Size

About 180 lines of code and 280 of tests, under the 600-line guide; the follow-up of finding 5 is the
only part left out.

## Review dispositions (design review, fresheyes, gpt-6.2-sol high, snapshot 4f54f36)

Five findings rated BLOCKER, nine SUBSTANTIVE.

1. BLOCKER, a duplicate root after a lost acknowledgement: rebutted. It is jsje's decided rule for every
   root, and the issue's own finding 8 says this change must add no send path and need not change it.
2. BLOCKER, "nothing in the state when it posts nothing" against a journaled root whose send fails:
   fixed (criterion 3 now says "plans no root", with a test of a failed send).
3. BLOCKER, the age decision is not durable against a later block with a later date: fixed (the
   `published` map, section A).
4. BLOCKER, raising the first advisory of a listed fix group takes the group's inventory key: fixed
   ("The whole notice, or nothing").
5. BLOCKER, ids the structured reading names are not checked: fixed ("The checks again").
6. SUBSTANTIVE, first sight recorded under an alias: fixed (section A).
7. SUBSTANTIVE, with two notices the second can starve: fixed (the order alternates; pages per notice).
8. SUBSTANTIVE, capacity: stated ("Order and cap").
9. SUBSTANTIVE, the pass reached held notices: fixed (a digest marker is required).
10. SUBSTANTIVE, CVE-first notices are excluded: kept, and said. The issue's draft excludes them and
    ai-tools-alerts#92pz decides what ties to a CVE first id.
11. SUBSTANTIVE, the lowering limit beside a vendor's entry: acknowledged under Blast radius.
12. SUBSTANTIVE, wording's hold: rebutted. It is c6ak's for every root; the pass adds no condition.
13. SUBSTANTIVE, publication time under the lock: stated under Blast radius.
14. SUBSTANTIVE, the snapshot commit's message: rebutted. It is a dangling commit for the reviewer.

After the plan review (fresheyes, gpt-6.2-sol high, snapshot b7bd359) the design changed in four places,
each marked above: the rotation, the `expires_at` condition, the held-notice check on every id, and the
thread keeping the ids its reading names. The plan's own dispositions are at its end.

After the code review (fresheyes, gpt-6.2-sol high, head 8a696444) five things changed, and the plan's
end lists them: the inventory is one read of its file; a block that loses a merge still dates its key;
every primary source's date counts, not only a URL ending in the first id; the advisory's own page is
read first of a notice's sources; and the pass posts no root when the reading is too large for a claim.
