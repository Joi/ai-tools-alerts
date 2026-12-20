# z3bp: a relay-bot lowering stays applied while a lower one waits

Issue: ai-tools-alerts#z3bp. It unblocks ai-tools-alerts#1qdg (the poster lowers OpenSSH again).

**Two parts, landed separately** (decided after the spec review, 2026-12-20; its findings and what was done with each are at the end):

- **Part 1, the memory of a refusal** (ai-tools-alerts#ha3b; built first). What this machine's check has read against a thread's lowerings is remembered with its level and its time, independently of the thread's current offer. `aitools_alerts/state.py`, `verify.py`, `cli.py`. It changes single-lowering threads in four named ways and is tested alone.
- **Part 2, the fallback rule** (ai-tools-alerts#z3bp). The replay keeps each level's replies, and a reader stays at a level whose reply has stood. `aitools_alerts/pull.py`, `cli.py`, `mirror/export_mirror.py`, `poster/signer.py` (one line), `spec/wire.md`. It rests on Part 1.

No wire, schema or ledger change in either part.

## Problem

A relay-bot thread has one published lowering at a time (`Thread.offered`, its reply `offered_by`). When the bot publishes a second, lower one, `pull._bot_reply` replaces the first, and `pull._level_standing` shows the widest state until the new one applies. A lowering the member's check cannot settle applies after 72 hours of signed checkpoints, so for those 72 hours the thread shows a level above the one it showed the day before.

OpenSSH (CVE-2026-123158) is the case: root at critical with no claim, lowered to high on 2026-11-24, and its sources now support notice. A lowering to notice cannot be confirmed for a root with no claim (`verify.claimed`), so every reader that matches stock OpenSSH would show critical for 72 hours. The poster's below-widest hold (`recompute.below_widest`, v0.8.3) avoids that by never lowering the thread again.

The first design (branch 1qdg-out-and-nameless-threads-lower, commit 0077f83) kept each replaced offer and asked the check about each. Its review found eleven things a sound rule must answer. The section "The eleven findings" says where each is answered.

A rule that keeps two levels of one thread needs a memory of refusals that knows levels. Today's memory is the root's id in `State.refused`: no level, no time. The review of this spec also found four defects in that memory that exist on main today and that a second level would make worse. Part 1 mends the memory first.

## Scope of the guarantees

These govern what `pull.standing` decides from relay-bot lowerings. They do not govern:

- **Expiry.** `pull.active` ages a claimed thread below the level `standing` gives, as today.
- **A curator's hold.** While one is in force the thread is as the curator left it and the hold's own question decides, as today. A curator's title fix on a thread at a stood high shows it at the curator's state, critical, for the hold. The curator role is unused on the feed.
- **A clean reader against a continuing one.** A continuing reader that remembers a refusal shows more than a clean one for as long as its reads fail. That is the memory working.

## Part 1: the memory of a refusal

### What is wrong today

1. **An older confirmation ends a newer refusal.** A cached result is keyed by the advisory's content and the level asked, so two channel copies share one. A confirmation of notice read yesterday for one copy, still inside `FRESH_S`, confirms the other copy's lowering to notice today, though this machine read critical support for that copy an hour ago. Freshness is an age; nothing orders the two reads.
2. **The wait can be over in the command that ends the refusal.** While a thread is refused its reply's time is set to the checkpoint's at each run. When the refusal ends, the time is the last run's. A machine that was off for three days applies the lowering in the same command.
3. **`pull` alone forgets an omission** (not fixed here: ai-tools-alerts#nrwt). `aitools-alerts pull` accepts a checkpoint without bringing the record of waits up to date. A checkpoint that omits a reply, then one that lists it again, both taken by `pull`, leave the old time in place.
4. **Support the reader has read for the alert it shows is not counted.** Once a lowering to X has applied unchecked, the sources are also asked about the thread as shown (`cli._judged`: the widest state at X). That question and the lowering's question pick aliases differently, so one can read critical while the other reads less. Today the thread stays at X beside a line that says the source supports critical.
5. **A refusal is recorded only while the checkpoint lists the reply.** The check is asked either way, so the refusal is printed and not remembered.

### The record

`unverified.json` gains `refusals`: `{root id: [level, at]}`. `level` is the highest level this machine's check has read a source support for the thread while a lowering of it was published; `at` is the time of the cached result that showed it (`held["at"]`, this machine's clock as the source check reads it). One entry per stored relay-bot thread at most, so the record's bound holds; the loader checks the shape and the bound as for the other keys.

- A record written before this change has no such key: it is read as holding none.
- **A root's id in `refused`** (a 0.8.5 record) carries no level. It is moved as `refusals[root] = ["critical", now]`, the top level, whatever the thread shows when it is moved: the result does not depend on the order of the move and a later raise. `now` is this machine's clock, so only a later read can bring it down. It refuses from the first command on, moved or not (`_floors` reads the old id as the top level). The id leaves `refused` at the first run under a checkpoint; `refused` keeps the narrowing keys and marks, unchanged.
- A 0.8.5 reader run on a record with the new key calls it damaged and starts it again: every wait restarts and every refusal is asked again. Earlier additions to this file (`supported`, `probation`) behave the same on a downgrade.

### The evidence and the update (`cli._note_offers`)

For every stored relay-bot thread whose offer a relay bot published (`offered_by` is set), at each run, with or without a checkpoint and whether or not the checkpoint lists the reply:

- `to`: the level the offer brings the thread to: the offer, and notice for a withdrawal (also on a thread that stands at notice).
- **Support read** (`verify.support`): the highest `source` among the `below-source` products of the cached results of the lowering's own question (`at_level(widest, offered, claimed)`) and of the thread's states as the reader judges and shows them (`cli._evidence`): the widest state, the state as posted and, with a published narrowing, the narrowed list, each at `to` and at the level it stands at. Counted when above `to`, with the time of the newest result that shows any support above `to`. A `below-source` result stands at any age, as today. A result counts only when it is of the state's own products.
- **Allowed** (`verify.allowed_at`): a fresh result of the lowering's question that confirms it, or that rests on whole reads of authorities giving no more. With the time of that result.

Then, with `mem` the thread's entry:

1. Support read: the level becomes the higher of the two, and the time the later of the two. Neither ever moves back while support is read.
2. With no support cached, and `to` below `mem`'s level: an allowing result **read after** `mem`'s time, under a checkpoint issued no earlier than that read, brings the entry down to `[to, that time]`. When `to` is notice the entry is removed. A result read at or before `mem`'s time changes nothing; nor does any result while the stored checkpoint is older than the read.
3. An offer at or above `mem`'s level changes nothing, confirmed or not. So a bot that returns to high, has that confirmed, and then offers notice again meets the same refusal.
4. Nothing else touches it: not a failed read, a lost cache, a turned-off check, a raise, a new reply, a reply the checkpoint stops listing, or a thread with no offer for a time. The entry goes when the thread is no longer stored.

The entry refuses every relay-bot lowering of the thread to a level below its level, and of every thread with the same widest state (a channel copy), whether or not that copy has an entry and whether or not the entry's own thread has an offer just now. Copies' entries come down together, on one read after the latest of their times. Where no relay bot's offer stands on any copy the memory holds nothing, so a curator's lowering is judged by the check as it reads.

**While an entry is held, the sources stay asked about the thread's lowered states** (`cli._lowered`, added to what `_matches` asks). Without this a result that refused the lowering would drop out of the cache as soon as the thread returned to its widest level (the cache keeps current states only), and the next confirmation of the question would apply the lowering again: the thread would alternate. With it, the support is read again each day and the entry ends on a read.

**Clocks.** The times are those of the source check's runs, this machine's clock at the start of a run. A later run's result is a later read. Two runs that overlap (each lasts 30 seconds at most) are ordered by their starts; the source is taken not to have changed between them. A time after the clock (the clock was set back) is restated as now in the entry, but only when no cached result is dated after the clock: such a result may be older than the refusal, and it is read again at the next run (`verify._due`). When the entry is restated, every cached result is no newer than its time, so only a result written later can end it. A reader whose clock runs ahead of the checkpoints' by more than the checkpoints' interval ends no refusal (rule 2's checkpoint condition): too high, the safe side, as for a probation. One limit is accepted: the source check writes its results without the state lock, so a run that overlaps a clock set back can write a result dated after the clock back into the cache after an entry was restated. A clock set forward only makes entries older, which later reads then end as they should.

**Concurrency.** The record is rewritten under the state lock from what is on disk then, as before. Support this command read before it had the lock, and support its own source check returned (kept in memory, saved or not), is carried into that rewrite (it only raises entries), so a result another command's run has replaced on disk, or one that could not be saved, still refuses. A come-down is never carried in: it is decided under the lock, from the results on disk.

### What the memory does

- **No wait runs.** The reply's time is set to the checkpoint's while the entry refuses its level, as today.
- **The wait starts when the refusal ends.** In the run that brings the entry down, the reply's time is set to the checkpoint's once more, and that checkpoint is no older than the read (rule 2).
- **No cached answer applies a refused lowering.** `cli._Check` holds, per widest state, the entry's level (`_floors`; channel copies share it, the higher counts). It answers None where the cache would answer True for a level below it, at any age of the result. So `pull.standing` cannot apply a lowering the memory refuses, and `verify` and the source lines report by the same check. False is unaffected. `verify.lowering` itself is unchanged.
- What `_note_offers` returns leaves out a refused reply, as today.

### `pull` alone

Not in this change. Defect 3 needs the record of waits pruned in the same step that accepts a checkpoint (pruning after it is lost when the command dies between the two), which is a change to `pull.fetch`'s save order and its own tests. It is filed as its own issue (see the plan review below).

### Part 1 tests

`tests/test_refusal_memory_cli.py`, against a served mirror with the real verifier over a fake network; `tests/test_withdrawn.py` for `verify.support` and `verify.allowed_at`; `tests/test_unchecked_lowering.py` for the record.

1. The entry is `[level, time of the read]`; higher support raises the level; lower support later leaves the level and moves the time on.
2. Confirming a lowering to high leaves the entry; a later offer of notice with every read failing is never applied, past 72 hours and more.
3. A fresh cached confirmation older than the entry applies nothing, through 72 hours and more; a read after the entry brings it down to the level allowed, and the lowering applies.
4. A refusal does not end under a checkpoint issued before the read that ends it; under the next checkpoint it ends, the 72 hours start there, and the lowering applies at 72 hours and not one second earlier.
5. Support read for the alert as it shows once lowered refuses the lowering, and that state stays asked about.
6. Two channel copies: each root has its entry and each reply its time (asserted per root id).
7. A 0.8.5 record with the root's id: moved as the top level, refuses with every read failing, and comes down on a later read.
8. The time never moves back and never passes the clock (three cases).
9. Support a command read is kept when the results on disk have changed before it has the lock; with no check nothing is read; a command with no checkpoint remembers.
10. The record round-trips; a damaged `refusals` is "damaged"; a record without the key loads; the bound.
11. Every existing test of `State.refused` for a lowering is restated against `refusals`.

## Part 2: the fallback rule

### 1. What the replay keeps (`pull._Hold`, `pull._bot_reply`)

Levels are ordered withdrawn < notice < high < critical. `withdrawn` is the relay bot's withdrawal (`wire.WITHDRAWN`), below every level.

`_Hold` gains `lows`: for a level below the widest state's, the first and the newest relay-bot reply since which the bot's word has stayed at that level or below (one id when they are the same reply). At most three levels, two ids each. `_bot_reply` keeps it:

- **A level-only lowering to q.** Every entry below q is removed. The entry for q is created with this reply, or gets it as its newest. Each entry above q gets it as its newest.
- **A withdrawal.** The same with q withdrawn; and an entry for notice is created with this reply when there is none and the widest state stands above notice. A withdrawal the check does not confirm is already read as a lowering to notice from its reply (spec/wire.md, "A withdrawal").
- **A block that applies and names a level** (the widest state's level, or a raise). Every entry is removed, with `offered`, as today.
- **A curator's retraction, `level:` line, or patch that names a level.** Every entry is removed. Each already replaces `offered` and clears `offered_by`. A curator's reply that names no level starts a hold and leaves the entries (see "Scope of the guarantees").

`offered` is the bot's newest word, as today. `offered_by` is the first reply of its entry. So a level the bot returns to after going lower keeps its first reply: critical, high (R1), notice (R2), high (R3) leaves `offered` high and `offered_by` R1.

An entry is created only for a level a reply named, and for notice by a withdrawal. A lowering to notice creates no entry for high. A thread lowered once has one entry of one reply, and everything about it is as after Part 1.

**Why two replies.** A wait counts only while a checkpoint lists its reply. Were only the first kept, a checkpoint that omitted it and listed the newer one would leave a continuing reader at the widest level for good while a clean reader, which never stored the first, went down. With both, the level stands when either has stood. A reply between the two that alone is listed gives the continuing reader a longer wait than a clean one; that is the safe side.

`Thread` gains `fallbacks`: `((level, (reply ids)), ...)`, lowest level first: the entries above the offer and below the widest state's level. `pull.unchecked(t)` lists what may apply without the check's confirmation, lowest first: the offer with its entry's replies when a relay bot published a level, then `fallbacks`. For a withdrawal it is `fallbacks` alone, whose first entry is notice.

### 2. What a reader shows (`pull._level_standing`)

A curator's hold in force is decided as today. Otherwise, with `said = check(widest, offered, stated)`:

- `said` is True: as today.
- Otherwise each entry of `pull.unchecked(t)` is tried from the lowest level up. An entry applies when one of its replies has stood 72 hours in `since`. The first that applies sets the level.
- None applies: the widest state, as today.

`refused` is the offer when `said` is False; `waiting` is the lowest entry's level when it did not apply and `since` holds one of its replies; both as today.

**The memory decides what is refused.** Part 1's entry refuses every level below its level: `_note_offers` leaves those entries' replies out of `since` and pins their times, each level by itself. Its evidence is extended to every entry: the lowering's question, and the shown-state result at each entry's level. `pull.standing` called with a check and no memory (a test, another caller) blocks every entry when `said` is False.

**The check never confirms a fallback.** It applies by having stood. The cached result is the judgment at the offered level, and its per-product `why` does not say whether the same reads would confirm a higher level (`judge` returns `match` before it looks at whether every source may lower). Asking about the higher level too would be a second question answered by another run. Cost: a reader whose check confirmed the first lowering less than 72 hours before the second shows the widest level until the first reply's 72 hours are over.

**A withdrawal.** Confirmed, it hides the thread. Not confirmed, its notice reading is the notice entry, then the higher entries. So critical, high (R1, stood), withdrawn (R2), support read at high: the withdrawal is refused and the thread stays at high.

### 3. The record of waits (`pull.offers`)

`offers` keeps a time for every reply of `pull.unchecked(t)`, beside `offered_by` and `narrowed_by`, under today's condition: the checkpoint lists the reply and the root. A reply no entry names any more is dropped.

**A pending lowering that is replaced matures.** high (R1) listed at T, notice (R2) at T + 10 hours: high applies at T + 72 hours while notice waits until T + 82. Intended: the 72 hours are the time in which the bot can take a statement back and the member's check can contradict it. A lower lowering takes nothing back; the bot's word has been "high or lower" since R1. A key that wanted notice unchecked gets it no sooner than by posting notice alone.

### 4. Probation

`barred` is judged per reply, as today: its signer's key or the root's. A barred reply does not count; the entry's other reply still can.

### 5. Channel copies

Each copy is its own thread with its own entries, waits and memory. When their levels differ (one copy's reply listed later), the CLI lists each copy and says so once, and the mirror page's row takes the higher copy, both as today. Tests assert both with staggered replies.

### 6. The mirror page and the signer

- `mirror/export_mirror.py` calls `pull.standing` with no check and its own record, so it gains rule 2. Its reply-to-root map, which decides what the record carries over, is built from `pull.unchecked(t)` as well as `offered_by` and `narrowed_by`.
- `poster/signer.py` lists a thread by its core events when a reader builds the same thread from them (`_reads_alike`, every field). The core holds every reply that names a level; a withdrawal names none and can be left out, and the replay then gives another `offered_by`. `_core` takes withdrawals too. Without it the signer would fall back to listing every event of such a thread, or sign nothing when they do not fit. A test builds the checkpoint of a thread with a withdrawal followed by a level.

### Part 2 tests

1. Replay: the entries after each sequence above and of finding 8; a curator's retraction, `level:` line and patch clear them; a title-only curator reply does not; a raise clears them. The existing assertion for withdrawn then notice changes to the withdrawal's reply.
2. Standing: critical, high stood, notice waiting gives high with `waiting` notice; then notice.
3. Both orders of withdrawal and notice; a confirmed withdrawal hides, and a later level shows the thread again.
4. A replaced pending lowering matures at its own 72 hours.
5. A checkpoint that omits the first reply and lists the newest: the level stands by the newest reply's wait. Omitting and restoring through `pull` alone.
6. CLI, real verifier: high stood, notice refused while the source supports high: `run --json` shows high and `lowering_refused` notice. While it supports critical: critical. The shown-state result at high reading critical: critical.
7. CLI: a lowering refused, replaced by a lower one, every read failing: nothing applies.
8. CLI: probation of one reply's signer and of the root's.
9. CLI: a refused narrowing stops no fallback; a refused lowering stops no narrowing.
10. CLI and mirror: staggered channel copies.
11. CLI: a clean and a continuing reader on one feed.
12. Mirror: the record keeps a fallback's time across runs.
13. Signer: the checkpoint of a withdrawn-then-level thread.
14. `tests/test_wire_compat.py`: a feed with two lowerings; every released reader shows the level this reader shows or higher.

### Part 2 as built (its own run, 2026-12-20)

Part 1 changed after this section was reviewed: the memory is shared by channel copies and refuses inside `cli._Check`. Four points of Part 2 are settled against the code as it landed; where they differ from the text above, these govern.

1. **One field.** `Thread` gains `lows` in place of `fallbacks`: `((level, (reply ids)), ...)`, lowest level first, every entry for notice and high that the replay holds while a relay bot's word stands. The entries below the bot's newest word are removed as it is said, so `lows` is exactly `pull.unchecked(t)`: the offer's entry first when the offer is a level, then the levels above it. The entry for `withdrawn` is kept in the replay only (it gives `offered_by`); a withdrawal applies nothing by standing.
2. **The check is told whose lowering it is asked about** (the note on the issue from Part 1's delta review). `cli._Check` answers a question in two ways: called, it holds a confirmation back where the memory refuses (as since Part 1); `check.plain(...)` is the cached answer alone. `pull._level_standing` asks `plain` when the offer is a curator's (`offered_by` is None) and for a hold's own question, and the held-back answer only for a relay bot's offer. A check without `plain` (a test's function) is asked as before. So the memory of one channel copy's relay-bot lowering no longer holds a curator's lowering on another copy.
3. **The memory reaches `pull.standing` through the check.** `check.floor_of(widest state)` gives the level the memory holds, or None. An entry below it does not apply, whatever `since` holds (the CLI also leaves its replies out of `since` and pins their times, so the wait starts when the refusal ends). When `said` is False and the check has no memory, or its memory holds nothing for the thread, no entry applies. When `said` is False and the memory holds a level, the entries at or above that level apply by standing, and never the offer's own entry.
4. **`pull` alone** (test 5, second half) is built here, in the form ai-tools-alerts#nrwt specifies: `pull.fetch`, under the state lock it already holds, drops from the record of waits every reply the accepted checkpoint does not list with its root, and saves the record before it stores the checkpoint. The first plan left it to #nrwt; the plan review showed that a kept level would then stand by a reply's old time where 0.8.6 shows the widest level.
5. **A third witness for the lowest level.** The replay also keeps the first reply of the bot's newest word as it was said again and again (`_Hold.run`), which is the one reply a reader to 0.8.6 waits on, and lists it in the lowest entry of `lows` between the first and the newest. So wherever that reader has finished a wait, this one has too. Three ids at most for the lowest level, two for the other.
6. **Evidence against a level that stood.** The question of each higher level the relay bot named stays asked (the same ids: no request more), and its cached result is evidence beside the others: support it shows refuses that level. It confirms nothing. A cached confirmation of the alert at its widest level (`match`) is not counted: see the plan review below.
7. **Channel copies with different offers.** In `_note_offers` the support of every thread is read before any memory comes down, and a memory does not come down in a command that read support against any copy of the same widest state. The order of the threads decides nothing.
8. **A curator's lowering beside a memory.** `check.plain` confirms a curator's lowering below what the memory holds only by a result read after the memory's time (`_Check.at`, the latest of the copies' entries; a memory with no time, from a record written before Part 1, is never passed). An older answer, still fresh, confirms nothing against a newer read.
9. **A reply two levels rest on.** The record holds one time per reply. A reply that is a witness of a level the memory refuses is held with that level (its time is set to the checkpoint's at each run), also where a higher level the memory allows rests on it: that level then stands only by its other reply. Too high, the safe side; it ends 72 hours after the refusal does, or when the other reply is listed.
10. **The signer's core** takes a thread's withdrawals only when a reader does not build the same thread without them, so a withdrawal a later raise made obsolete is not added to the must-list.
11. **The mirror's row** of two channel copies takes the higher level also when the higher copy has no lowering pending at all.

## The eleven findings

| # | Finding | Answer |
|---|---|---|
| 1 | `State.refused` holds a root id, not a level | Part 1: the memory is the support read, with its time, thread-wide and independent of the offer. |
| 2 | Kept levels are never asked; `verify.run` drops their results | No kept level is asked. A fallback applies by standing; the memory, which outlives any result, refuses it. |
| 3 | Answers at different levels disagree | One question confirms. Any support read blocks, and a confirmation counts only when read after it. |
| 4 | Withdrawal then notice; alternation | Part 2 section 1: both orders keep the notice entry. Three levels, two ids each, however often the bot alternates. A withdrawal hides only while it is the newest word and confirmed. |
| 5 | Curator actions; reply ids | Part 2 section 1. Entries are written only in `_bot_reply`. |
| 6 | A superseded pending offer matures | Part 2 section 3. |
| 7 | The mirror drops kept timestamps | Part 2 section 6. |
| 8 | A return to high; an intermediate raise | Part 2 section 1. A return to a level the bot named, with nothing above it since, keeps that level's first reply. A raise to a level below the widest removes the entries below it. A return after a withdrawal to a level the bot had not named (critical, withdrawn, high) starts a new wait at the widest level, as today: the reader does not read a withdrawal as a statement about high. |
| 9 | A clean reader gains nothing | "Scope of the guarantees". A clean reader starts every wait at its first checkpoint: the widest state for 72 hours, or what its check confirms, then the lowest level. |
| 10 | Tests | Both test lists. |
| 11 | Old readers | Below. |

## Old readers

Nothing here changes a reader already installed. What each shows when a thread is lowered a second time, to a level its check cannot confirm, with every reply listed throughout; read from the tags:

| Reader | A second, lower relay-bot lowering |
|---|---|
| v0.1.4 to v0.1.8 | Skips every relay-bot lowering. The thread stays at its root's level. |
| v0.2.0, v0.2.1 | Keeps the newest lowering and applies it only when its own check confirms it. The thread returns to its root's level and stays there. |
| v0.3.0 to v0.8.5 | Shows the widest level for 72 hours of checkpoints, then the lower one. |
| With Part 2 | Stays at the level it showed. |

The release notes carry this table. The issue names v0.1.4 to v0.1.7 and v0.2.1; the tags show v0.1.8 skips lowerings too and v0.2.0 behaves as v0.2.1. When the poster may lower OpenSSH is ai-tools-alerts#1qdg's decision, after the release (ai-tools-alerts#189y).

## Blast radius and rollback

- **Part 1.** A member sees a difference only where the list under "What is wrong today" applies; each shows the same level or a higher one, except that a refusal the reply's checkpoint did not list is now remembered. The record gains a key; a downgrade restarts it (above). Rollback: install 0.8.5.
- **Part 2.** Only a thread with two or more relay-bot lowerings, or a withdrawal beside a lowering. None exists today: the poster's hold prevents it. The signer lists a withdrawal reply it could leave out before.
- **Release.** Not in this change. A comment on ai-tools-alerts#189y says what the release session must do, and that it releases both parts together or Part 1 first.

## Alternatives considered

- **Keep each replaced offer and ask the check about each** (the first design). Two questions answered by different runs.
- **A lowering to L counts for every level above L.** Then critical, withdrawn, high would not return to critical. Rejected: a single refused lowering to notice would apply at high after 72 hours when the check has read support at high, and spec/wire.md says a refused lowering does not apply. That lowers a safeguard.
- **Let the check confirm a fallback.** Rejected in Part 2 section 2.
- **Keep the memory in `refused` as a hash of root and level.** No shape change, and a 0.8.5 reader would drop only the key. Rejected: it carries no time, so an older confirmation still ends a newer refusal.
- **Step the memory down to the support a whole read shows** (critical remembered, high read whole). Rejected: a `below-source` result does not say its reads were whole or its sources may lower. The memory goes only when a result at the offer's level clears it.
- **Poster only: never send a second lowering.** That is the hold in place; it strands OpenSSH at high.

## Size

Part 1: about 200 lines of code and 400 of tests as built. Part 2: about 150 of code and 350 of tests. Each under 600 with its plan and run record.

## Spec review, 2026-12-20

fresheyes gpt-6.2-sol high, run 20261220-152111-f813a0, on snapshot 4203faf9: 2 BLOCKER, 11 SUBSTANTIVE.

| Finding | Disposition |
|---|---|
| B: an older confirmation overrides a newer refusal (shared cache result) | Fixed: Part 1; after the plan review the entry itself refuses in `_Check`, and its time orders only the come-down. |
| B: the reader can show high beside its own critical result (the shown state's question) | Fixed: the shown-state result is evidence, Part 1 and Part 2 section 2. |
| S: returning to high erases a refusal of notice | Fixed: the entry does not depend on the offer. Part 1 test 6. |
| S: the update skips unlisted replies and a withdrawal on a notice thread; `max` blocked the step down; what proves a ceiling | Fixed: updated for every thread with a relay-bot offer; the partial step down is dropped (Alternatives). |
| S: an omission accepted by `pull` leaves the old time | First fixed in Part 1; after the plan review split out as ai-tools-alerts#nrwt. |
| S: a wait can be over in the command that ends the refusal | Fixed: Part 1, the time is set again in that run. |
| S: the first reply displaces a later listed one; the signer | Fixed: Part 2, two replies per entry; `_core` takes withdrawals. |
| S: curator holds against the continuity promise | Fixed: "Scope of the guarantees"; a title-only reply leaves the entries and is tested. |
| S: two channel copies, staggered | Fixed: Part 2 section 5 and tests. |
| S: guarantees need scope (expiry, clean against continuing, downgrade) | Fixed: "Scope of the guarantees"; the downgrade now restarts the record. |
| S: tests missing | Fixed: both lists; the compatibility fixture; the old-reader row is qualified. |
| S: split | Done: two parts, ai-tools-alerts#ha3b first. |
| S: the snapshot commit's subject | Rebutted: a dangling commit made for the review (`git commit-tree`), on no branch and never pushed. |

## Plan review, 2026-12-20

fresheyes gpt-6.2-sol high, run 20261220-153323-05c96e, on snapshot 4bdcafea, read the plan with this spec's Part 1: 7 BLOCKER, 10 SUBSTANTIVE. The rules of Part 1 above are the rules after it. The first draft ordered cached results by time inside `verify.lowering(after=)`; that is gone.

| Finding | Disposition |
|---|---|
| B1: an older, higher result moves the entry's time back | Fixed: level and time move separately, each only forward (rule 1; test 8). |
| B2: a confirmed return to a higher offer erases the refusal of the lower level | Fixed: an offer at or above the entry's level changes nothing; an entry comes down only to the level a read allowed (rules 2, 3; test 2). |
| B3: a newer affirmative answer goes around an entry that still refuses | Fixed: the entry itself refuses in `_Check`, whatever the cached answer and its age (test 3). |
| B4: the rewrite under the lock can drop support the command read | Fixed: support read before the lock is carried into the rewrite (test 9). |
| B5: a command whose first calculation changes nothing skips the lock | Rebutted: it is main's behaviour (`cli._note_offers` compares before locking, v0.8.5) and not narrowed here. Such a command writes nothing and shows what the record held when it started: the same output as if it had ended a moment earlier. A refusal another command saves meanwhile is on disk for every later command. |
| B6: `held["at"]` is not an order (taken before the requests, re-dated, clock changes) | Fixed where it decides: see "Clocks". A kept contradiction is re-dated forward only, which asks for a still later read. Overlapping runs are ordered by their starts, stated as a limit. |
| B7: the move of a 0.8.5 id depends on order, and a future-dated confirmation | Fixed: moved as the top level; a result dated after the clock is never fresh (test 7). |
| S8: a thread the manifest retracts (`wide` None) | Fixed: skipped in `_floors`, the move and the update. |
| S9: `check` None | Fixed: nothing is read and nothing changes (test 9). |
| S10: nothing set up without a usable checkpoint | Fixed: the support is recorded and the entry refuses with no checkpoint; only the come-down and the times need one (test 9). |
| S11: the evidence leaves out states the reader checks | Fixed: `_evidence` (the widest state and the state as posted, lowered and not); a withdrawal's floor is notice on a notice thread too. |
| S12: the prune after `pull` is not atomic, and ignores the root | Split out: ai-tools-alerts#nrwt. Removed from this change. |
| S13: restart at a stale stored checkpoint | Fixed: rule 2's checkpoint condition (test 4). |
| S14: `verify` and the source lines build a check without the memory | Fixed: `_lowering_check` gives every check the floors. |
| S15: assertions on the key set and on `refused` | Fixed: restated against `refusals`. |
| S16: `support` trusts the shape of a result | Fixed: only a result of the state's own products, and only a level it knows. |
| S17: tests (both orders, the time persisted, per root) | Fixed: tests 1, 3, 6, 8. |

## Code review, 2026-12-20

Whole branch at 163bbd0. Independent: fresheyes gpt-6.2-sol high, run 20261220-160440-cc8069: 5 BLOCKER, 4 SUBSTANTIVE. Same-model pass beside it: 0 BLOCKER, 2 SUBSTANTIVE (the first is the independent review's curator finding).

| Finding | Disposition |
|---|---|
| B: `run` and `verify` can lose support they just read (the results could not be saved, or another run replaced them) | Fixed: `_source_check` keeps what it returned (`a.got`), and `_note_offers` reads support from it into the record, before and under the lock. Test: the results cannot be saved. |
| B: a clock set back lets a confirmation older than the refusal end it | Fixed: a time after the clock is restated as now only when no cached result is dated after the clock. At that moment every cached result is no newer than the restated time, so only a result written later can end the entry. Test: the clock set back. |
| B: support read for the alert shown with a narrowed product list is not evidence | Fixed: `_bases` adds the narrowed list to the states read and asked. Test. |
| B: a channel copy with no entry of its own applies unchecked beside a copy that refuses | Fixed: a reply's wait is refused by the floor of the widest state (`_refuses(t, floors)`), which channel copies share. Test. |
| B: a thread with more than three aliases in its history can never have a refusal ended | Rebutted for this change, filed as ai-tools-alerts#gdqn. The end condition is v0.8.5's (`said is True or check.whole(...)` in `cli._note_offers` on main); the limit is the source check's `MAX_ALIASES`. Too high is the safe side and `spec/wire.md` states it. |
| S: the memory holds a curator's lowering after its hold (both reviews) | Fixed: only a thread whose standing offer is a relay bot's has a floor. Test. |
| S: a refusal that rests on a shown state's result is not reported | Fixed: `_matches` marks it `refused`, and the source lines name the support. Asserted in test 5. |
| S: two assertions miss what they claim | Fixed: the no-checkpoint test runs with no usable checkpoint under the lock too; the withdrawal test asserts `refusals`. |
| S: the plan's gate cannot run from the shared clone | Fixed: the plan names the single-branch clone. |
| S (same-model): `support` gave the time of the highest result, not the newest | Fixed: the newest time among every result that shows support. |

### Plan review of Part 2, 2026-12-20

fresheyes gpt-6.2-sol high, run 20261220-173007-e88774, on snapshot 08c1a2a3, read the plan with "Part 2" and the first four points of "Part 2 as built": 8 BLOCKER, 2 SUBSTANTIVE. Points 4 to 11 of "Part 2 as built" are the answers.

| Finding | Disposition |
|---|---|
| B: a channel copy can show high while its own check still says critical (copies with different offers, the order of the threads) | Fixed: point 7. No test reproduces the old order going wrong: it needs two cached results from different runs, and one run of the test verifier replaces both. |
| B: evidence misses a cached confirmation at the widest level, and support cached for the former lowering question | The second half fixed: point 6. The first half rebutted, after it was built and taken out: a result that confirmed the alert at critical was read while the thread showed critical, before the lowering this reader is judging, and says nothing of the sources since; the relay bot lowers because they changed. Counted at any age it would refuse every ordinary lowering of a thread this machine had confirmed, until a later read, and for good where the source can no longer be read (an advisory taken down): the 72-hour rule for a lowering nobody can check (ai-tools-alerts#tavj) would end for exactly those threads. It is main's rule for a thread lowered once, unchanged. |
| B: leaving the `pull`-only omission to #nrwt lets a kept level stand across a broken wait | Fixed: point 4, with a test through `pull` alone. |
| B: first and newest alone can wait where 0.8.6 has finished (withdrawal, notice, notice again, the withdrawal omitted) | Fixed: point 5, with that case as a test. The compatibility fixture still pulls once; the inequality over successive checkpoints is tested at the replay and the standing rule, not against each released reader. |
| B: a refusal at notice stops a high wait that rests on the same reply | Specified, not changed: point 9. One time per reply is the record's format, and the outcome is the higher level. |
| B: `plain` can confirm a curator's lowering from an answer older than the memory | Fixed: point 8, tested. |
| B: two standing tests could not pass as written | Fixed: the omission test uses a level said twice; `waiting` is not set for a level the memory refuses, with a record that holds its reply. |
| B: every historical withdrawal on the must-list can stop signing | Fixed: point 10, tested with an ignorable reply left out and an obsolete withdrawal left out. |
| S: the mirror can show the lower channel copy | Fixed: point 11, tested. |
| S: the snapshot commit's subject | Rebutted: a dangling commit made for the review, on no branch and never pushed. |

### Code review of Part 2, 2026-12-20

Whole branch at b05d4a8. Independent: fresheyes gpt-6.2-sol high, run 20261220-202048-2e45b2: 5 BLOCKER, 3 SUBSTANTIVE, 1 COSMETIC.

| Finding | Disposition |
|---|---|
| B: a withdrawal and a notice share the notice entry and its waits, and the other's cached contradiction is not read | Fixed: each keeps the other's question asked and counted as evidence (`cli._above`). |
| B: a fresh `match` at high on the kept high question, read while the thread shows notice, is not counted | Rebutted: the window is 0.8.6's for any applied lowering. The reader that shows notice learns the source has risen when the notice state it shows is read again, and that result returns the thread to high. Counting `match` was built and taken out (the plan review's table). |
| B: channel copies' memories still come down in the order of the threads | Fixed: one order, the lowest offer first. |
| B: a confirmation of the newest offer lets a barred reply of a higher level keep its time | Fixed: the confirmation excuses a barred reply of the offer's own level only. No test: it needs a second poster key. |
| B: one needed withdrawal puts every obsolete one on the must-list | Fixed, and again after the delta: the withdrawals are added and each is left out where the thread reads alike without it. Tested for an obsolete one and for one said again. |
| S: a check built outside `_note_offers` has no times | Fixed: `_lowering_check` sets them. |
| S: the refusal lines do not read the kept questions | Fixed: they read the evidence the memory is kept from. |
| S: the compatibility fixture leaves out v0.7.0 to v0.8.6 and pulls once | Half fixed: it runs v0.7.0, v0.8.5 and v0.8.6 too. Successive checkpoints against a released reader need a harness that drives its CLI through several pulls; the inequality is tested at the replay (the reply 0.8.6 waits on) and at the pull's prune. |
| C: `spec/wire.md` omits the third reply and words the clearing loosely | Fixed. |

Delta of the fixes: fresheyes gpt-6.2-sol high, run 20261220-203107-d954fc, on b05d4a8..e59e7ac with the standing rebuttals: 3 findings it calls blocking, none of a rebuttal. Disposed of without a further pass.

| Finding | Disposition |
|---|---|
| The highest offer first stops a notice allowed by the same run (one run, one time) | Fixed: the lowest offer first. A read that allows it allows the higher. |
| A withdrawal's cached contradiction is under another key once a notice with no claim changes what the claims cover | Fixed: each kept question is read as evidence under both keys. |
| A withdrawal said again is still put on the must-list | Fixed: left out where the thread reads alike without it; tested. |

### Delta review of the fixes

fresheyes gpt-6.2-sol high, run 20261220-161633-7c0e8e, on 163bbd0..57be1e6 with the standing rebuttals: 0 BLOCKER, 6 SUBSTANTIVE, 1 COSMETIC. No rebuttal was overturned. Disposed of without a further pass.

| Finding | Disposition |
|---|---|
| S: support the command's own source check returned can still be lost when the offer changes before the lock | Fixed: what was read of the threads as first checked is carried through the rewrite beside what is read of the refreshed ones. |
| S: a copy's entry stops holding the other copy while its own offer is withdrawn | Fixed: channel copies share the memory. The floor of a widest state is the highest entry of any copy, wherever a relay bot's offer stands on one of them, and their entries come down together on one later read. Test. |
| S: a curator's lowering on one copy is still held by the other copy's floor | Rebutted: the check is asked by widest state and cannot tell the copies apart; telling them apart is a change to `pull.standing`'s interface, which Part 2 (ai-tools-alerts#z3bp) rewrites. It needs a curator to lower one channel copy while the relay bot's lower offer on the other is refused; that copy then shows the higher level, the safe side. Noted on ai-tools-alerts#z3bp. |
| S: a concurrent source-check run can write back a result dated after the clock, after the entry was restated | Rebutted: it needs a clock set back, two commands overlapping at that moment, and the result left unread until the clock reaches its date. The source check writes its results without the state lock by design (a pull must not wait). Stated as a limit in "Clocks". |
| S: `_joined` copied the whole record per thread | Fixed: joined in place. |
| S: no test tells the new time of `verify.support` from the old | Fixed: test added. |
| C: the text lines can omit the reason when the results could not be saved | Not changed: the lowering is still shown as refused; the line returns with the next saved read. |
