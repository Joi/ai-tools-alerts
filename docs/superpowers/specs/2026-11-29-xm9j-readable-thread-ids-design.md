# Thread ids both sides can read (ai-tools-alerts#xm9j)

## Problem

Fourteen open threads on the public feed carry an id whose slug is a repository path, `<CVE or GHSA id>:<owner>/<repository>` (thirteen posted 2026-11-07, one 2026-11-11; the issue names seven). Nothing reads such an id:

- The poster's `candidates.BOT_ID` allows no slash and at most 32 characters after the colon. So `recompute.lookup_id` and `bare_ids` return None, `recompute.judged` is false, and no advisory lane asks for the thread. `compose.root_post` and `copy_post` refuse the id too, so a new sighting of the advisory is withheld in `Run.plan_known`: no fix, no raise, no copy.
- A member's `verify.norm_id` returns None (`_LEDGER_KEY` allows no slash), so the thread is no target of the source check and its result is unknown. Every release from v0.1.8 to v0.6.0 has the same pattern.

The cause is on the issue (comment "underlying cause"): the poster published the collector's key as it stood, the two parsers were written two weeks later from one example, and nothing compares what the poster may publish with what the two parsers read. At v0.6.0 the gap is still open in two places: `compose.catalog_post` checks the block schema only (it published the fourteen ids again on 2026-11-24), and `BOT_ID` takes a CVE number of any length while the member's check takes 4 to 19 digits.

Standing ruling (Joi, 2026-11-23): no person acts. Directive c:mxdnkf (Joi, 2026-11-29): cause, audit, prevention, correction.

## Success criteria

1. A ledger thread whose published id is `GHSA-...:owner/repo` is judged (`recompute.judged`), and a run asks for its advisory in a thread lane.
2. A new sighting of such a thread's advisory is planned: `Run.plan_known` composes its reply and is not withheld for the id.
3. The member's check gives a result other than unknown for the same thread.
4. One rule, `recompute.publishable`, is applied where a root is journaled (`Run._item`) and where a catalog root is composed (`compose.catalog_post`). A root whose id fails it is not posted and is counted under a name. Tests show both refusals; each fails on the v0.6.0 code.
5. A gate test holds the rule to its parts: every id it passes as new is read by `recompute.lookup_id`, by `verify.norm_id` and by the released readers' pattern; and that pattern, kept here as `verify.released_id`, gives what `verify.norm_id` of each tag v0.1.8 to v0.6.0 gives, run from the tag.
6. Each released reader v0.1.8 to v0.6.0 (and v0.1.4 to v0.1.7) still shows a slash-id thread, at the level this reader shows or a higher one, after a fix reply and a lowering.
7. The fourteen live ids are in a test: each is read by the poster and by this reader, and by no released reader.
8. `scripts/test-gate.sh` passes.

## Approach

**Two patterns in `candidates`.** What a new thread may be named, and what a thread already on the feed may be named.

- `BOT_ID` stays the pattern of a new id and is tightened to what the member's check reads: ASCII only (`re.ASCII`; today `\d` takes any Unicode digit and `re.I` takes U+017F and U+212A for `s` and `k`), a CVE number of 4 to 19 digits.
- `THREAD_ID` is new: the same ids, with the slug the member's check allows (`[A-Za-z0-9][A-Za-z0-9._-]{0,63}`), optionally followed by `/` and one more such part. It is what reads an id the ledger or the feed already holds.

Every place that reads an existing thread's id uses `THREAD_ID`: `recompute.lookup_id` and `bare_ids`, `main._base`, the lowering record in `Run._record`, `compose.root_post` and `copy_post` (which compose for a thread that exists as well as for a new one). Admission (`Run.admit`), candidate aliases and `rules.evidence` keep `BOT_ID`: they read a candidate. So do the two places that turn a thread's id back into a candidate, `Run.retire` and `Run._survivors` (through `_judge_id`): a key with a repository path is no candidate's id, and the thread's bare alias is in the same list (review disposition 2).

**The member's reader.** `verify._LEDGER_KEY` takes the same optional second part. `norm_id` still returns the bare id, which alone enters a URL; the slug is dropped as before. The pattern the releases shipped is kept beside it as `_RELEASED_KEY`, read by `verify.released_id(text)`: `norm_id` as v0.1.8 to v0.6.0 have it. Nothing in the reader calls it; the poster's rule and the gate do.

**The rule.** `recompute.publishable(i, known=False)`:

- a synthetic check id (`schema.is_synthetic`) passes: such a thread is a test, takes no update, and the member's check leaves it out by design. Only the bare reserved id is one: under a slug it would post as a real alert that no member's check reads, so it fails (review disposition 5);
- a new id passes when `lookup_id(i)`, `verify.norm_id(i)` and `verify.released_id(i)` all read it;
- with `known=True` (the id of a thread already on the feed) it passes when `lookup_id(i)` and `verify.norm_id(i)` read it.

Applied in three places, which are every path to a signed root:

- `Run._item`, through which every journal item is built: for a `root` the id in the item's block must pass as new; for a `copy` it must pass as known (a copy is a root of a thread that exists; a new thread's copies carry the id its root just passed with). A failure adds one to `skipped["id no reader can read, not posted"]`, which the run prints on its `skipped:` line, and raises ValueError, which every caller already counts as withheld.
- `Run.deliver`, before an unsent root or copy is sent: the journal outlives an upgrade, and `Run.drain` sends what an earlier release journaled without building it again. An item that fails is dropped with the copies that wait on it and counted the same way; nothing waits for a person, and the candidate is planned again next run, where admission refuses its id by name (review disposition 1).
- `compose.catalog_post`: the id must pass as known (the catalog's roots are ledger threads, and held notices that passed admission). `catalog.send_pass` counts what compose refuses for the id and says so in one line.

**The poster says what it cannot judge.** The recompute counts the threads `recompute.judged` leaves out for an id of another shape and prints one line naming their first ids. Today that is silent, and the ledger's private identity set (which the public audit cannot see) is the one place an unreadable id may still be.

**Correction, with no person.** Nothing is re-posted. When the poster runs this code the fourteen threads are judged in its next run: read in the thread lanes, raised, lowered, withdrawn and updated by new sightings like any other. Members read them with the source check from the release that carries this. On a released reader they stay as they are today: shown at their level, with no result from the source check, and a lowering handled as one the check has not settled (spec/wire.md).

## Alternatives considered

- **Re-post the fourteen under new ids and end the old roots.** Rejected. No root of these carries a claim, so no reader ever drops one (spec/wire.md, "How this reader computes expiry"): the old roots would stay beside the new ones for good, at high on v0.1.8 and earlier, at notice on later readers. Every member would see each advisory twice, and the feed channel would take fourteen new posts about three-week-old advisories.
- **Widen `BOT_ID` itself.** Rejected: it is also the admission check, and a new id with a slash is read by no released reader. Two patterns keep "may be read" apart from "may be published".
- **Give a copy or a catalog root of an old thread another id.** Rejected: `copy_post` states that every channel of a thread carries the same advisory, and the ledger, the checkpoint signer and the reconciler rest on it. The id is on the feed already; a copy adds no id to it.
- **Refuse copies and catalog roots of the fourteen.** Rejected: a raise to critical would then never reach the interrupt channel, which is the case this issue exists for.
- **Check the id inside each composer only.** Rejected for the alert channels: `root_post` composes both a new thread and the comparison text of a known one, so it cannot tell which rule applies. `_item` knows the kind.

## Blast radius and rollback

- Poster: fourteen threads enter the recompute. Each may get a level reply under the existing guards (24 hours held, seven quiet days, the circuit breaker) and uses thread-lane reads (ten a run, in turn). New sightings held back since 2026-11-23 are planned: expect fix and source replies on these threads in the first runs.
- Member: `norm_id` reads more ids; nothing it read before changes. The cache needs no new version: these threads had no entry.
- Wire: nothing new is signed. Released readers see only replies of kinds they already handle.
- Rollback: install the earlier release. The threads return to unjudged; replies already sent stand.
- No install, signing or release here: a note for the release session goes on ai-tools-alerts#384w.

## Assumes

- "The released member check" in the directive is the pattern v0.1.8 to v0.6.0 share. A new id must satisfy it; an id already on the feed cannot be made to.
- The collector no longer emits a slash slug (the catalog root of 2026-11-27 is `...:modelcontextprotocol-inspector`). If it did, admission refuses the candidate under `id shape`, as today.

## Open questions

None that block. The stale catalog roots of 2026-11-24 keep their ids; the catalog reader (ai-tools-alerts#8nb4) is not built, and this reader's `norm_id` reads them.

## Review dispositions

Independent review of this spec and of the plan at bfefd8d (fresheyes, gpt-6.1-sol, high). Every finding is accepted and fixed; none is rebutted.

Spec (1 blocker, 3 substantive):

1. BLOCKER. `_item` is not every path to a signed root: `Run.drain` sends journaled items through `deliver` without building them again, so a root v0.6.0 journaled is sent by the new code. Fixed: `deliver` asks the same rule before an unsent root or copy and drops what fails, with its copies, counted. Test: `test_a_root_an_earlier_release_journaled_is_dropped_not_sent`.
2. SUBSTANTIVE. `_judge_id` builds a candidate from a thread's id; with the filters of `retire` widened, a slash key would reach `rules.evidence`, get no evidence, and be recorded as kept for good. Fixed by not widening those two filters: they keep `BOT_ID`, as before this change, and the bare alias every such thread carries is judged as it always was.
3. SUBSTANTIVE. `tests/test_verify.py` required `CVE-2026-1000:a/b` to be refused. Fixed: that case moved to the accepted table, and the refused table gains `a/b/c`, `a/` and `/b`. The same for `tests/poster/test_compose.py`, whose 33-character slug `root_post` now takes: the refused cases are 65 characters, `a/b/c` and `a/`.
4. SUBSTANTIVE. The audit step named no artifact. Fixed: `scripts/audit-thread-ids.py`, which reads a downloaded copy of the mirror's files, exits 2 on a missing or empty file, and is tested; the fourteen ids are constants in `tests/thread_id_corpus.py`.

Plan (5 blockers, 1 substantive; three repeat the spec's):

5. BLOCKER. The property "every non-synthetic `BOT_ID` match passes as new" was false for `CVE-2099-0001:plain`. Fixed in the rule, not the test: a reserved id under a slug fails, on purpose, and the test states that one exception.
6. BLOCKER. The log line was planned inside `_judge`, which runs once per thread and again from `recompute`. Fixed: it is printed once in `Run.observe`, before the threads are judged, naming every such thread. Test: `test_the_run_names_a_thread_it_cannot_judge_once`.
7. BLOCKER (saved outbox roots), BLOCKER (contradicting tests), BLOCKER (audit artifact), SUBSTANTIVE (recovery candidates): dispositions 1, 3, 4 and 2.
