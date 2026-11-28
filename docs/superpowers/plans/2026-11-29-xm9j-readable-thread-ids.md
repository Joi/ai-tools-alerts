# Plan: thread ids both sides can read (ai-tools-alerts#xm9j)

Spec: `docs/superpowers/specs/2026-11-29-xm9j-readable-thread-ids-design.md`. One chunk, one deliverable. Tests are written first and seen to fail on the code as it is (v0.6.0), then the change.

## Chunk: readable-ids

### 1. Tests first

New file `tests/poster/test_thread_ids.py` (poster side and the rule):

- [ ] `LIVE`: the fourteen ids from the feed of 2026-11-28, as constants. Each: `recompute.lookup_id` gives its bare id, `verify.norm_id` the same, `verify.released_id` None, `recompute.publishable(i)` False and `publishable(i, known=True)` True.
- [ ] Unit: an `Entry` whose advisory id is `GHSA-abcd-efgh-ijkl:owner/repo` (helper `thread` of `test_advisory_recompute`) has `bare_ids` equal to the bare id and `recompute.judged` True.
- [ ] Through `main.run` (fixture `env`, helpers `post`, `run`, `requests` of `test_advisory_recompute`): post a thread, rewrite the ledger so its id and its identity set carry the slash key (as the fourteen do: key first, bare id as an alias), run the next hour. The bare id is asked for in a thread lane (`rest` or `wait`), and when the advisory comes to state malware the thread is raised to critical and its copy posts in the critical channel with the slash key as its id.
- [ ] Same setup, a new sighting with a later fixed version: a fix reply is sent on the thread (today: withheld).
- [ ] The rule's parts (success criterion 5): over a generated set of ids (each base shape crossed with slugs: none, plain, 32 and 33 characters, with `_`, with one and two slashes, a 19- and a 20-digit CVE number, a non-ASCII digit, U+017F, U+212A, lower and upper case, a synthetic id) every id `publishable` passes as new is read by `lookup_id`, `norm_id` and `released_id`, all three to the same bare id; every id it passes as known is read by the first two; every non-synthetic id `BOT_ID` matches passes as new; a synthetic id passes both.
- [ ] `Run._item` refuses a `root` whose block id is `CVE-2026-` and twenty digits, and a `root` with a slash key, each counted under `id no reader can read, not posted`; it takes a `copy` with a slash key. (Fails on v0.6.0: `_item` takes all three.)
- [ ] `compose.catalog_post` refuses a block whose id is `LEAD-0123456789ab:docker` and takes the slash key; `catalog.send_pass` with one such inventory entry sends nothing for it and says so. (Fails on v0.6.0: the `LEAD-` root is composed.)
- [ ] The recompute's line naming a thread it cannot judge: an entry whose identity set holds `LEAD-0123456789ab:docker` is named once in a run's stderr.

`tests/test_verify.py` (member side):

- [ ] `norm_id` on the slash key gives the bare id; on two slashes, an empty part or a part of 65 characters, None. `released_id` gives None for the slash key and the bare id for a plain key.
- [ ] `verify.run` on a relay-bot thread whose id is a slash key gives a result that is not unknown, with the same fake fetch the neighbouring tests use.

`tests/test_wire_compat.py`:

- [ ] `test_the_released_pattern_is_the_one_each_release_ships`: for each tag v0.1.8, v0.2.0, v0.2.1, v0.3.0, v0.4.0, v0.5.0, v0.6.0, the tag's own `verify.norm_id` (run from the unpacked tag, `released_reader`'s way) over the generated id set equals `verify.released_id` here.
- [ ] `test_a_thread_under_a_repository_path_key_shows_on_every_released_reader`: a feed with one relay-bot high whose id is a slash key (no claim, as the fourteen), a fix reply and a level-only lowering to notice. Every tag v0.1.4 to v0.6.0 shows the thread, at this reader's level or higher, now and a month on.

Run: `python3 -m pytest tests/poster/test_thread_ids.py tests/test_verify.py tests/test_wire_compat.py -q`. Expected before the change: the new tests fail (import errors count: `THREAD_ID`, `publishable`, `released_id` do not exist).

### 2. The change

- [ ] `aitools_alerts/poster/candidates.py` (lines 51 to 55): `BOT_ID` with `re.ASCII` and `[0-9]{4,19}`; new `THREAD_ID`. Comment says which reads what.
- [ ] `aitools_alerts/verify.py` (line 83, `norm_id` at 92): `_RELEASED_KEY` is today's pattern; `_LEDGER_KEY` gains the optional `/part`; `norm_id` body moves to `_norm(text, key)`; `released_id(text)` calls it with `_RELEASED_KEY`. Add `released_id` to `__all__`.
- [ ] `aitools_alerts/poster/recompute.py`: `bare_ids` (218) and `lookup_id` (250) use `THREAD_ID`; new `publishable(i, known=False)` after `lookup_id`; new `unread(entry)`: the entry's ids of another shape, for the log line.
- [ ] `aitools_alerts/poster/compose.py`: `root_post` (378) and `copy_post` (444) use `THREAD_ID`; `catalog_post` (460) raises ValueError unless `recompute.publishable(a.id, known=True)`. Import `recompute` inside the function if a module-level import makes a cycle (`recompute` imports `ledger` and `sources`, not `compose`: check first).
- [ ] `aitools_alerts/poster/main.py`: `_base` (195) and the ledger reads at 1008, 2639, 2706, 2735 use `THREAD_ID`; `admit` (1168) and the alias filter (1198) keep `BOT_ID`. `_item` (262): for `root` and `copy`, the block's id must pass `publishable` (`known=kind == "copy"`), else count and raise. The recompute loop (2063): collect threads `unread` names, print one line after the loop.
- [ ] `aitools_alerts/poster/catalog.py` `send_pass` (226 to 231): count the entries compose refuses for the id, one `_say` line.
- [ ] `aitools_alerts/poster/rules.py` 370 and 704 read a candidate: check whether `plan_known`'s `k` (the candidate under the thread's id) reaches either. If it does, use `THREAD_ID` there; the through-`main.run` tests decide.

### 3. Documents

- [ ] `CHANGELOG.md`, Unreleased: what changed for the poster and for the member, in the file's own style.
- [ ] `docs/design.md`: one paragraph under "What the relay bot signs": the two patterns and the rule.
- [ ] `spec/wire.md`: one short section, "Thread ids": what a new id may be, what the fourteen are, what each reader does with them.

### Verification

- [ ] `python3 -m pytest tests/poster/test_thread_ids.py tests/test_verify.py tests/test_wire_compat.py -q` passes.
- [ ] The two "fails on v0.6.0" tests are run against a copy of the v0.6.0 tree and fail there; the result goes in the run record.
- [ ] `scripts/test-gate.sh` exits 0, in a clone holding this branch alone (the shared clone's public scan trips on other sessions' refs).
- [ ] The audit script's count on the public feed, with this code: 0 threads unreadable by the poster or by this reader.

### Acceptance

The spec's eight success criteria, each by the test named above.

### Rollback

Revert the merge commit. Nothing on disk changes form: no state file gains or loses a key.

### Amendments after the plan review (bfefd8d)

Dispositions are in the spec, "Review dispositions". What they change above:

- [x] The fourteen ids and the generated id set live in `tests/thread_id_corpus.py`, shared by the poster tests and `tests/test_wire_compat.py`.
- [x] `Run.deliver` asks the rule before an unsent root or copy (`Run._readable`, shared with `_item`), drops what fails with its copies, and counts it. Test: a state file with a v0.6.0 root under a twenty-digit CVE number and its copy; the next run sends neither and empties the journal.
- [x] The filters in `Run.retire` (the `ids` list) and `Run._pages_for` stay on `BOT_ID`: each id there becomes a candidate. Only `_base` and `Run._record` move to `THREAD_ID` in `main.py`. `rules.py` is not touched: `plan_known`'s candidate under the thread's id reaches neither `advisory_ids` nor `evidence` (the through-`main.run` tests pass without it).
- [x] `recompute.publishable` passes a synthetic id only when the id itself is the reserved one; the property test names the one exception.
- [x] The "not judged" line is printed in `Run.observe`, once, not at `_judge`.
- [x] Existing assertions changed: `tests/test_verify.py` (`CVE-2026-1000:a/b` is read now; `a/b/c`, `a/`, `/b` are refused) and `tests/poster/test_compose.py` (a 33-character slug composes; 65 characters, `a/b/c` and `a/` are refused).
- [x] The audit is `scripts/audit-thread-ids.py <directory>` over a downloaded copy of `feed.json`, `critical.json` and `catalog.json`; exit 2 for a missing file or one with no root. Verification step 4 is: exit 0 on the files of 2026-11-28T20:35:27Z, with fourteen threads listed as read by this release and not by v0.1.8 to v0.6.0.
- [x] The "fails on v0.6.0" check is a test file run in an unpacked v0.6.0 tree, where `_item` and `catalog_post` take each id that the branch's tests show refused. It is not committed: it asserts the defect.

### After the merge

- [ ] Comment on ai-tools-alerts#384w for the release session: the fourteen threads enter the recompute on the first run of the new poster; expect lane reads and held-back fix replies; members need the new release for the source check on those threads.
