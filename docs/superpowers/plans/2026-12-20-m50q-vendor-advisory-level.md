# Plan: a vendor's repository advisory sets a level (ai-tools-alerts#m50q)

Spec: `docs/superpowers/specs/2026-12-20-m50q-vendor-advisory-level-design.md`. Two chunks, one branch,
one pull request. Each chunk is built test first; a chunk is done when its tests and the poster suite pass.
The whole is done when `scripts/test-gate.sh` exits 0.

Size: A and B passed 400 changed lines, so C moved to its own issue, ai-tools-alerts#ark8 (priority 1,
`discovered-from:m50q`), and this branch lands A and B.

## Chunk A: the poster reads the vendor's repository advisory on a database 404

Files:
- `aitools_alerts/poster/sources.py`: `Reader.__init__` (`_absent`, `_vendor`), `Reader.read(lookup_id,
  lane, repos=())`, `Reader._timed`, `Reader._get(i, timeout, repo=None)`, `Reader.absent`. Module docstring
  names the third endpoint.
- `aitools_alerts/poster/main.py`: `admit_all` (ids asked with their product's repositories), `_asks`,
  `_repos`, `_thread_read`, `admit`, `_admit_read`, `_tied` (provenance), `_judge`, `part`, `_raise_clears`.
- `tests/poster/advisories.py`: `Api.put_repo`, `repo_json`.
- `tests/poster/test_sources.py`, `tests/poster/test_advisory_recompute.py`, `tests/test_verify_repository.py`.

Steps:
- [ ] A1 Reader tests (`tests/poster/test_sources.py`): a 404 from the database with `repos` asks each
  repository in order and returns the first good read, with `names == ()` and `lowers` False; a 200, a 500,
  a timeout and a malformed body from the database ask no repository; a database entry wins; a repository
  404, 500 and a body for another id or another repository give None; more than `verify.MAX_REPOS`
  repositories asks none; a CVE and a MAL id ask none; each repository request spends the lane's share and an
  id cut off by the share is in `unread`.
- [ ] A2 Memo tests: `read(i)` then `read(i, repos=R)` returns None then the entry; the other order returns
  the entry then None; two repositories of two products are kept apart.
- [ ] A3 Reader code passes A1 and A2.
- [ ] A4 Admission test (`tests/poster/test_advisory_recompute.py`): a candidate whose page confirms a GHSA
  id the database lacks, with a repository entry whose fields a current row rates, posts a root at that
  level with a claim whose reading is the repository's; with the repository answering 500 it is admitted as
  today (prose level, no claim, retried).
- [ ] A5 Provenance test: a thread whose first id the database has, naming GHSA B that the database lacks
  and a repository has: B's repository reading is not tied (`Run._tied`), the level is the first id's.
- [ ] A6 Recompute tests: a GHSA-first thread the database lacks is raised when the repository's fields
  state more; a whole repository read stating less starts a wait and lowers nothing in that run; a
  repository 404 and 500 start no wait; a CVE-first thread asks no repository.
- [ ] A6b An id two products' pages confirm is read for each product's repositories in the id's own turn
  (`admit_all` keeps every product's repositories per id): a lane kept full by twelve failing reads still
  reaches the second product. A failed repository read inside a wait costs its two hours; the prose floor
  holds beside a repository reading.
- [ ] A7 Parity test (`tests/test_verify_repository.py`): for each of the twelve threads of
  `tests/fixtures/verify/repository-advisories.json`, `verify.run` on the block and `recompute.support`
  through a `sources.Reader` fed the same responses agree as criterion 3 states, with a fresh reader for
  each thread, every entry read, and the same count as the member's test: seven high, five notice. Not a
  comparison of `_repo_reading` with itself: the two sides run their own selection of ids.
- [ ] A8 `main.py` wiring passes A4 to A7; the two reader stand-ins and the lane test in
  `tests/poster/test_advisory_recompute.py` take `repos`.

Verify: `python3 -m pytest tests/poster tests/test_verify_repository.py -q`.
Accept: criteria 1, 2, 3 of the spec.

## Chunk B: ruleset version 5

Files: `spec/ruleset.json`, `spec/claim-vectors.json`, `aitools_alerts/ruleset.py` (`VERSION`), `tests/test_ruleset.py`,
`tests/test_verify_repository.py`, `tests/poster/test_advisory_recompute.py`, `README.md`, `CHANGELOG.md`.

Steps:
- [ ] B1 Tests: for a channel product, a patched reading with CWE-88, CWE-347, CWE-426 or CWE-494 alone gives
  high, as the vendor's own advisory and as a reviewed one, each tested; unpatched gives no more than before; CWE-352, 829, 15, 200, 306 or 346 alone give no more than
  notice; a catalog product with `channel_if` gains nothing from the four.
- [ ] B2 `spec/ruleset.json`: `version` 5; the four CWEs in the two `scope: ["channel"]` rows that have `cwe_any` and
  `patched` (classes `ghsa-vendor` and `ghsa-reviewed`), and in no other row; the description names the change. `ruleset.VERSION = 5`.
- [ ] B3 Move the version tests: the shipped version (`tests/test_ruleset.py` line 67), `test_the_pin`, the
  older-claim test after it, the refused-versions list (4 joins it, 6 replaces 5),
  `test_check_claim_computes_with_the_readers_own_ruleset`, and the vector spelled out in
  `test_one_vector_is_spelled_out_here_so_the_file_cannot_certify_itself`. `spec/claim-vectors.json`: each
  claim names ruleset 5, with its canonical text and SHA-256 computed again. The committed pin (version 3, `min_version`) is not edited: version 5 is
  above it as version 4 was.
- [ ] B4 Both sides for GHSA-9c7f-cw7v-hw39's shape. Member: the existing test
  `test_a_cursor_notice_is_confirmed_from_cursor_s_own_repository` expected a notice confirmed for CWE-347
  with a patch; under version 5 a block at high is `confirmed` and a notice is `contradicted`,
  `below-source`, for both spellings of the ecosystem; it is renamed and says so. Poster:
  `tests/poster/test_channel_authority.py`, with the fields GitHub's API gave for the real entry: a root at
  high seen within a week, which the member's check confirms; a notice with no patched version, with
  CWE-352, or with no CWE; a notice when eleven days old at first sight.
- [ ] B5 `README.md` (the endpoints paragraph: the poster reads the repository entry too; the alias limit)
  and `CHANGELOG.md` (an unreleased section).

Verify: `python3 -m pytest tests/test_ruleset.py tests/test_trust_root.py tests/test_verify_repository.py
tests/poster -q`.
Accept: criterion 4.

## Chunk C: split out

Rating a listed notice again is ai-tools-alerts#ark8 (see the spec, part C). Nothing of it is built here.

## After the chunks

- [ ] `git fetch origin && git merge origin/main` (a sibling session works on ai-tools-alerts#z3bp), tests
  again.
- [ ] Stage 1 review (a fresh subagent) and Stage 2 (fresheyes on a snapshot of the whole branch), in
  parallel; findings disposed of in the manifest and one kata comment.
- [ ] `scripts/test-gate.sh` (in a clone of this branch alone if the shared clone's scan fails on other
  sessions' refs).
- [ ] Commits (signed, the no-reply address), push, pull request, merge with the no-reply author, check
  `git log -1 --format=%ae origin/main`.
- [ ] Comments: ai-tools-alerts#078t (what the release session does: a release carries ruleset 5; the next
  root certificate may pin version 5; what the live run will do with the three notices), #92pz (item 1
  built, item 2 open with the Hermes CVE case), #8nb4 (it should come before a public post). Close-out comment, close on the merge commit.

## Rollback

Revert the merge commit. Ruleset 4 returns; threads raised under version 5 keep their level until a
recompute under version 4 finds the fields below it, and then step down by the existing rules after their
wait. Nothing is migrated and no file format changes: the inventory and the state are read, not rewritten
in a new shape.

## Review dispositions (plan review, fresheyes, gpt-6.2-sol high, snapshot 9705a6d)

Eleven findings rated BLOCKER, three SUBSTANTIVE.

1. BLOCKER, B2 names the wrong rows: fixed (B2 names `ghsa-vendor` and `ghsa-reviewed`; B1 tests each).
2. BLOCKER, the version bump leaves the claim vectors and three more tests failing: fixed (B3).
3. BLOCKER, the existing Cursor member test contradicts B4: fixed (B4).
4. BLOCKER, a second product that shares an id is never read under a full lane: fixed (A6b), with a test
   that fails on the first-product-only read.
5 to 11. BLOCKER, all in chunk C (scoped catalog ids, first sight against `posted_at`, the fix-group date
   rule, the traces of a pointer in `saw` and `_end`, pointers inside fix groups, prose reaching an
   existing thread, tests that pass through the old retry): chunk C is split out; each is in
   ai-tools-alerts#ark8.
12. SUBSTANTIVE, the eviction test bypasses `hold`: chunk C; in ai-tools-alerts#ark8.
13. SUBSTANTIVE, A6 and A7 incomplete: fixed (A6b, A7).
14. SUBSTANTIVE, chunk C's scheduling and failure tests: chunk C; in ai-tools-alerts#ark8.
