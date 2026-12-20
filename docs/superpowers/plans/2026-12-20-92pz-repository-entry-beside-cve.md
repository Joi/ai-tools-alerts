# Plan: a vendor's repository entry beside a CVE first id (ai-tools-alerts#92pz, item 2)

Spec: `docs/superpowers/specs/2026-12-20-92pz-repository-entry-beside-cve-design.md`. Three chunks and the
documents, one branch, one pull request. Each chunk is built test first; a chunk is done when its tests
and the suites named pass. The whole is done when `scripts/test-gate.sh` exits 0.

Size: built whole it came to about 800 changed lines with tests, so it lands as two issues and two pull
requests: chunk A with the member's part of D as ai-tools-alerts#pyfd, then chunks B and C with the rest
of D as ai-tools-alerts#92pz. Each has its own gate and its own independent review.

## Chunk A: the member's check (`aitools_alerts/verify.py`)

Files: `aitools_alerts/verify.py`; `tests/test_verify_repository.py`; `tests/test_verify.py` (one count).

- [ ] A1 `repo_asks(first, aliases, repos)` beside `repo_url`, exported. Test
  `test_which_ids_a_repository_is_asked_for`: a GHSA first id gives itself; a CVE first id its GHSA aliases
  with at most `MAX_ALIASES` advisory aliases and aliases x repositories at most `MAX_REPO_FETCHES`; no
  repository, another first id, or more than that: none.
- [ ] A2 `_repo_names(obj)`: the CVE ids in `cve_id` and among `identifiers`; anything else there is passed
  over and refuses nothing, so a GHSA first id is read as before. `_Run.vendor(t, i=None)` builds the
  record with them as `names` and notes in `_Run.repo_open` the (id, repository) whose request was not
  made (`cut`) or met no answer (`none`); `_Run.pending(t, i)` asks that of the thread's own
  repositories. `_Run.repos` drops its test of the first id; `_Run.asks(t)` is `repo_asks` of the thread
  held to `absent` and, beside a CVE first id, to the aliases this machine counts for it.
- [ ] A3 `_Run.thread(..., tied=None, short=False)` and `_Run._aliases(..., vendor=())`: beside a CVE first
  id, not for an asked state, each record of `tied` is added to the records, stands for this run's read
  of a tied alias, and makes nothing whole; `short` makes the read incomplete.
- [ ] A4 `run`: the first pass keeps what it judged per thread and the version ranges it read (`plain`),
  and the thread it was cut short on (`cut`); the entry written for a CVE-first thread in the second pass
  keeps those ranges. The second pass: `step` is the largest number up to `MAX_REPO_FETCHES` coprime with the count
  of asking threads; a CVE-first thread (not asked, not `cut`) asks `vendor` for each id of `asks`; once
  the seconds are over no request is made and its ids are noted as open; a product not `confirmed` with
  an id open is judged incomplete; from the judgement with `tied` only `match` and `below-source` are
  taken; a result equal to the first pass's writes nothing.
- [ ] A5 Tests (`tests/test_verify_repository.py`, section "ai-tools-alerts#92pz"): the acceptance case
  (confirmed; the three URLs in order; nothing of the entry stored; not read again); the CVE among the
  identifiers only; an entry that names no CVE, another CVE, a `cve_id` that is no text, a 404, a draft,
  another advisory: the result equals the one with no repository; an entry that states more contradicts,
  one that states less changes nothing; a thread KEV confirms keeps its result for every repository
  answer; 500, 429, 403, 301 and a timeout leave an unconfirmed thread unread and the next run confirms
  it; the seconds over before the pass and at its first request; more aliases than are read ask none;
  two aliases, one tie; an alias the database holds asks none; five two-request threads of which three
  never answer: the other two are confirmed within three runs.
- [ ] A6 Tests added for the design review: a withdrawn entry that names the thread's product, where KEV
  lists the CVE under another product, gives the result it has with no repository (no `withdrawn`); an
  alias the cache holds as tied, that the database now answers 404 for, is confirmed from the entry.
- [ ] A6b Tests added for the plan review: one tie confirms whatever the other alias's repository did
  (404, 500, a timeout); a GHSA-first thread reads an entry whose `cve_id` or `identifiers` are no text;
  the ranges kept are the first pass's; an alias this machine does not count for the CVE is not asked for
  though another thread's request found the database lacks it.
- [ ] A7 The 19tb tests that pinned the old rule: `test_an_alias_and_a_cve_first_id_ask_no_repository`
  becomes `test_an_id_a_first_response_names_asks_no_repository`; the docstring of
  `test_a_repository_answer_changes_nothing_for_a_thread_that_lists_the_id_as_an_alias` says what still
  holds; the lowering test is unchanged and passes.

Verify: `python3 -m pytest tests/test_verify.py tests/test_verify_repository.py tests/test_verify_narrowing.py -q`.
Acceptance: criteria 1 to 4 of the spec.

## Chunk B: the poster (`poster/sources.py`, `poster/recompute.py`, `poster/main.py`)

Files: those three; `tests/poster/test_sources.py`, `tests/poster/test_advisory_recompute.py`.

- [ ] B1 `sources.Read.vendor` (None, or the CVE ids a repository entry states); `Reader._get` sets it and
  leaves `names` empty for a repository entry; `sources.tied` ties an alias of a CVE first id whose
  `vendor` holds that CVE.
- [ ] B2 `recompute.support(..., marks=None)` adds `"vendor"` when a counted reading beside a CVE first id is
  a repository entry; `recompute.judge` pauses the wait on such a thread where it pauses an unknown one,
  and gives no readings to renew by (`info["readings"]`) when what they support, as the thread can carry
  it, is below its level. `known` and `held(infer=...)` are untouched.
- [ ] B3 `main.Run._thread_read` passes the repositories for the ids of `verify.repo_asks`;
  `Run._first_repos` for a GHSA id beside a CVE candidate; `Run._tied(c, entry=None, scope=None)` reads an
  alias of `repo_asks` with the product's repositories and keeps its reading; `_judged(c, scope)`, `_rate`
  and the fix-group order pass the scope. `Run.admit`: the retry for the database ends on a database
  reading, or on a repository reading `_tied` keeps.
- [ ] B4 Tests: `sources.tied` for a vendor read that names the CVE, another, none, and for a read with no
  repositories passed; `recompute.support` of a CVE-first thread counts the entry and marks it, and a
  weaker or withdrawn entry gives its level with `known` as the reads give it; a CVE-first candidate posts
  at high with a claim about the alias and the member's check confirms the root (criterion 5 and 7); an
  entry that names another CVE posts nothing above the prose level and the candidate stays deferred, then
  posts when the database answers; the recompute raises such a thread when the entry states more and the
  member's check confirms the raise; an entry that comes to state less, or is withdrawn, sends nothing in
  forty hourly runs and starts no wait; a critical by stop_using whose entry gains a patched version is
  not held at critical.
- [ ] B5 The m50q tests that pinned the old rule (`test_a_cve_first_thread_asks_no_repository`,
  `test_a_cve_first_candidate_asks_no_repository_and_keeps_its_retry`, and the reader test of `names` in
  `tests/poster/test_sources.py`) are rewritten to the new rule.

Verify: `python3 -m pytest tests/poster -q`. Acceptance: criteria 5 to 7.

## Chunk C: a listed notice (`main.Run._listed`, `Run._renotice`)

Files: `aitools_alerts/poster/main.py`; `tests/poster/test_renotice.py`.

- [ ] C1 `_listed` takes a CVE-first notice when `verify.repo_asks` gives exactly one id for it and returns
  that id as the id to read; a GHSA-first notice as today.
- [ ] C2 `_renotice` reads that id with the repositories; for a CVE-first notice it goes on only when the
  read is a repository entry whose `vendor` holds the notice's first id; the page must be that id's; the
  one reading must be that id's; the root keeps the notice's id.
- [ ] C3 Tests: the live case's shape posts a root at high with a claim about the alias, and the member's
  check confirms it; the same notice with the alias in the database, with an entry naming another CVE,
  and with two GHSA aliases posts nothing.

Verify: `python3 -m pytest tests/poster/test_renotice.py -q`. Acceptance: criterion 8.

## Chunk D: documents

- [ ] D1 `README.md`: the paragraph on the fourth address and the sentence "never from a vendor's repository".
- [ ] D2 `CHANGELOG.md`, under Unreleased: what was wrong, what changes, what does not, the rollback (0.8.8, released while this was in work).
- [ ] D3 Module docstrings of `verify.py` and `poster/sources.py` where they state the old rule.
- [ ] D4 A comment on ai-tools-alerts#e7a3: what the release session must do and check.

## Whole-branch verification

`scripts/test-gate.sh` (the public scan, then the whole suite). Then merge `origin/main`, run it again, one
independent review of `origin/main...HEAD`, and the pull request.

## Rollback

Revert the merge commit; or install 0.8.8. No state, wire or ruleset change to undo.

## Review dispositions (plan review, fresheyes, gpt-6.2-sol high, snapshot 7e7bbbb)

Seven findings, all rated blocking.

1. The poster raises on one tied alias while the member, another alias's repository timing out, judges
   the thread unread: fixed in the code the plan described loosely. A `match` from the judgement with the
   tied entry is taken whatever another alias's repository did (A4, test A6b). The second half, a member
   whose read of CISA's file fails, is not changed: that is `unread` for every CVE-first thread today
   (`test_a_failed_kev_read_is_unknown_for_every_cve_thread`), read again next run, and no rule of the
   poster's can answer for a member's own failed request.
2. A critical by stop_using whose entry gains a patched version is renewed for good: fixed (B2,
   `info["readings"]`), with a test on what `judge` gives the renewal.
3. An alias another thread's request put in `absent` could be asked for though this machine does not
   count it for the CVE: fixed (`_Run.asks`, test A6b).
4. `repo_open` by id mixes two products' repositories: fixed, it is by (id, repository) and read through
   the thread's own repositories (`_Run.pending`).
5. The tied record's version ranges reached the kept entry: fixed, the entry keeps the first pass's
   (`plain`, test A6b).
6. A `cve_id` that is no text refused a GHSA-first entry: fixed, `_repo_names` refuses nothing (test A6b).
7. The shared `member()` helper answers 404 for KEV: the CVE-first tests use `member_cve`, which serves a
   catalog that does not list the CVE.
