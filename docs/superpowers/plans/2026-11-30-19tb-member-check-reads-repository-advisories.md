# Plan: the member's check reads a vendor's repository advisory (ai-tools-alerts#19tb)

Spec: `docs/superpowers/specs/2026-11-30-19tb-member-check-reads-repository-advisories-design.md`. One chunk, one pull request. Expected size: about 130 lines of code, 300 of tests and fixtures, 40 of README, wire text and changelog, beside the spec, this plan and the run record.

Revised after the independent pass at afe8a8b (five blockers, all fixed; the spec's "Review dispositions" lists them).

## Chunk: repository-read

### 1. `aitools_alerts/ruleset.py`

- [ ] Add `_AUTHORITY_REPO = re.compile(r"github\.com/([a-z0-9][a-z0-9._-]{0,99}/[a-z0-9._-]{1,100})/")` beside `_REPOSITORY`.
- [ ] Add `Ruleset.repositories(product) -> tuple[str, ...]` after `stands_for`: for each name in `stands_for(product)`, every value `e` of `self._index` with `e.name == name` (the index is keyed by identity, and a resolved component carries its own authority or its entry's), each of `e.authority` that `_AUTHORITY_REPO` matches whole, its group; sorted, each once. `()` for a name that stands for nothing. It reads the same strings `_source_matches` compares for `vendor_own`.

### 2. `aitools_alerts/verify.py`

- [ ] Constants: `_REPO_API = "https://api.github.com/repos/"`, `MAX_REPOS = 3`, `MAX_REPO_FETCHES = 5`, `_REPO = re.compile(r"[a-z0-9][a-z0-9._-]{0,99}/[a-z0-9._-]{1,100}")`. Add `repo_url`, `MAX_REPOS` and `MAX_REPO_FETCHES` to `__all__`.
- [ ] `repo_url(lookup_id, repo) -> str` after `url_of`: ValueError unless `norm_id(lookup_id) == lookup_id`, `ruleset.source_of(lookup_id) == "ghsa"`, `repo` is a str that `_REPO` matches whole and whose second part is neither `.` nor `..`. Returns `_REPO_API + repo + "/security-advisories/" + quote(lookup_id, safe="")`.
- [ ] `_patched(text)` beside `_pair`: None for None, for text that is empty after `strip()` and for `none` in any case; the stripped text when `versions.parse` reads it; else raises `_Bad`. Anything that is not a str or None raises `_Bad`.
- [ ] `_repo_reading(obj, lookup_id, repo)` after `_ghsa_reading`, per the spec's "The reading": the id, the `url` check with `_REPO_URL` (repository compared in lowercase), `state == "published"` or `withdrawn_at` set (both typed), severity with `unknown` as null, the vector by the same three holders, `cwes` from `cwe_ids` and `cwes[].cwe_id`, packages with `_patched(v.get("patched_versions"))`, `type` None, `repository` `repo`. The severity and vector lines move into one helper both readings call, so the two cannot drift. It returns the fields only: the ids a repository response names are not used.
- [ ] `_Run.__init__`: `self.absent: set = set()` (GHSA ids the database answered 404 for in this run), `self.repo_requests = 0` and `self.repo_memo: dict = {}` (`(id, repo) -> record or None`).
- [ ] `_Run.read`: one added line in the branch for a GHSA or MAL id: `if how == "absent" and source == "ghsa": self.absent.add(lookup_id)`. Nothing else in `read`, `_aliases`, `_spend` or `_get`'s accounting changes; `_get` gains a parameter `spend=None` (default `self._spend`) so the second pass counts on its own.
- [ ] `_Run._spend_repo()`: None when `self.repo_requests >= MAX_REPO_FETCHES` or the 30 seconds are over; else counts one and returns `min(TIMEOUT, left)`. It does not touch `self.requests` or `self.exhausted`.
- [ ] `_Run.repos(t)`: `()` unless `ruleset.source_of(t.first) == "ghsa"`; else the sorted union of `self.rs.repositories(name)` over `t.scope.values()` that are not None; `()` when there are more than `MAX_REPOS`.
- [ ] `_Run.vendor(t)`: None unless `t.first in self.absent`. For each repository of `repos(t)` in order: the memoised record, or one `_get(repo_url(t.first, repo), None, "ghsa", self._spend_repo)`; a 200 goes through `_repo_reading` and `_record(self.rs, "ghsa", [fields], [], None, self.now)`; any exception `read` catches there, and any answer that is no 200, gives None. An answer is memoised only when a request was made (`self.how != "cut"`). Returns the first record, else None. It writes nothing to `self.memo`, `self.cache` or `self.missed`.
- [ ] `_Run.thread(t, known_cves, first=None)`: `first = first if first is not None else self.read(t.first, known_cves)`. Given a repository record (its `lowers` is false, its first id no CVE) the rest runs as it stands: no related id is read, `whole` and `complete` are true, the ranges are the record's.
- [ ] `run`: collect, in the first loop, the targets it called `job.thread` for (`took`). After the loop and before the pruning: `for t in took: if job.clock() - start >= RUN_SECONDS: break; rec = job.vendor(t); if rec is None: continue; products = job.thread(t, known, first=rec); kept = _settled(results.get(t.key), products, t.key in again); results[t.key] = _entry(now, kept, job.stated, results.get(t.key), kept is products)`. The first loop is not changed.
- [ ] Module docstring: four addresses; when the fourth is asked; that the repository is the scope file's; fifteen requests.

### 3. Tests

`tests/test_verify_repository.py`, a new file (helpers `rurl(repo, i)` and `repo_adv(...)`, an invented response in the endpoint's shape with `SENTINEL` text):

- [ ] `repo_url` builds the one shape and refuses: a CVE or MAL id, an id `norm_id` would change, an upper-case repository, `owner/..`, `owner/.`, three parts, a part with `%`, `?`, `#`, a space or a slash, a non-string.
- [ ] `Ruleset.repositories`: Claude Code gives `("anthropics/claude-code",)` (and not `anthropic.com/`), Docker two, the component containerd its own one, Cursor none, the former name `MCP servers and clients` one, an unknown name none.
- [ ] A GHSA-first thread the database answers 404 for is confirmed from the repository's response; the URLs asked are the database's then the repository's.
- [ ] The database's entry wins: with a 200 there the repository is never asked. Any answer of the database other than 404 (403, 429, 500, a timeout, a damaged body) asks no repository.
- [ ] Each failure of the repository read leaves `unknown`, `unread`, and both addresses are asked again next run: 404, 403, 429, 500, a timeout, a body over the limit, bad JSON, another `ghsa_id`, a `url` of another repository or another id, `state` `draft`, `patched_versions` `"upgrade soon"`, `">= 2.0"` and `"1.0, 2.0"`.
- [ ] `patched_versions` empty, null and `None` read as no fix: a channel product with a listed CWE is then at notice, the thread at high `reading`.
- [ ] The vendor's fields below the level: `unknown`, `reading`, source notice. Above it (CWE-506 on a channel product, no fix, a thread at high): `contradicted`, `below-source`.
- [ ] Withdrawn by the vendor: a thread at high is `contradicted`, `unsupported`; at notice `confirmed`, `withdrawn`.
- [ ] A response whose packages bind none of the thread's products: `unknown`, `unauthoritative`.
- [ ] A `cve_id` the catalog lists starts no KEV request.
- [ ] A former name (`MCP servers and clients`): confirmed from `modelcontextprotocol/servers` through `pip:mcp-server-git`.
- [ ] Two repositories (Docker): the first answers 404, the second 200: judged from the second. Both 404: `unread`.
- [ ] More than `MAX_REPOS` repositories: none asked.
- [ ] Mixed run (criterion 6): six GHSA-first threads, five the database lacks (their repositories answer 404 too) and one it holds, ordered so the five come first: the sixth is read and confirmed in the same run, the ten database requests come before any repository request, and the run makes eleven or fewer plus five.
- [ ] The second pass's own ceiling: seven threads the database lacks, all with a good repository response: five are judged in the first run, two in the second, and no run makes more than `MAX_REPO_FETCHES` repository requests.
- [ ] The 30 seconds: a clock past `RUN_SECONDS` after the first pass: no repository request, and the first pass's `unread` result is stored with this run's time.
- [ ] Nothing is shared (criterion 6 and 7), each with the GHSA thread read first and with the CVE thread read first (the run orders by level, so the levels set it and the test asserts the order it saw): a GHSA-first thread the repository confirms, and a CVE-first thread that lists the same GHSA as an alias: the CVE thread's result, and `tried`, `since`, `counted` and `sources` in the cache, equal those of a run with no repository answer. The same with the CVE thread as a published lowering (`verify.at_level`): it stays `unread`, not confirmed.
- [ ] The cache after a confirmed repository read: no `sources` record for the id, `tried[id]` is `absent`, the file loads under `_well_formed`. A `reading` result is read again a day later: both addresses asked, neither request carries an ETag.
- [ ] Nothing a response says is stored or printed: the sentinel test's net gains a repository response.
- [ ] `test_no_url_of_an_event_is_requested`: a GHSA-first thread with hostile `sources` (a repository advisory link of another owner, a link with `..`), database 404; every URL asked is the catalog, the database, OSV or `repo_url` of a scope repository.
- [ ] `default_fetch` takes the new URL's path (the existing fake-connection test, one more case).

`tests/fixtures/verify/repository-advisories.json`: the twelve live responses cut to the keys `_repo_reading` reads (`ghsa_id`, `cve_id`, `url`, `state`, `withdrawn_at`, `severity`, `cvss_severities`, `cvss`, `cwes[].cwe_id`, `cwe_ids`, `identifiers`, `vulnerabilities` with `package`, `vulnerable_version_range`, `patched_versions`); no summary, description, credit or author.

- [ ] `tests/test_verify_repository.py`, `test_the_live_threads`: the twelve threads as the feed of 2026-11-30 states them (id, product name, ecosystem, fixed, actions; constants in the test), database 404 and the fixture at its repository URL. `verify.run` three times over one state directory, an hour apart: after the third the results are the spec table's; each run makes at most ten database and five repository requests. And with no repository answer the twelve are `unread`, which is v0.7.0's result.

Existing tests that assert an exact URL list for a GHSA-first thread whose database read is a 404 gain the repository request after the first pass's; each is found by running the suite and is updated to expect it, not loosened.

### 4. Text

- [ ] `README.md`, "Checking alerts against the source": four addresses, when the fourth is asked and whose repository it is, ten requests and then five; the unknown paragraph names the two standing cases (the vendor's fields give less than the level; a CVE CISA does not list); one sentence on `Upstream severity:` (the vendor's own word, printed, never a level).
- [ ] `aitools_alerts/config.py`: the default config's comment on what the check reads (`spec/wire.md` names no endpoint, so it is not touched).
- [ ] `CHANGELOG.md`, "Unreleased": what changed for a member, the seven and the five, that the poster is unchanged.

## Verification

- `python3 -m pytest -q tests/test_verify.py tests/test_verify_repository.py tests/test_ruleset.py tests/test_verify_cli.py` while building.
- `scripts/test-gate.sh` in a clone of the branch alone (the shared clone fails the public scan on other sessions' refs): exit 0.
- Replay: `verify.run` over the feed of 2026-11-30 with a fetch that answers from the saved live responses (scratchpad, not committed), run until no thread is unread: the twelve threads give the table.

## Acceptance

The spec's criteria 1 to 10. For the issue: each of the twelve GHSA-first threads is confirmed, or is `unknown` for a reason the README states; the nine of the first group are answered on the issue and filed.

## Rollback

Revert the merge commit. No state to migrate: the cache keeps its shape and holds no repository record.
