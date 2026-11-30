# Plan: the member's check reads a vendor's repository advisory (ai-tools-alerts#19tb)

Spec: `docs/superpowers/specs/2026-11-30-19tb-member-check-reads-repository-advisories-design.md`. One chunk, one pull request. Expected size: about 110 lines of code, 260 of tests and fixtures, 40 of README, wire text and changelog, beside the spec, this plan and the run record.

## Chunk: repository-read

### 1. `aitools_alerts/ruleset.py`

- [ ] Add `_AUTHORITY_REPO = re.compile(r"github\.com/([a-z0-9][a-z0-9._-]{0,99}/[a-z0-9._-]{1,100})/")` beside `_REPOSITORY`.
- [ ] Add `Ruleset.repositories(product) -> tuple[str, ...]` after `stands_for`: for each name in `stands_for(product)`, the entry of that name in `self._index`, each authority prefix that `_AUTHORITY_REPO` matches whole, its group; sorted, each once. `()` for a name that stands for nothing. It reads the same strings `_source_matches` compares for `vendor_own`.

### 2. `aitools_alerts/verify.py`

- [ ] Constants: `_REPO_API = "https://api.github.com/repos/"`, `MAX_REPOS = 3`, `_REPO = re.compile(r"[a-z0-9][a-z0-9._-]{0,99}/[a-z0-9._-]{1,100}")`. Add `repo_url` and `MAX_REPOS` to `__all__`.
- [ ] `repo_url(lookup_id, repo) -> str` after `url_of`: ValueError unless `norm_id(lookup_id) == lookup_id`, `ruleset.source_of(lookup_id) == "ghsa"`, `repo` is a str that `_REPO` matches whole and whose second part is neither `.` nor `..`. Returns `_REPO_API + repo + "/security-advisories/" + quote(lookup_id, safe="")`.
- [ ] `_patched(text)` beside `_pair`: None for None, for text that is empty after `strip()` and for `none` in any case; the stripped text when `versions.parse` reads it; else raises `_Bad`. Anything that is not a str or None raises `_Bad`.
- [ ] `_repo_reading(obj, lookup_id, repo)` after `_ghsa_reading`, per the spec's "The reading": the id, the `url` check with `_REPO_URL` (repository compared in lowercase), `state == "published"` or `withdrawn_at` set (both typed), severity with `unknown` as null, the vector by the same three holders, `cwes` from `cwe_ids` and `cwes[].cwe_id`, packages with `_patched(v.get("patched_versions"))`, `type` None, `repository` `repo`. Names: `cve_id` and `identifiers[].value`, as `_ghsa_reading` returns them. The shared lines (severity, vector, names) move into two small helpers both readings call, so the two cannot drift.
- [ ] `_Run.__init__`: `self.absent: set = set()` (GHSA ids the database answered 404 for in this run) and `self.repo_memo: dict = {}` (`(id, repo) -> (record or None, what the request met)`).
- [ ] `_Run.read(self, lookup_id, known_cves=frozenset(), repos=())`: the existing body runs once per id as today and, where `how == "absent"` and the source is `ghsa`, adds the id to `self.absent`. After the memo, `if rec is None and lookup_id in self.absent and repos: rec = self._from_repos(lookup_id, repos)`. A record found is stored in `sources` and in the memo, so a later thread of the run gets it.
- [ ] `_Run._from_repos(lookup_id, repos)`: for each repo in order, the memoised answer or one `_get(repo_url(lookup_id, repo), None, "ghsa")`; a 200 goes through `_repo_reading` and `_record(self.rs, "ghsa", [fields], named, None, self.now)`, with the same exceptions as `read` turning it into `refused`. The first record ends the loop. Without one: `cut` when any request was cut (the id joins `self.missed`, `tried` is left as the database's answer wrote it), else `none`, else `refused`, else `absent`; `tried[lookup_id] = [now, how]` for every answer but `cut`. With one: `tried[lookup_id] = [now, "record"]`.
- [ ] `_Run._repos(t)`: `()` unless `ruleset.source_of(t.first) == "ghsa"`; else the sorted union of `self.rs.repositories(name)` over `t.scope.values()` that are not None; `()` when there are more than `MAX_REPOS`.
- [ ] `_Run.thread`: `first = self.read(t.first, known_cves, self._repos(t))`. No other call of `read` passes `repos`.
- [ ] Module docstring: four addresses; when the fourth is asked; that the repository is the scope file's.

### 3. Tests

`tests/test_verify.py`, a new section "the vendor's repository advisory" (helpers `rurl(repo, i)` and `repo_adv(...)`, an invented response in the endpoint's shape with `SENTINEL` text):

- [ ] `repo_url` builds the one shape and refuses: a CVE or MAL id, an id `norm_id` would change, an upper-case repository, `owner/..`, `owner/.`, three parts, a part with `%`, `?`, `#`, a space or a slash, a non-string.
- [ ] `Ruleset.repositories`: Claude Code gives `("anthropics/claude-code",)` (and not `anthropic.com/`), Docker two, Cursor none, the former name `MCP servers and clients` one, an unknown name none.
- [ ] A GHSA-first thread the database answers 404 for is confirmed from the repository's response; the URLs asked are the database's then the repository's, in that order.
- [ ] The database's entry wins: with a 200 there the repository is never asked (criterion 6). A CVE-first thread whose alias the database lacks asks no repository.
- [ ] Any answer of the database other than 404 (403, 429, 500, a timeout, a damaged body) asks no repository.
- [ ] Each failure of the repository read is `unknown`, `unread`, and is asked again next run: 404, 403, 429, 500, a timeout, a body over the limit, bad JSON, another `ghsa_id`, a `url` of another repository or another id, `state` `draft`, `patched_versions` `"upgrade soon"`, `">= 2.0"` and `"1.0, 2.0"`.
- [ ] `patched_versions` empty, null and `None` read as no fix: a channel product with a listed CWE is then at notice (no `patched`), the thread at high `reading`.
- [ ] The vendor's fields below the level: `unknown`, `reading`, source notice. Above it (CWE-506 on a channel product, no fix, a thread at high): `contradicted`, `below-source`.
- [ ] Withdrawn by the vendor (`withdrawn_at` set): a thread at high is `contradicted`, `unsupported`; at notice `confirmed`, `withdrawn`.
- [ ] A response whose packages bind none of the thread's products: `unknown`, `unauthoritative`, and `cli`'s memory of support counts nothing (assert the result's `why`; the strike rule reads only `unsupported`).
- [ ] The ids the response names are stored (`names`) and not read on: a `cve_id` the catalog lists makes no KEV request.
- [ ] A former name (`MCP servers and clients`, the live case): confirmed from `modelcontextprotocol/servers` through `pip:mcp-server-git`.
- [ ] Two repositories (Docker): the first answers 404, the second 200, record found; both 404: `unread`, `tried` says `absent`.
- [ ] More than `MAX_REPOS` repositories (a thread of Docker, Rust and Tailscale products): none asked.
- [ ] The budget: with nine requests spent, the database's 404 is the tenth and the repository is not asked; the thread keeps its turn rule (`exhausted`), the id is in `missed`, nothing is stored as a result of this run.
- [ ] Two threads with one first id ask the repository once.
- [ ] The stored record has `etag` null; the next run sends no `If-None-Match` to either address; the cache file loads under `_well_formed` (criterion 7).
- [ ] Nothing a response says is stored: extend the existing sentinel test's net with a repository response.
- [ ] `test_no_url_of_an_event_is_requested`: a GHSA-first thread with hostile `sources` (a repository advisory link of another owner, a link with `..`), database 404; every URL asked is the catalog, the database, OSV or `repo_url` of a scope repository.
- [ ] `default_fetch` takes the new URL's path (the existing fake-connection test, one more case).

`tests/fixtures/verify/repository-advisories.json`: the twelve live responses cut to the keys `_repo_reading` reads (`ghsa_id`, `cve_id`, `url`, `state`, `withdrawn_at`, `severity`, `cvss_severities`, `cvss`, `cwes`, `cwe_ids`, `identifiers`, `vulnerabilities` with `package`, `vulnerable_version_range`, `patched_versions`); no summary, description, credit or author.

- [ ] `tests/test_verify_live.py`: for each of the twelve threads as the feed of 2026-11-30 states it (id, product name, ecosystem, fixed, actions; constants in the test), database 404 and the fixture at its repository URL: the result is the spec table's. A thirteenth assertion: the same threads with no repository answer are `unread`, which is v0.7.0's result.

Existing tests that assert an exact URL list for a GHSA-first thread whose database read is a 404 gain the repository request; each is found by running the suite and is updated to expect it, not loosened.

### 4. Text

- [ ] `README.md`, "Checking alerts against the source": four addresses, when the fourth is asked and whose repository it is; the unknown paragraph names the two standing cases (the vendor's fields give less than the level; a CVE CISA does not list beside an advisory GitHub has not reviewed); one sentence on `Upstream severity:` (the vendor's own word, printed, never a level).
- [ ] `spec/wire.md`: the sentence that lists what a member's check reads, if it names the endpoints.
- [ ] `CHANGELOG.md`, "Unreleased": what changed for a member, the seven and the five, that the poster is unchanged.

## Verification

- `python3 -m pytest -q tests/test_verify.py tests/test_verify_live.py tests/test_ruleset.py tests/test_verify_cli.py` while building.
- `scripts/test-gate.sh` in a clone of the branch alone (the shared clone fails the public scan on other sessions' refs): exit 0.
- Replay: `verify.run` over the feed of 2026-11-30 with a fetch that answers from the saved live responses (scratchpad, not committed): the twelve threads give the table.

## Acceptance

The spec's criteria 1 to 10. For the issue: each of the twelve GHSA-first threads is confirmed, or is `unknown` for a reason the README states; the nine of the first group are answered on the issue and filed.

## Rollback

Revert the merge commit. No state to migrate: the cache keeps its shape.
