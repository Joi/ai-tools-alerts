# The member's check reads a vendor's repository advisory (ai-tools-alerts#19tb)

## Problem

A member's source check (`aitools_alerts/verify.py`) reads a GHSA id at `api.github.com/advisories/<id>` and nowhere else. GitHub's advisory database does not hold every advisory a vendor publishes in its own repository: for twelve open threads on the feed whose first id is such a GHSA id (five MCP Inspector, six `mcp-server`, one OpenClaw; the issue counted eleven, the feed of 2026-11-30 holds a sixth `mcp-server` thread) that address answers 404. The check records `absent`, has no source, and the thread is `unknown`, why `unread`, for good.

The poster admitted each of these alerts from the vendor's own advisory. A member cannot check any of them.

Read on 2026-11-30, without credentials, for each of the twelve ids (the database's 404 was read for one of them and is the issue's finding for the rest):

- `api.github.com/advisories/<id>`: 404.
- `api.github.com/repos/<owner>/<repo>/security-advisories/<id>`: 200, JSON, 5 to 24 KB. It states the id, the CVE id, the severity word, the CVSS vector, the CWE ids, and per package the ecosystem, name, range and patched version.

The ruleset already has the class for this source: `ghsa-vendor`, a `ghsa` reading whose `repository` is one of the product's authority prefixes in `spec/scope.json` (`vendor_own`). It may set a level and may lower. Put to the ruleset as it is, the twelve advisories give, for the product each thread names, high for seven and notice for five (two state no CWE; three state CWEs no rule row lists). All twelve threads stand at high.

| Thread's first id | Repository | The vendor's fields give | Check after this change |
|---|---|---|---|
| GHSA-q978-78c7-phqw | modelcontextprotocol/inspector | high | confirmed |
| GHSA-4fc4-wcmh-4g86 | modelcontextprotocol/inspector | notice (no CWE stated) | unknown, `reading` |
| GHSA-6x67-4w4w-9f3w | modelcontextprotocol/inspector | notice (no CWE stated) | unknown, `reading` |
| GHSA-vcc9-3xgm-p9v4 | modelcontextprotocol/inspector | notice (CWE-200, CWE-346) | unknown, `reading` |
| GHSA-wmjf-2m46-2352 | modelcontextprotocol/inspector | notice (CWE-306) | unknown, `reading` |
| GHSA-6hqx-gqrx-c5r2 | modelcontextprotocol/servers | high | confirmed |
| GHSA-87qg-cmw8-jc5m | modelcontextprotocol/servers | high | confirmed |
| GHSA-9vjp-x34c-xg6v | modelcontextprotocol/servers | high | confirmed |
| GHSA-h2g3-rwxm-xfm3 | modelcontextprotocol/servers | high | confirmed |
| GHSA-pm7p-vphh-2cg7 | modelcontextprotocol/servers | high | confirmed |
| GHSA-8wv7-r664-7594 | modelcontextprotocol/servers | notice (CWE-15) | unknown, `reading` |
| GHSA-pw3x-g8v8-fvj2 | openclaw/openclaw | high | confirmed |

`reading` is the check's existing answer for a high whose source, read whole and with the say, gives notice: a high may rest on a reading of the advisory's text (`reading_cap`), which no program can check, so fields that give less neither confirm nor contradict it. The README already says so. For those five the check moves from "could not read the source" to "read it; the level is not the fields'".

Coordinator decision on the issue (c:xt74nt, 2026-11-30): the member's check reads the repository advisory where GitHub's database lacks the id, under the poster's discipline, and nothing waits for a person.

## Success criteria

1. For a relay-bot thread whose first id is a GHSA id that `api.github.com/advisories/<id>` answers 404 for, the check asks `api.github.com/repos/<owner>/<repo>/security-advisories/<id>` for each GitHub repository `spec/scope.json` lists as an authority of a product the thread is judged as, and judges the thread from a 200 that arrived whole, parsed strictly and is a reading the ruleset accepts.
2. With the twelve live responses above as fixtures cut to the fields read (no text of a response), the check gives the table's last column for each thread.
3. No text of an event enters the new URL but the id `norm_id` accepted. The repository comes from the scope file. `test_no_url_of_an_event_is_requested` is extended to the new address and still passes with a hostile `sources` list.
4. Every failure of the new read is `unknown`: a timeout, a 3xx, 403, 404, 429, 5xx, a body cut short, a parse error, a size overrun, a response that is another advisory, another repository's, not published, or whose patched version is text this reader cannot read as one version.
5. The run's limits hold: at most `MAX_FETCHES` requests and `RUN_SECONDS` a run, the new request counted like any other.
6. A thread whose first id GitHub's database does hold is read exactly as before: the same requests in the same order, the same results. So is every thread whose first id is a CVE.
7. The cache file keeps its shape and version: a v0.7.0 reader reads a cache this reader wrote and the reverse.
8. `spec/ruleset.json`, `spec/scope.json` and `trust/` are unchanged: no signing step.
9. The README names the fourth address, says when it is asked, and says why a check stays unknown for a thread whose vendor fields give less than its level and for a CVE that CISA does not list beside an advisory GitHub has not reviewed. It says what "Upstream severity" in a post is.
10. `scripts/test-gate.sh` passes.

## Approach

### The address and the repository

`verify.repo_url(lookup_id, repo)` builds `https://api.github.com/repos/<owner>/<repo>/security-advisories/<GHSA id>`. It raises ValueError unless `lookup_id` is a GHSA id as `norm_id` returns it and `repo` is `owner/repo` in lowercase, each part of `[a-z0-9._-]`, the owner starting with a letter or digit, neither part `.` or `..`. The host is `api.github.com`, already one of the three hosts `default_fetch` allows; no host is added and no redirect is followed, so a repository that moved is a failed read.

The repository is not taken from the post. `Ruleset.repositories(product)` gives, for a scope product or a former name (`stands_for`), the `owner/repo` of each authority prefix of the exact form `github.com/<owner>/<repo>/`, sorted. These are the only repositories whose advisory the ruleset reads as the vendor's own (`vendor_own` compares the same strings), so a link in a post could add none that counts. The decision on the issue words it as "the alert's own signed source link"; taking the repository from the scope file reads the same pages and keeps the rule the check has had since fv4g: no URL, title or other text of an event is ever requested.

A thread's repositories are those of every product it is judged as (`_Target.scope`), each once, sorted. With more than `MAX_REPOS` (3) none is asked: which three a member reads must not depend on anything but the thread. Today no thread has more than two.

### When it is asked

Only for a thread's first id, only when that id is a GHSA id, and only when this run's request to `api.github.com/advisories/<id>` met a 404 (`how == "absent"`). Any other answer there (a record, a timeout, a 403, a refused body) is what it was before. GitHub's database stays the first source: when it comes to hold the advisory, its entry is read and the repository is not asked.

Not for an alias beside a CVE first id, and not for an id a first response names. An alias counts only when its own response is an authority about ids (`lowers`) and names the CVE; a repository reading is no such authority (below), so the request would buy nothing. A 404 for an alias stays the answer it is under nx25.

`_Run.read(lookup_id, known_cves, repos=())` keeps its memo per id for the database's answer. The repository's answer is kept per `(id, repo)` in the run, so two threads with one first id ask once. Over the repositories in order: the first that gives a record ends the read. With no record, what the read met is the worst of the answers: `cut` (the budget ended before a request; the id is `missed`), `none`, `refused`, else `absent`. That is what `tried` records for the id, as for any other read.

A repository record is stored in `sources` under the id with `etag` null: the next read asks the database first, which has no use for the repository's ETag. So the cache's shape and `VERSION` stay. A stored record is never a fallback for a failed read, as before.

### The reading

`verify._repo_reading(obj, lookup_id, repo)` returns `(fields, the ids the response names)` or raises `_Bad`:

- `ghsa_id` equals `lookup_id`.
- `url` is `https://api.github.com/repos/<owner>/<repo>/security-advisories/<id>` (`_REPO_URL`), its repository in lowercase equals `repo` and its id equals `lookup_id`: the response says whose it is.
- `state` is `published`, or `withdrawn_at` is set. A draft, a closed one or one in triage is not read.
- `severity`, the CVSS vector (`cvss_severities.cvss_v3`, then `cvss_v4`, then `cvss`) and `withdrawn_at`: typed as `_ghsa_reading` types them.
- `cwes`: the union of `cwe_ids` (strings) and `cwes[].cwe_id`, sorted, each once.
- `packages`: per `vulnerabilities[]` entry the package's ecosystem in lowercase and name, `vulnerable_version_range`, and `patched_versions` as `first_patched`. The vendor types that field freely. It is taken when, trimmed, it is one version `versions.parse` reads; empty, null or the word `none` in any case is null (no fix stated, as the poster's `_stated_patch` reads the page); any other text refuses the whole response. A rule row with `patched` must not be met by a sentence, and one marked `stop_using` must not be met because a real fix was unreadable.
- `type` is null: only GitHub's database states one. `repository` is `repo`.

`fields` goes to `Ruleset.read("ghsa", fields)` through `_record`, unchanged. What follows from the ruleset as it is:

- For a product the response's packages bind and whose authority lists the repository, the class is `ghsa-vendor`: a level by its fields, `lowers` true. `judge` then gives `confirmed` (`match`; at notice `withdrawn`), `contradicted` (`below-source`, `unsupported` when the vendor withdrew it, `above-source` for a critical) or `unknown` (`reading`).
- The reading's own `lowers` (its authority about a product it does not name, and about which other ids are the same advisory) is false: `type` is null, so the row without a product is `ghsa-other`. So a repository advisory that names none of the thread's products leaves the thread `unknown`, `unauthoritative`, never `unsupported`: it puts nothing at notice and counts no strike against the poster's key. And the ids it names are not read on. A CVE id the vendor states is stored in `names` and nothing more.
- A package that binds a product of another repository's vendor gets `ghsa-other` for that product: notice at most, `lowers` false.

### What does not change

- The poster. `poster/sources.Reader` still reads `api.github.com/advisories/<id>` only, so its recompute still calls these threads unknown and changes no level on them. It publishes nothing a member cannot confirm, which is the side the invariant guards. Reading the repository in the poster's lanes changes what it raises, lowers and claims; it is filed as its own issue.
- The nine threads of the issue's first group (eight CVE-first, GHSA-f897-62hf-6gxq). Their sources are read today and settle nothing: the CVE is not in CISA's catalog, the alias is an advisory GitHub has not reviewed, and the level, high, is above what the fields give. What the poster's recompute concludes for them, and the rule that holds them at high, is reported on the issue and filed; no code here changes it.
- `spec/ruleset.json`. Its description says a `ghsa` reading is `api.github.com/advisories/<GHSA id>`; a reading built from the repository's own entry has the same keys and the same meaning for each. The sentence is corrected with the next ruleset version, since any byte of that file changes the digest the trust root pins.

## Alternatives considered

- **Read the page `github.com/<owner>/<repo>/security/advisories/<id>`, as the poster's admission does.** It needs a fourth host, an HTML parser of a megabyte page in the member's CLI, and gives no CWE and no CVSS vector, so the ruleset could give no level from it: every thread would stay `reading`. The JSON entry is the same advisory, typed.
- **Take the repository from the post's source link.** Same pages, since only a repository in the scope file counts; and a URL of an event would be parsed into a request, which the check has never done.
- **Ask the repository first, or always.** One more request for every GHSA thread, against a limit of ten a run, to learn nothing where the database has the entry with its review state.
- **Ask for an alias too.** Buys nothing while a repository reading does not tie ids; making it tie them is a change to who has the say about a CVE, not part of reading a first id.
- **Give a repository reading the say about products it does not name.** A vendor advisory whose only package this reader's scope file does not bind would then contradict a true alert and count against the poster's key.
- **Leave these threads `unread` and say so in the README.** Rejected on the issue.

## Blast radius and rollback

Member CLI only: `aitools_alerts/verify.py`, one method on `ruleset.Ruleset`, tests, README, `spec/wire.md` prose, changelog. A member on v0.7.0 or earlier is unaffected and keeps `unread` for these threads. A member on the new release makes at most three more requests to `api.github.com` for such a thread, inside the run's ten.

What a member sees change: seven threads go from not verified to confirmed. None of the twelve becomes contradicted today. A vendor that later withdraws its advisory turns its thread to `unsupported`, shown at notice, which is the existing rule for a withdrawn advisory.

Rollback is installing the earlier release. The cache needs nothing: a record a repository gave has the shape of any other.

Release: no signing step and no manifest change. Members need the new release for the new results; the release session's note goes on ai-tools-alerts#tbtn.

## Open questions

None that blocks. Assumes: GitHub keeps answering `repos/<owner>/<repo>/security-advisories/<id>` without credentials for a published advisory of a public repository, inside the 60 requests an hour it allows one address. If it stops, these threads are `unread` again, as today.
