# A vendor's repository advisory sets a level (ai-tools-alerts#m50q)

Date: 2026-12-20. Main at v0.8.5 (`6d3f382`). Standing ruling (2026-11-23): no person acts in any path.

## Problem

The channel has carried no alert since 2026-11-24. The public catalog holds three notices whose own block
states an upstream severity of high, each for a channel product with a fix and an upgrade action. Read on
2026-12-20 without credentials, with this checkout's readers and ruleset:

| Advisory | Database (`api.github.com/advisories/<id>`) | Vendor's repository entry | Why it is a notice |
|---|---|---|---|
| Hermes GHSA-8hwc-9vw4-p6q9 (posted 12-03) | 200 since GitHub reviewed it on 12-10: CWE-78, CWE-862, high by the rules | 200, the same fields | The database answered 404 when it was admitted (the vendor published on 12-02), so no reading set a level. Admission retries for 7 days from first sight; the review came on day 8. Nothing rates a notice again after that |
| Cursor GHSA-9c7f-cw7v-hw39 (12-15) | 404: GitHub's "other" ecosystem, never reviewed | 200: CWE-347, CVSS 7.8, patched 3.32.25 | No reading (404), and CWE-347 is in no channel row |
| Hermes CVE-2026-153026 / GHSA-jhq9-2fj9-wjvq (12-16) | 404 | 200: CWE-88, CWE-352, patched 1.0.1 | No reading (404); CWE-88 and CWE-352 are in no channel row; and the thread's first id is the CVE, beside which neither side reads a vendor's repository entry |

So three causes, not one: the poster reads the database only (the member's check has read the repository
entry since ai-tools-alerts#19tb); two CWEs are in no row; and a notice, once listed by a digest, is never
rated again, whatever its source comes to state. This change answers the first two; the third is
ai-tools-alerts#ark8. The third notice has a fourth cause that this change leaves, and
so has the second: Cursor's notice was first seen on 12-15, eleven days after its source was published
(the authority gap of ai-tools-alerts#36r3), and an advisory more than seven days old at first sight posts
no root (ai-tools-alerts#0dvh).

## Success criteria

1. A candidate whose vendor page confirms it and whose GHSA id the database answers 404 for is admitted with
   a `ghsa` reading built from `api.github.com/repos/<owner>/<repo>/security-advisories/<id>` by the
   member's own builder, and its root carries a claim (unless the claim passes `wire.MAX_CLAIM_BYTES`, when
   the root goes out without one, as for any reading since ai-tools-alerts#hh5s). Test.
2. The recompute judges a GHSA-first thread the database lacks from the same entry: raised when the vendor's
   fields state more; a wait for a lower level starts only on a whole read that states less, never on a
   404 or a failure; never below its prose floor. Tests.
3. For each of the twelve threads of `tests/fixtures/verify/repository-advisories.json`, the member's check
   of the posted block (`verify.run`) and the poster's recompute of the ledger thread (`recompute.support`
   through `sources.Reader`) agree: where the member answers `confirmed` at high the poster finds high, and
   where it answers `unknown` (a reading) the poster finds less than the level. Test.
4. GHSA-9c7f-cw7v-hw39's shape (repository entry only, CWE-347, patched) is high on both sides: seen within
   a week of its publication, the poster posts a root at high, and a member's check of that root answers
   `confirmed`. Tests.
5. `scripts/test-gate.sh` exits 0.

## Approach

### A. The poster reads the vendor's repository entry (`poster/sources.py`, `poster/main.py`)

`Reader.read(lookup_id, lane, repos=())`. The database is asked as today. When it answers 404 for a GHSA id
and `repos` is given, each repository is asked in order at `verify.repo_url(id, repo)`, with the member's
limit (`verify.LIMITS["ghsa"]`), no redirect and the lane's timeout; the first 200 that arrives whole, parses
strictly and passes `verify._repo_reading` and `verify._record` is the `Read`. Its `names` are empty and its
`lowers` is the record's own (false: a repository entry has no say about another id or another product), so
`sources.chosen` reads nothing on from it and `sources.tied` ties no CVE first id to it, exactly as
`verify._Run.thread(first=...)` does.

- Bounds: a repository request spends the lane's own share (`LANE_READS`, `LANE_SECONDS`). A run still makes
  at most 10 requests a lane, so the address stays under GitHub's 60 an hour. A share spent before the
  repository request leaves the id in `unread`, not memoised.
- Host allow-list: `verify.repo_url` builds the only URL; the repository is never text of an event or a
  page. `Run._repos(scope)` is `Ruleset.repositories(scope.name)`, and none when there are more than
  `verify.MAX_REPOS`, as `verify._Run.repos`.
- Only the first id: the thread lanes pass `repos` only when the id asked for is the thread's first id
  (`Run._thread_read`, used by `_judge`, `part` and `_raise_clears`). Admission passes them only for the
  GHSA id its page confirmed, with that candidate's own product's repositories. The database's answer is
  memoised by id and a repository's by (id, repository); a read made without `repos` never returns a
  repository entry, in either order of calls.
- Provenance: `Reader.absent(id)` says the database answered 404 for the id in this run, so a `Read` of it is
  a repository entry. `Run._tied` keeps such a reading only when its id is the post's first id. Without
  this, a first id whose database entry names GHSA B would tie B's repository reading to the thread, and
  a member's check, which reads B from the database, could not reach it.
- A 404 stays "never a withdrawal": with no repository, or none that answers, the read is unknown as today.
- What may lower: nothing new. A repository reading is judged by ny5g's rules like a database one: only a
  200 that arrives whole, parses strictly, says it is this advisory of this repository and names the
  product counts; a lower level must stand in such reads for 24 hours, the thread quiet for a week, the
  breaker closed. A vendor who edits a CWE out of its own advisory has changed its statement. A timeout, a
  404 and a 5xx of the repository are unknown and start no wait. The step-down of a thread no read confirms
  (ai-tools-alerts#65xv) is unchanged and applies to these threads as to any.
- A limit, in the safe direction: beside a repository reading the poster still counts the thread's
  published CVE aliases as ids it could not judge (`recompute.support`), so such a thread is raised but
  never lowered by the recompute, while a member's check, which reads no alias beside a vendor's entry,
  can confirm it. It is said in the README.

### B. Ruleset version 5 (`spec/ruleset.json`, `ruleset.VERSION`)

Every advisory of the public catalog for a channel or `channel_if` product was read on 2026-12-20 (database,
else repository; nine low or moderate ones were not reached within the unauthenticated limit). Those with an
upstream severity of high or critical that the version 4 rows leave at notice by their fields:

| Advisory | Product | CWEs | Stands at | Decision |
|---|---|---|---|---|
| GHSA-9c7f-cw7v-hw39 | Cursor | 347 | notice | add CWE-347 |
| GHSA-jhq9-2fj9-wjvq | Hermes | 88, 352 | notice | add CWE-88; decline 352 |
| GHSA-pq7j-f95f-qfcv | Claude Code | 494, 829 | high, by a reading of prose | add CWE-494; decline 829 |
| GHSA-p22p-9ph6-gmrh | Hermes | 15, 426 | high, by a reading | add CWE-426; decline 15 |
| GHSA-8wv7-r664-7594 | mcp-server-git | 15 | high, by a reading | decline |
| GHSA-4fc4-wcmh-4g86, GHSA-6x67-4w4w-9f3w | MCP Inspector (`channel_if`) | none stated | high, by a reading | nothing to add |
| GHSA-vcc9-3xgm-p9v4 | MCP Inspector | 200, 346 | high, by a reading | decline |
| GHSA-wmjf-2m46-2352 | MCP Inspector | 306 | high, by a reading | decline |

The two rows whose condition is `scope: ["channel"]` (`ghsa-vendor`, `ghsa-reviewed`) gain four CWEs. Every
raise still needs a product of class channel and a first patched version (`patched: true`), so a member has
the product and an upgrade.

(A first patched version in the reading is not always an upgrade in the block: when the vendor states a
fix per range the block states none and the post says so, ai-tools-alerts#431b. Unchanged.)

- **CWE-347** (signature not verified), with the bypass group. The tool runs or trusts what it should have
  refused: for Cursor, an unsigned extension runs with the user's privileges. Member: upgrade.
- **CWE-88** (argument injection), with code execution. It is the child of CWE-77, which the row already
  names: an option smuggled into a command the tool runs (`git --output=`, `--upload-pack`). Member: upgrade.
- **CWE-494** (code downloaded without an integrity check) and **CWE-426** (untrusted search path), with
  code execution: the tool runs code an attacker supplied. The two threads above stand at high only by a
  reading, which a member's check answers `unknown` for; with the row it can confirm them. Member: upgrade.
- Declined: **CWE-352** (the delivery, not the consequence; the one case is carried by CWE-88); **CWE-829**
  (each case is carried by 494 or 94); **CWE-15** (it states no consequence; its one remaining case stands
  by a reading); **CWE-200, 306, 346** (Inspector only, a catalog product whose `channel_if` rows name
  code execution alone, by design). The `channel_if` rows are unchanged: no advisory read would move.

Version: the rules change, so the digest changes. As in ai-tools-alerts#36r3 the file becomes version 5,
above the committed pin (version 3): a CLI of the new release is not out of date and needs no certificate;
a CLI of 0.8.5 keeps version 4, and one of 0.8.4 or earlier version 3 with the pinned digest. Claims the
poster signs name ruleset 5, which an older CLI cannot check: for a raise it then judges from its own reads
by its own rules, finds the source below the post and shows the raise as "not verified from this machine"
(the unknown-raise rule of ai-tools-alerts#tavj). It shows more, never less. The tests that state the
version (`tests/test_ruleset.py`: the shipped version, `test_the_pin`, the older-claim test) move with it.

### C. Split out: a catalogued notice is rated again (ai-tools-alerts#ark8)

The first design of this change had a third part: a pass over the catalog inventory that reads a listed
notice's source again and posts a root when its fields now support more. Two independent reviews found
eleven and then seven defects in it (first sight is not the block's `posted_at`; a pointer's traces in the
state; prose reaching an existing thread through a learned alias; a fix group's date rule), and with it the
change passed 600 lines. It is ai-tools-alerts#ark8, priority 1, with the draft and every finding. This
change gives it what it needs: the reading (A) and the rows (B).

What the live run will do with the three once this change is released, by rules that stand:
- Hermes GHSA-8hwc-9vw4-p6q9: stays a notice until ai-tools-alerts#ark8 lands or the collector sends the
  finding again; either then posts a root at high (news at first sight; the database now states CWE-78
  and CWE-862).
- Cursor GHSA-9c7f-cw7v-hw39: stays a notice. Its fields give high under version 5, but it was eleven days
  old when the poster first saw it, and 0dvh posts no root for that. The next Cursor advisory, seen within
  a week, posts at high (criterion 4).
- Hermes CVE-2026-153026: stays a notice (next section).

### Not raised by this change: Hermes CVE-2026-153026

Its first id is the CVE. Beside a CVE first id both sides read an alias from the database only, and count it
only when its response names the CVE; the member asks a repository for a first id alone (19tb). The poster
could read the entry at admission, but `_tied` drops a reading a member's check cannot reach, by the
invariant that the poster publishes no level a member cannot read. Whether a vendor's own entry may tie an
alias to a CVE first id, on both sides, is item 2 of ai-tools-alerts#92pz, which stays open for it with
this case named and priority 1. With CWE-88 in the rows, that decision is all that keeps it at notice.

## Alternatives considered

- **The page's severity word sets the level.** Rejected in 9kgk: the word is not a consequence, and a member
  cannot recompute it.
- **A separate count for repository requests, as the member's `MAX_REPO_FETCHES`.** Rejected: four lanes of
  10 with 5 more each could pass 60 requests an hour from one address. Inside the share it cannot.
- **Exempt Cursor GHSA-9c7f from the age rule, so it posts a root now.** Rejected: it reverses 0dvh for
  the case it was written for (a root in the interrupt channel 16 days after the source). One directive
  reverses this.
- **Lead a new root with the GHSA id when the CVE-first reading is the vendor's.** Rejected here: it changes
  the id the catalog and the collector know the advisory by; decided with 92pz item 2.
- **Add every CWE of the table.** Rejected: 15, 200, 306, 346, 352 and 829 state no consequence a member
  acts on differently, or are carried by another CWE.
- **Ruleset stays version 4 with a new digest.** Rejected as in 36r3: the committed pin would call every
  checkout out of date.

## Blast radius and rollback

- Poster: no more requests to `api.github.com` than today's 10 a lane, but an id the database lacks now
  costs two, so a lane reads as few as five such ids a run. Existing GHSA-first threads the database lacks (twelve on the feed) become
  known to the recompute: seven are confirmed at their level; five stand above their fields by a prose floor
  and are not lowered below it (`recompute.floor`). A lowering still needs every rule of ny5g.
- Members: a CLI of the new release reads version 5. Older CLIs are unchanged except as stated under B.
- No wire format, schema, manifest, ledger or state-file change.
- Rollback: install 0.8.5. Roots already posted stay; an older poster leaves such a thread unknown, as before.
- Release steps (for ai-tools-alerts#078t, not done here): the tag, the installs, and, when the root next
  signs a certificate, a pin of version 5 with this digest and `min_version` 3.

## Open questions

None that a person must answer. Whether ai-tools-alerts#8nb4 (the CLI reads the catalog) should come before
a public post is answered in the issue's close-out comment: yes, and why.

## Size

A and B came to about 600 changed lines with tests, so C was split into ai-tools-alerts#ark8 before it was
built, as a `notice:` comment on the issue says.

## Review dispositions (design review, fresheyes, gpt-6.2-sol high, snapshot 8bf6f77)

Eleven findings rated BLOCKER, three SUBSTANTIVE.

1. BLOCKER, the reader's memo is keyed by id alone: fixed. Database answers by id, repository answers by
   (id, repository); admission passes the candidate's own product's repositories. Tests for both call orders.
2. BLOCKER, `_tied` lets a repository reading of an id the first id's database entry names reach the
   thread: fixed (`Reader.absent`, section A "Provenance"). Test.
3. BLOCKER, part C can promote on prose alone: part C is split out; carried to ai-tools-alerts#ark8.
4. BLOCKER, a repository response can lower through omitted fields, and the timed step-down: fixed by
   stating the rule (section A "What may lower") and testing it; no new lowering rule. The step-down is
   65xv's and unchanged.
5. BLOCKER, the age decision is lost to an undated fresh sighting ahead of the pointer: carried to
   ai-tools-alerts#ark8.
6. BLOCKER, a recheck can re-list a notice whose digest marker was evicted: carried to ai-tools-alerts#ark8.
7. BLOCKER, pointers accumulate in the deferred list and can be starved of pages: carried to
   ai-tools-alerts#ark8.
8. BLOCKER, a duplicate root after a lost acknowledgement with no mirror for 72 hours: not changed. It is
   jsje's decision 2 for every root; this change adds no send path.
9. BLOCKER, the inventory key of a notice that a fix group puts under another first id stays a notice: not
   changed in the poster. A catalog post is never taken back, so the inventory cannot fix what readers see;
   the reader's rule must go by aliases. Noted on ai-tools-alerts#8nb4.
10. BLOCKER, the fixture comparison compares one function with itself: fixed (criterion 3). The one
    disagreement it found, a published CVE alias beside a repository reading, is stated as a limit.
11. BLOCKER, the version bump fails `test_the_pin` and the older-claim test: fixed (section B). Its second
    half, the Cursor test of part C, goes with part C.
12. SUBSTANTIVE, a claim over 2,048 bytes: criterion 1 now says so; behaviour is hh5s's.
13. SUBSTANTIVE, a patched version in the reading is not always an upgrade in the block; and which release
    carries which ruleset: both corrected in section B.
14. SUBSTANTIVE, the snapshot commit's message: rebutted. The snapshot is a dangling commit for the
    reviewer, never pushed.

After the plan review (fresheyes, gpt-6.2-sol high, snapshot 9705a6d), part C left this change; findings 3,
5, 6 and 7 of the list above go with it to ai-tools-alerts#ark8.
