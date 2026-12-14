# aqcf: a floor held to what the product can carry, and an end for a thread with no claim

Issue: ai-tools-alerts#aqcf (priority 1, must-fix list of the readiness review c3jx).
Sibling: ai-tools-alerts#1qdg uses point a's cap for the threads this issue does not name.
Revised after the independent spec review (fresheyes, gpt-6.3-astra, snapshot d13e82f).

## Problem

Nine threads posted 2026-11-07 to 11-11 stand at high, and no rule of the poster ever
moves them: eight for the MCP TypeScript and Python SDKs (CVE-2026-104850, -111767,
-111768, -111770, GHSA-f897-62hf-6gxq; CVE-2026-59951, -109527, -115563) and one for git
(CVE-2026-111760).

Measured 2026-12-14 from the poster's ledger (a read-only copy):

| Thread | Posted under | Scope class now | Level | Floor | Claim |
|---|---|---|---|---|---|
| CVE-2026-104850, -111767, -111768, GHSA-f897-62hf-6gxq | MCP TypeScript SDK (former name of `@modelcontextprotocol/sdk`) | catalog | high | high | none |
| CVE-2026-111770 | same | catalog | high | none recorded | none |
| CVE-2026-59951, -109527, -115563 | MCP Python SDK (former name of `mcp`) | catalog | high | high | none |
| CVE-2026-111760 | git | out, `channel_if` | high | none recorded | none |

Two causes, from the code at v0.8.1:

1. **The floor is not held to the product's class.** `recompute.floor` returns the
   recorded floor, or for an entry with none `min(level, reading_cap)`; both are high
   here. `recompute.judge` computes `highest(found, floor, "notice")`, high whatever the
   sources state, and returns with no wait. The scope file made the SDKs catalog
   products on 2026-11-24 (wa6n), whose class cap is notice, so no reading can post
   them above notice today, and the floor still holds them at high.
2. **A thread whose root carries no claim never ends.** `Run._renew` skips every entry
   with no standing claim. Such a thread is never renewed (right: readers do not decay
   it), never ended at 90 days, and never stepped down. It stays at its level on every
   reader until retention drops it, 400 days after its newest event. Every thread posted
   before gtw9 (2026-11-26) is such a thread: 29 of the 30 ledger entries today, the
   nine among them.

## Success criteria

1. A test: a ledger entry posted at high, with no recorded floor and no claim, for a
   catalog product (under its former name, as the live SDK threads are), whose source
   states notice when read whole. Hourly runs with no person acting lower it to notice
   after 24 hours held over complete reads, and not before; the lowering enrols nothing.
   A second test with a recorded floor of high, as six of the live threads have.
2. A test: a thread with no claim ends 90 days from its last level change (or its
   root), and is lowered once, to notice, the reply saying why; nothing after. It is
   never renewed and never stepped for want of confirmation. A level change restarts
   the 90 days. A step that could not be sent keeps the thread in the checkpoint.
3. Each of the nine named in the close-out with what the poster does to it, and the
   evidence read after the rollout (below).
4. The repo gate (`scripts/test-gate.sh`: public scan and the full suite) passes; the
   change stays under about 600 changed lines.

## Approach

### a. The floor is held to the product's class

- New `Ruleset.ceiling(product) -> str | None`: the highest level a reading can give
  the product by its scope class, `capped("critical", entry)` for each scope entry the
  name stands for (`stands_for`: itself, or every entry that lists a former name), the
  highest of them; None for a name that stands for nothing. For a catalog or out
  product it is notice, for one with `channel_if` the `channel_if_cap` (high), for a
  channel product critical. A former name listed by entries of two classes takes the
  higher cap, so the floor is never cut below what one of its products could carry.
  (The scope file's check requires entries that share a former name to share a class
  and `channel_if` today, so this is a guard against a later change of that rule.)
- `recompute.floor(entry, rs, scope=None)`: the floor as today, then held to
  `rs.ceiling(scope.name)` when a scope is given and it has one. `judge` passes its
  scope, and `leaving` takes one (new parameter), passed by `raised` and `judge`.
- The cap is applied where the floor is read, not written. `Entry.floor` stays the
  record of what readings of prose gave when the thread was sighted (`Run.one`'s
  `learn_floor`, unchanged); the recompute holds it to the cap each time it reads it.
  So nothing needs a sighting to take effect, and a product the scope file moves back to
  the channel class finds its old floor again. (Rejected: writing the capped value back
  at a sighting. The recompute never writes the floor, so the ledger would hold a mix of
  capped and uncapped values depending on which threads happened to be sighted.)
- What it changes, in `judge`: a lowering of a thread whose recorded or taken floor was
  above the cap can now reach the cap, under the same guards as before: every source read
  whole, 24 hours held, seven quiet days, the breaker (`select`). And the withdrawal
  (kk2q), which needs a floor of notice: a catalog thread with a recorded floor of high
  can now enter the state `withdrawn` when its advisory is withdrawn, and leaves it to
  notice when the advisory returns (`leaving`, which now caps the floor too). spec/wire.md
  "Leaving" says "what a reading of prose supports"; that is held to the class cap now,
  and the sentence says so.
- A raise is unchanged (`_rises`). A thread whose every read is unknown does not move.

### b. A thread with no claim ends by age, with one step to notice

Of the two ways the issue offers, the first: it ends by age as an enrolled one does
(65xv), 90 days (`RENEW_DAYS`) after its last level change, or its root when it never
changed (`max([posted_at, *(changed or ())])`, the expression 65xv uses).

- `Run._renew` hands an entry with no standing claim to a new `Run._age`: skip a
  synthetic or withdrawn (`gone`) thread, and one with work in flight (`busy`); end it
  (`Ledger.end`) at 90 days; then, while above notice and not sent again this run
  (`again`), queue one step to notice. `_step_down(e, old)` with `old` None lowers to
  notice instead of one level: the existing `AGED` line ("Level is now notice. This
  alert is N days old and is no longer renewed."), a level-only reply in each channel,
  journaled as every lowering is, with no claim (`_checked` gives none), as spec/wire.md
  already says of a level change that no reading states.
- **One step, not one per level.** A claimed thread that has ended is stepped a level at a
  time because each level decays on readers by its own TTL. A thread with no claim
  never decays on a reader, and a reader shows a thread at its widest level while a
  lowering waits for the member's check or its 72 hours (`pull.standing`: a newer
  lowering replaces the offer the reader had applied). A second step would therefore
  put the critical back on a reader that had applied the first, for the length of its
  wait or for good if refused. One step to notice cannot. Today no unclaimed thread is
  above high, so the difference is for later threads only.
- It is never renewed (a renewal is a claim; its root has none, so readers would not
  count it) and never stepped for want of confirmation (gtw9's 45 days count from a
  confirmation it never had).
- A step that cannot be sent does not take its roots out of the checkpoint (`unrenewed`):
  `_age` never marks one, and the steps loop calls `lapsing` only for a claimed thread.
  Listed, such a thread loses nothing (readers never decay it), and its step's reply
  must be listed for readers to apply it.
- `Ledger.end` and the ledger's entry check accept `ended` without `claim`.
- A raise above the level it ended at makes it an ordinary thread again (existing,
  `Ledger.record_reply`); a raise carrying a claim does not enrol it (only the root's
  claim does, spec/wire.md), so it ends again by age 90 days later.
- On a reader the step is a relay-bot level-only lowering below `reading_cap` (high).
  With no claim on the root `verify.claimed` is false, so the member's check cannot
  confirm it. It applies once checkpoints 72 hours apart have listed the reply. It does
  not apply while the member's own fresh read finds the source supporting more
  (`below-source`, refused at any age, and remembered across failed reads until whole
  reads give no more than notice); on a reader through 0.1.7, which skips lowerings; or
  while signer probation or a stale checkpoint holds the reader's clock. What the poster
  sends and what each member shows are reported apart.

Rejected: enrolling the thread when a reading of its first id is first counted. A
reader decays a thread only when its **root** carries a claim (spec/wire.md, "A thread
can decay only when its root carries a renewal ... a reply must not be able to end an
alert"). The root of a posted thread cannot change, so a claim on a later reply enrols
nothing; enrolling would mean posting the thread again, a new root and a duplicate alert.

### The below-widest rule (from the code review and its delta)

A thread whose root carries no claim and that stands below the highest level it has
stated is not lowered again, by `judge`, by `_age`, or by a reply that would end its
withdrawal below that level (`recompute.below_widest`). The ledger keeps that level
(`Entry.widest`), written from a thread's first lowering on; on a thread lowered before
the key existed it is unknown and taken as critical. A raise back to it clears the rule,
on readers (`pull._bot_reply` drops the waiting offer) and here.
A reader shows a thread at its widest level while a lowering waits, and a newer
lowering replaces the offer it had applied (`pull.standing`), so on such a thread a
second lowering that no member's check can confirm (no claim, so `verify.claimed` is
false) would bring the first lowering's higher level back for at least 72 hours, and for
good where the member's check reads more. On today's ledger that is OpenSSH alone:
critical lowered to high, which every reader would show at critical again while a
lowering to notice waited. It stays at high; ending it needs a reader that keeps an
applied lowering while a newer one waits, which 1qdg takes up. A withdrawn thread with
no claim whose advisory returns supporting less than its widest level stays withdrawn:
on readers the withdrawal reads as notice while it waits, and the reply would show the
widest level for that wait instead. A raise is unaffected. Neither it nor a thread already at notice is ended (Stage 1 code
review): `ended` takes a thread out of fix-joining (`_fix_thread`) and member release
(`lead`), which fits a thread leaving readers and not one that stays on them for good,
so `_age` ends only a thread it then lowers.

### c. CVE-2026-111770

Its advisory GHSA-jm63-cq47-j5jp (reviewed; read 2026-12-14) names npm
`@modelcontextprotocol/server` `>= 2.0.0, < 2.3.0`, fixed 2.3.0, and its source code
location is `github.com/modelcontextprotocol/typescript-sdk`: the version 2 server
package of the TypeScript SDK's own repository. So the thread does not name the wrong
project; the scope entry `@modelcontextprotocol/sdk` binds only the version 1 package,
and no entry binds the version 2 one.

Why no read moves it: the thread is under a former name, "MCP TypeScript SDK", which
stands for `@modelcontextprotocol/sdk`. `recompute.support` counts the response (a
reviewed advisory, whose class may lower with no product in hand, `Ruleset.lowers`), but
for a former name the thread is known only when a counted reading names one of the
products the name stands for (`named`, aabw), and this one names none. So the thread is
unknown, and `verify.judge` answers unknown on a member for the same reason. That is the
rule for a thread under a former name whose advisory stops naming, or never named, any
of its products: the name was once wider, and silence about those products proves
nothing. (A thread under a current product name is different: a complete authoritative
read that does not name the product is evidence, and lowers it to its floor.)

What the poster does to it: no read moves it; it ends by age under point b on
2027-02-05 (90 days after it was posted) and is lowered to notice. Follow-up
ai-tools-alerts#dn48 asks for the version 2 packages of the TypeScript SDK to be bound in the scope file,
which is a scope version change with its own review.

### d. CVE-2026-109527 and CVE-2026-111760

Their first advisories (GHSA-fmmv-w9g8-j3gc, GHSA-vp2w-7xxj-jvxr) are repository
advisories only: `api.github.com/advisories/<id>` answers 404 (re-read 2026-12-14), so
every read is unknown and nothing moves on reads. Reading a vendor's repository
advisory is ai-tools-alerts#92pz. Until it lands, both end by age under point b and are
lowered to notice. Point a holds git's floor at `channel_if_cap`, high, which changes
nothing for git.

### The nine, and what the poster does to each

| Thread | After the release |
|---|---|
| CVE-2026-104850, -111767, -111768, GHSA-f897-62hf-6gxq (TypeScript SDK), CVE-2026-59951, -115563 (Python SDK) | Floor held to notice. Their vendor advisories, read whole, state notice (re-read before the release): each starts a wait in the run that first reads it whole and is due 24 hours of complete reads later. When more than two threads, and more than a fifth of those read whole, are due within a day, the breaker holds them all and, after seven days, lets two a run through, oldest first. Expected, if the reads land close together: all six lowered to notice within about eight days of the install. Reads are rationed (ten a lane a run), so the order and the timing are observed, not promised. |
| CVE-2026-111770 (TypeScript SDK) | Unknown on every read (point c). Ends 2027-02-05, lowered to notice that day. |
| CVE-2026-109527 (Python SDK) | Unknown, a repository advisory only (point d, 92pz). Ends 2027-02-05, lowered to notice. |
| CVE-2026-111760 (git) | Unknown, a repository advisory only (point d, 92pz); floor stays high (`channel_if`). Ends 2027-02-09, lowered to notice. |

### Effect on the other threads of today's ledger

- The cap is the class's, so it reaches every judged thread. Chromium (CVE-2026-125350),
  a component of an `out` entry with no `channel_if`, marked exploited: ceiling notice,
  and KEV, which lists it, supports notice for an out product. It falls to notice under
  the same guards; KEV's lowering also waits for a later catalog version than the one
  its wait began with. OpenSSH (CVE-2026-123158) has the same ceiling but does not move:
  it was lowered once already, critical to high (`lowered`, the only live thread with a
  published lowering), and its root carries no claim, so the once-lowered rule below
  holds it. Both are among 1qdg's ten. The ny5g replay test, whose OpenSSH entry is
  fresh (never lowered), now expects notice where it pinned high. containerd (CVE-2026-95839,
  out) is not judged: a CVE alone, not marked exploited, has no source a lowering could
  rest on.
- MCP Inspector (five, catalog with `channel_if`): ceiling high, unchanged. "MCP servers
  and clients" (six): the former name of channel products, ceiling critical, unchanged
  (1qdg). Claude Code, OpenClaw, Hermes: channel, unchanged.
- Point b: a thread with no claim, above notice and not below its widest level, ends
  at 90 days from its last level change and is lowered to notice. The first, the
  threads posted 2026-11-07, end on 2027-02-05; nothing ends earlier.

### The catalog channel

With `spec/catalog-channel.json` present the poster posts a catalog root for each
in-scope thread whenever its advisory's fingerprint changes, and the level is in the
fingerprint. All nine, OpenSSH, Chromium, containerd and the MCP threads have catalog
roots today (the poster's catalog state, read 2026-12-14). So:

- Each SDK thread lowered to notice gets a new catalog root at notice, in the run that
  lowers it or a later one (the catalog snapshot follows the recompute in the same run;
  catalog products start at notice). That is the catalog's ordinary
  response to a level change, sent by the scheduled run; up to `MAX_PER_RUN` a run.
- Chromium lowered to notice no longer starts (an out notice starts nothing), so it
  leaves the catalog's snapshot and gets no new root; its earlier catalog root, at its
  earlier level, stays on the catalog channel, as OpenSSH's does. Retiring those is
  1qdg's (its acceptance names the mirror page's list).

## Blast radius and rollback

- Live effect of the release: over about a week, level-only lowerings to notice of the
  six SDK threads and Chromium, each in the thread's channels, and six catalog
  roots at notice, all sent by the scheduled poster runs; the digest reports the trip.
  No root in the feed, no renewal.
- Point b sends nothing before 2027-02-05.
- Rollback, as the 55r9 recipe separates tool and state: stop the poster's schedule;
  keep the live state directory as it is (never restore an older copy of it: the
  ledger, the send journal, the sent-event record and the checkpoint obligations move
  together, and an older copy would disown events already signed); with this release
  still installed, under the ledger lock, save every `ended` of an entry with no `claim`
  beside the ledger, keyed by root, and remove the key (v0.8.1 refuses such an entry,
  and validates the ledger as it takes the lock, so it cannot remove it itself); then
  reinstall the v0.8.1 executable from the tool backup, check it loads the ledger,
  restart the schedule and read the next run's summary line. Before 2027-02-05 no such
  entry exists. The plan gives the steps.
- Removing `ended` also removes the rule that an ended thread is raised only above the
  level it ended at: under v0.8.1 a thread ended at high and lowered to notice can be
  raised back to high by a source that still states high. That is a member-visible
  re-escalation, and the reason to keep the saved values for a reinstall.
- A lowering that went out cannot be recalled; a raise is still possible from any read
  that supports more.

## Evidence after the rollout

Run summaries are aggregate, so per thread: the poster's ledger (level, `lowered`,
`ended`, and each lowering's reply event id per channel, the durable record of an
acknowledged send), the recompute state (`dwell`, `recent`, `tripped`, captured while
present), and the signed checkpoint that lists each reply. Catalog roots are never in a
checkpoint: their record is the catalog state (key, fingerprint, non-null event id).
Age steps due in 2027, and any wait not yet ended, are reported as predictions.

## Alternatives considered

- Write the capped floor back to the ledger: rejected above (the recompute never writes
  the floor; one rule applied at use is uniform).
- Cap only for catalog products (the nine): leaves OpenSSH, Chromium and any future out
  thread with the same gap; 1qdg asked for the shared cap.
- One step per level for an unclaimed thread, as for a claimed one: rejected in b (the
  reader would show the higher level again while the second step waits).
- Enrol an unclaimed thread on its first counted reading: impossible on readers (point b).
- End an unclaimed thread by retention only (400 days): the status quo the issue asks to
  end.

## Assumes

- The vendor advisories of the six still state notice for the product on the day of
  the install; the poster re-reads them, and a change there changes the outcome, not
  the rule.
- No member notice and no public post: that is Joi's word (class a). The lowerings
  reach members only through the scheduled runs of the released poster.

## Review dispositions (spec pass 1)

BLOCKERs, all fixed above: the rollback (tool only, never the state backup; the `ended`
removal under the lock); the floor's persistence (applied at use, record unchanged);
the four tests that pinned the old behaviour (renew x2, ledger, OpenSSH replay: each
rewritten, their other checks kept); the reader's return to the widest level between
two steps (one step to notice); the `max` expression; the checkpoint exception (no
`lapsing` for an unclaimed thread, tested with the signer); Chromium and containerd
(named, Chromium falls, containerd not judged); the catalog roots (documented above);
the withdrawal (documented, tested, wire.md amended).
Code pass 1 (whole branch at 54fae0a): the reader's return to the widest level on a
thread lowered before (OpenSSH) led to the once-lowered rule above; the other findings
are disposed of in the kata comment.
SUBSTANTIVE: point c's explanation narrowed to former names (fixed); the reader's
refusals and old readers (fixed in b); the trip and its timing stated as observed, not
promised (fixed); test coverage: a recorded-floor case and a no-enrolment assertion
added, while the unknown-read interruption, the seven quiet days and the breaker keep
their existing tests (`test_advisory_recompute`, `test_recompute`), which this change
leaves as they are (rebutted in part); per-thread rollout evidence (fixed); the
rollback's re-escalation (fixed); the snapshot commit's subject (rebutted: a dangling
review snapshot, never on the branch).
