# 1qdg: an applied lowering stays applied while a lower one waits

Issue: ai-tools-alerts#1qdg. Sibling: ai-tools-alerts#aqcf (landed as v0.8.3).

## Problem

Ten threads posted before the version 2 rules stand at high or above for products the scope
file now classes `out`, or under a name no scope entry carries. The issue asks:
- what the poster does with each thread;
- that a member's check can confirm it;
- that after release a clean reader on a Mac with stock OpenSSH and no agent tool prints no
  match at high or critical from them, and the mirror page lists none of them at high or
  critical.

aqcf changed two of the ten. Its floor cap lowers Chromium and containerd: scheduled runs on
the poster started their 24-hour waits to notice on 2026-12-14. Its age end covers every
thread with no claim. What remains is one defect and two decisions.

**The defect.** OpenSSH (CVE-2026-123158) was posted at critical and lowered once, to high,
by ny5g. Its sources now support notice: KEV lists it, and its class (`out`) caps it there.
The poster does not lower it, because aqcf's below-widest rule holds it
(`recompute.below_widest`). The reason is a reader rule. When a relay bot publishes a new
lowering, it replaces the thread's offer (`pull._bot_reply`: `h.offered` takes the new
level). While the new lowering waits, the thread shows its widest state
(`pull._level_standing`). For a thread whose root carries no claim, a member's check cannot
settle a lowering below `reading_cap`: `verify.claimed` needs a claim on every stated level
above the target. So on every reader the second lowering waits 72 hours of checkpoints, and
during those 72 hours OpenSSH shows at critical where it showed high. The same holds for any
thread lowered twice, and for a withdrawn thread whose advisory returns, which the reader
reads as a second lowering after the withdrawal. aqcf's hold avoids the flash by never
lowering such a thread again, which strands it at its first lowered level.

## Decision

Fix the reader, then drop the poster's hold.

**Reader.** An offer that a new lowering replaces is kept, with the reply that published it.
While the newest offer has not applied, the thread stands at the lowest kept level that has
applied by the reader's existing rules for an offer. The thread never shows above a lowering
it already showed.

**Poster.** Remove the below-widest hold. A thread with no claim and a lower supported level
is lowered again, like any other, and its age end steps it down as for any thread.

## Reader rule, exactly

Thread gains `kept`: a tuple of `(level, reply id)`, oldest first. Each entry is an offer that
a later relay-bot lowering replaced. Built in `_bot_reply`, under the relay bot's rules only:
- **A level-only lowering arrives while `h.offered` names a different offer.** The old offer
  is appended to `kept` when its level is above the new one, or equal. A `WITHDRAWN` offer
  counts at `unchecked_level`, notice. Then every kept entry whose level is at or below the
  new offer's is dropped: the bot's newest word supersedes an older, lower one. A withdrawal
  replacing a level offer keeps that offer by the same rule, comparing at notice.
- **The same level arrives again.** It keeps its first reply, as today. `kept` is unchanged.
- **A block applies that names the widest state's level or raises it.** `offered` is cleared
  today; `kept` is cleared with it. The bot's word that the thread stands at the widest level
  ends every lowering.

In `_level_standing`, after the hold branch, nothing changes when the newest offer applies:
confirmed by the check, or stood unchecked. When it does not apply (waiting, refused, or never
eligible), each kept entry is tried from the lowest level up, by the same test an offer gets:
- `says(level)` is True;
- or `says(level)` is None, the level is not `NONE`, and the reply `_stood`.

A kept entry whose `says` is False does not apply. The first entry that applies sets the
thread's level, `replace(base(...), adv=replace(t.wide, level=kept_level))`. `refused` and
`waiting` keep naming the newest offer, as they do today. A kept `WITHDRAWN` applies at
notice and never hides the thread: the newest word, a level, says the advisory is back. With
no kept entry applying, the result is today's.

**Record of waits.** `pull.offers` keeps a record for each kept reply too, under the same
listing condition: the checkpoint lists the reply and its root. A kept lowering's 72 hours
therefore run on from its first listing, and do not restart when it is replaced.

**`cli._note_offers`.** Probation bars a kept reply exactly as it bars an offer: its time is
reset to the checkpoint's while a key on probation signed it or its root. A refusal recorded
for the root (`State.refused`) does not reset a kept reply's time. A refusal is the check
contradicting the newest offer; it says nothing against a lowering the thread already showed.
Resetting the time would raise the thread above what it showed, which is the flash this
change removes. A kept level the check contradicts is still refused at standing time, by its
own `says`.

**Mirror page.** `mirror/export_mirror.py` builds its list through `pull.standing` and
`pull._level_standing` with its own `since` record, so it gains the rule with no change.

## What happens to the ten

Observed means seen in the poster's ledger and recompute state on 2026-12-14. Predicted means
by the code and its tests.

| Thread | Product, class | Today | After this change |
|---|---|---|---|
| CVE-2026-123158 | OpenSSH, out | high; held by below-widest | lowered to notice by the scheduled runs (24h dwell, the breaker); a reader of this release shows high, then notice, never critical |
| CVE-2026-125350 | Chromium, out | wait to notice started (observed) | unchanged by this change; notice |
| CVE-2026-95839 | containerd, out | wait to notice started (observed) | unchanged; notice |
| CVE-2026-111760 | git, out with `channel_if` code-execution | high; repository advisory only (ai-tools-alerts#92pz) | stays high until its age end on 2027-02-09, then notice |
| GHSA-6hqx-gqrx-c5r2 and five more under "MCP servers and clients" | former name of seven channel MCP server products | high; floor taken as high (no recorded floor) | stay high until their age ends, 2027-02-09 (one) and 2027-02-16 (five), then notice |

**Decided: git stays high until its age end.** git carries `channel_if` code-execution, so
`channel_if_cap`, high, is its ceiling. The design keeps git's code-execution flaws at high.
The poster cannot read a repository advisory yet (92pz), so no read decides this thread. Its
age end is the rule that applies.

**Decided: the six MCP threads stay until their age ends.** "MCP servers and clients" is not
a name with no scope entry. Through scope `formerly` it stands for seven channel products
(`Ruleset.stands_for`), so its ceiling is critical. A member with one of those servers
installed matches the thread, and its level is that of a channel product. Their recorded
floor is empty, so the recompute takes their floor as `min(level, reading_cap)`, high: such a
thread cannot say what its level rested on. Lowering that assumption for pre-v2 threads would
lower a safeguard for channel products, which this issue does not ask for. They end by age.

**Acceptance as met.**
- A clean reader on a stock Mac with no agent tool matches OpenSSH and git. OpenSSH falls to
  notice after the dwell. git stays high until 2027-02-09: this release meets the stock-Mac
  clause for nine of the ten threads, and for git on that date.
- The mirror page lists the six MCP threads and git at high until their age ends.

This narrows acceptance. It is posted as `notice:` on the issue with the reason: a lowering
needs a source a member can check, and none of these seven has one the poster reads.

## Old readers

A reader older than this release still replaces the offer, so it shows OpenSSH at critical
for 72 hours of checkpoints while the second lowering waits. After that it shows notice.

**Decided: accept the flash on old readers, and name it in the release notes.** Rejected
options:
- **Keep the hold until members upgrade.** No wire signal tells the poster a reader's version.
- **Gate the lowering on a later date.** That only moves the flash.
- **Have a curator retract the thread.** That needs a person, and h29n gives the bot no
  retraction.

## Tests (acceptance)

1. **Reader.** A thread with a root at critical and no claim, a lowering to high that has
   stood 72 hours, then a lowering to notice. `standing` at any time before notice stands
   gives high, never critical, with `waiting` notice. After notice stands, it gives notice.
   With the check saying False for high, the thread is at critical with `refused` notice.
2. **Reader.** A withdrawal that applied unchecked (notice), then the advisory returns with a
   lowering to notice: the thread shows notice throughout and is never hidden by the kept
   withdrawal.
3. **Reader.** A block that names the widest level clears `kept`: the thread is at its widest.
4. **Reader.** `pull.offers` keeps a kept reply's time across its replacement. `_note_offers`
   resets a kept time under probation, not under a refusal of the newest offer.
5. **Poster.** A ledger thread posted at critical for an `out` product, lowered once to high,
   no claim, whose sources support notice, is lowered to notice with no one acting, and a
   clean reader built from the events confirms notice after the wait. The issue's
   acceptance test, written against the OpenSSH shape.
6. **Poster.** A thread whose product has no scope entry: its ceiling is None, so the floor is
   not capped; it does not move by reads and ends by age. The issue's second acceptance test.
7. **Poster.** The tests that asserted the below-widest hold (test_floor_cap,
   test_renew) are turned around to assert the lowering and the age step.

## Blast radius and rollback

- **The reader.** It changes what a member sees only on a thread with a replaced lowering,
  and only to show it lower than today, at a level it already showed.
- **The poster.** It lowers OpenSSH, and any thread with no claim held below its widest
  level. On 2026-12-14 that is OpenSSH alone; `widest` exists on no entry yet.
- **The wire.** No wire format change, no schema change, no ledger key change. `widest`
  stays a record.
- **Rollback.** Reinstall 0.8.5 on the poster. A lowering already published stays published.
  Old readers already handle it, with the flash. No ledger edit is needed: this release adds
  no state.
- **Install.** It waits on the poster host's recovery (jibot-code#xpta).

## Alternatives considered

- **Poster only: end OpenSSH by age.** It ends 2027-02-23, and the age step is a lowering
  too, so it flashes the same way.
- **Lower the taken floor for pre-v2 channel threads.** That lowers a safeguard (see above).
- **Re-post OpenSSH as a new thread at notice.** The bot has no retraction, so the critical
  root would stand beside it.

## Open questions

None blocking.
