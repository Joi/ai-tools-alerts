# A several-range advisory publishes a range and a fix a member's check confirms (ai-tools-alerts#431b)

## Problem

The vendor's advisory GHSA-pw3x-g8v8-fvj2 (OpenClaw) states two ranges:
`>= 2026.9.2, < 2026.10.33` patched in 2026.10.33, and `>= 2026.11.1, < 2026.11.4`
patched in 2026.11.4. The feed thread dec95abe was posted with the first range
and no fix. Its second reply (2026-12-04, v0.8.0) says `affected >=2026.9.2,<2026.10.33`,
`fixed 2026.11.4`, action upgrade to 2026.11.4: one range with the other range's fix.
A member with `verify = "all"` refuses it as a narrowing the source does not state; a
member whose check cannot read the source applies it after 72 hours and stops matching
2026.11.1 to 2026.11.3. The live ledger entry on the poster (read 2026-12-14) holds
exactly that product and action.

### Where the two values come from (question 1)

1. `rules.evidence`, for a product with several matching blocks, gives the highest
   patched version as the fix and `UNEXPRESSED` as the range (xkbf's rule, dmmf).
2. `main.Run.plan_known`, composing a reply to an open thread, takes the read's fix
   (`own_fix`) but keeps the thread's old range whenever the read's range is one the
   schema cannot say (`c.affected if schema_affected(c.affected) else (was.affected or
   c.affected)`). The reply carries the old single range beside the new highest fix.

### Why xkbf's rule does not carry over (question 2)

`verify._states` requires, for every range the source states, an entry that matches
every version of that range and whose `fixed` is absent or equal to that range's own
first patched version. With two ranges fixed in two versions no entry with a `fixed`
satisfies both. Probed at main 09552f3:

| entry (affected / fixed) | rule 1 | rule 2 |
|---|---|---|
| `>=2026.9.2,<2026.10.33` / `2026.11.4` (what was posted) | no | no |
| none / `2026.11.4` (xkbf's rule) | no | yes |
| none / none | no | no |
| `>=2026.9.2,<2026.11.4` / none | yes | yes |
| one entry per range, each with its own fix | yes | yes |

The highest fix is "a version the source did not call the fix" for every earlier range.
So when the ranges carry different fixes, a post may state a covering range and no
fixed version; when every block names the same fix, xkbf's rule (no range, that fix)
is confirmable and stays.

One entry per range is exact and the wire schema allows several entries, but the
poster, its ledger, the catalog and every post line assume one product entry with one
range and one fix. That is a change well past 600 lines. Rejected for this issue.

## Design: the decision stays inside, only the publication changes

A first draft replaced the candidate's `fixed` with a new marker. The spec review showed
that `c.fixed` is read by much more than publication: the level (`level_for`, `_rate`'s
retry with the thread's fix), the prose floor, fix groups (`ledger.fix_key_of`,
`_leaves`, `_group_range`, `_join_range`) and held notices. Changing it moves all of
them. This design leaves `c.fixed` as it is (the highest fix, which keeps every one of
those rules exactly as today) and changes only what a post publishes.

1. `rules.evidence` sets a new `Evidence.per_range` when the product's matching blocks
   name more than one distinct patched version (distinct by `versions.parse`; a single
   block's own comma list of several versions counts too), every block names one, and
   every block states a range the schema can say. Then `affected` is the hull of the
   blocks' ranges: the lowest lower bound and the highest upper bound, each with its
   inclusiveness; a side is open when any block leaves it open; both open is `*`.
   `fixed` stays `_highest` (unchanged). In every other case `per_range` is False and
   `affected` / `fixed` are exactly as today (`UNEXPRESSED` and the highest or common
   fix, `None` when a block states none). A range the schema cannot say, or a block with
   no range, gives no hull: that advisory keeps today's statement, which a member's check
   may not confirm; it is a limit of this issue, filed as a follow-up.
2. `Candidate.fix_per_range: bool = False`, set in `main.Run.admit` from the evidence.
   Like `readings`, it is not kept in the state file: a deferred candidate is admitted
   again and read again.
3. `compose.root_post`, when `c.fix_per_range` and the level is not critical, publishes
   the product with `affected` as given (the hull) and `fixed` null, and no upgrade
   action. The Do line says "upgrade <product> to the fixed release the source names"
   (the existing unexpressed-fix sentence). A critical needs a complete action (9kgk:
   an upgrade to a stated version), so a critical keeps today's publication; filed as a
   follow-up (no critical thread on the feed has two ranges today).
4. `compose.reply_post` / `reply_post_ja`: the actions line for a change that leaves no
   fixed version on a `fix_per_range` candidate says the same Do sentence instead of
   "No action listed now". The patch carries `actions: []`, which `_publishable`
   requires (every action must be an upgrade to the product's `fixed`); a member's
   reader keeps the earlier upgrade action (actions only widen) and counts the attempt
   in its pull statistics as `narrowing 1`. That earlier action, upgrade to 2026.11.4,
   is true for every affected version.
5. `main.Run.plan_known`: the per-range publication applies on the plain branch only.
   A fix group (faxq) or a joined thread (btqg) carries several advisories and its fix
   covers them all; `k` gets `fix_per_range=False` there and publishes as today. On the
   plain branch nothing else changes: with a hull the read's range is one the schema
   can say, so `c.affected` is taken, and `own_fix` takes the read's (highest) fix,
   which root_post then withholds from the block.

The other one-read gap the review named (a read with no fix, or an unreadable one,
leaves the thread's older fix beside a new range) is the feed's "a run never lowers a
fix" rule, not this advisory's shape. It is filed as a follow-up, not changed here.

## The standing thread

The poster reads GHSA-pw3x-g8v8-fvj2 in admission's rotation (log, 2026-12-14). The
first run of the released fix that reads it plans the thread: `c.fixed` 2026.11.4,
`c.affected` `>=2026.9.2,<2026.11.4`, `fix_per_range`. root_post gives products
`>=2026.9.2,<2026.11.4` / null, which differ from the thread's, so it replies with
those products and `actions: []`. On the member side `pull._narrowing` finds that the
new entry stands for every entry the thread shows (covering range, null fix is the
highest fix state, `_fixed_holds`), so the reply is a widening: `narrowed` and
`narrowed_by` are cleared and no `narrowing ... is not applied` line remains. Later
reads compose the same products: no further reply.

Level and floor do not move: `c.fixed` is what they read, and it is unchanged. The
ledger entry's `products[0].fixed` becomes null, so `_rate`'s retry (`was`) and
`_floor`'s `known_fix` fall back to `c.fixed`, which is the same 2026.11.4.

## Success criteria

- `rules.evidence` on the two-row page gives `per_range`, `affected
  >=2026.9.2,<2026.11.4`, `fixed 2026.11.4`. Hull cases: an open side, `*`, mixed
  inclusiveness at one version; no hull for an unsayable range or a block with no range;
  same fix in every block, or `2.1` and `2.1.0`, is not `per_range`.
- Through `main.run` with the live state (root with the first range and no fix, the
  12-04 reply with the first range, fix and upgrade action), the next run sends one
  reply whose block has products `>=2026.9.2,<2026.11.4` / null and `actions: []`, and
  whose text has the Do sentence and not "No action listed now". A second run sends
  nothing.
- The member replay (pull of root, 12-04 reply, correction): before the correction,
  with a cache holding the two ranges read whole and fresh, `standing` sets
  `narrow_refused`; after it, `narrowed` and `narrowed_by` are None, no
  `narrow_refused`, and `check` matches an installed 2026.11.2 and not 2026.11.4.
- A new root for such an advisory publishes the hull and no fix; a critical one keeps
  the highest fix; a fix group member's per-range read publishes as today.
- Updated expectations, each with its reason: Inspector catalog and held notices
  (`test_catalog.py` ~168, `test_main.py` ~1940 and ~1969) become the hull
  `<=2.16.0` with no fix and no upgrade action, and 1.0.5 still matches.
- `scripts/test-gate.sh` passes. Under about 600 changed lines.
- After release and install: a scheduled run sends the correction (seen in the poster
  log and on the mirror as a signed relay-bot reply on dec95abe), and a clean reader
  with `verify = "all"` prints no `narrowing ... is not applied` line for the thread.
  The step 4 survey of every thread is in the close-out.

## Alternatives considered

- A `SEVERAL` marker in `c.fixed` (the first draft): moves levels, floors and fix
  groups. Rejected after review.
- Keep the highest fix and widen the range: refused by rule 1.
- No range, no fix: `versions.covers` gives a range with neither part no cover.
- One entry per range: exact, out of size (above).

## Blast radius and rollback

Poster only: evidence for several blocks with different fixes, one candidate field
not persisted, root and reply publication for such candidates, the reply's actions
line. No wire, schema or reader change. The published Inspector catalog notice is
never re-read (xkbf Q3).

Rollback: reinstall the previous release from the backup. Once the correction is sent,
a rolled-back poster's next read of this advisory composes the hull with 2026.11.4
(old merge: the read's range is `UNEXPRESSED`, so it keeps the ledger's hull), which is
a narrowing from null that members refuse. So after the correction a rollback is
followed by a check of the thread on a clean reader, and the ledger entry's product is
put back to its pre-correction value only if Joi rules so; nothing is composed by hand.

## Follow-ups to file

- A critical with per-range fixes keeps the highest fix (9kgk needs an upgrade action).
- A range the schema cannot say among several blocks gives no hull.
- A read with no fix or an unreadable fix leaves an older fix beside a new range.

## Amendments after the plan review (fresheyes run 20261214-153849-ce562b)

- **One rule for "no single fix to publish".** `compose.fix_unexpressed(c)` is also true
  for a `fix_per_range` candidate. Every path that already handles an unexpressed fix
  then handles this one the same way: `level_for` gives no upgrade action, so a critical
  is held at `action_cap` (high) with reason `no-action`, as for any fix the schema
  cannot say; the Japanese root, copy and reply lines say "upgrade to the fixed release
  the source names". So there is no critical exception: a reader cannot confirm a
  critical's complete action without one upgrade version either. `root_post` publishes
  `fixed` null and no upgrade action for it.
- **Groups never publish per range.** `ledger._fix_group` sets `fix_per_range=False`
  (a new faxq group, through `plan_new`); `plan_known` does the same off the plain
  branch; the held-notice merge of a partial read (a held group) composes the read with
  `fix_per_range=False`. `ledger._merged` carries the flag from the member it takes
  `fixed` and `affected` from.
- **Deferred candidates.** `inputs.candidate_from` lists `fix_per_range` with the other
  fields that are never kept (`readings`, `severity_word`, `source_text`).
- **One read on the plain branch.** When the run takes the read's own fix (`own_fix`),
  it takes the read's range too, even one the schema cannot say ("see the source"),
  never the thread's older range beside the new fix. This closes the same fault for
  several ranges that share one fix (`<2` and `>=3,<4`, both fixed in 4): the post says
  `fixed 4`, range in the source, which `_states` confirms for both ranges.
- **Accepted consequences, stated.** After the correction the thread's published
  `fixed` is null, so a later advisory fixed by one release no longer joins it by fix
  (btqg `_fix_thread`); it posts its own thread, which hides nothing. A new per-range
  root records `root_fixed` empty, so a later raise to critical needs a fix the schema
  can publish, as for any root posted without one. `_rate`'s retry and the prose floor
  read `c.fixed`, which is still the highest version, so neither changes.
- **Rollback reinstalls the executable only.** The state directory is never restored
  from the backup: it holds the journal, checkpoint obligations and signed-event history
  of everything sent since.
- **Rollout evidence.** The correction is seen in the poster log and on the mirror as a
  signed reply on dec95abe; a clean reader with `verify = "all"` shows a successful
  current read of the thread with the corrected products and no refusal line; the
  survey lists every thread still refused.
