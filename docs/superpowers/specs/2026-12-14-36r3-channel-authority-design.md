# Design: every channel product's authority is where its vendor publishes (ai-tools-alerts#36r3)

## Problem

GHSA-9c7f-cw7v-hw39 (Cursor Desktop extension signature verification bypass, upstream severity high, CVSS 7.8, CWE-347, affected `< 3.32.25`, fixed 3.32.25, no CVE) was published on 2026-12-04 16:16Z as a repository advisory of `cursor/cursor`. GitHub's global database answers 404 for it: the package is outside GitHub's registries, which GitHub does not review. The collector has carried it since 2026-12-04 16:23Z as `GHSA-9c7f-cw7v-hw39:cursor-agent`, product `cursor-agent`, one source, that page. Every poster run since skips it as `no authoritative source`.

Three things stop it, each enough alone:

1. `spec/scope.json` gives Cursor one authority, `cursor.com/`. `rules.authoritative` requires a source under an authority prefix, so the page is never fetched.
2. `spec/primary-domains.json` lists the github.com owners whose `*/security/advisories/` pages count as primary sources; `cursor` is not one, so `schema.is_primary` refuses the URL before the prefix is looked at.
3. The page's package box says Software: `Cursor` (no registry). `rules._is_product` then looks up the name alone, and `cursor` is deliberately nobody's identity (`tests/test_schema.py`: a bare common word). Measured with the first two fixed: the page parses, and the run would count it `vendor page names another package`.

GitHub's API states such a package with the ecosystem `other` (GHSA-9c7f, GHSA-3p48, GHSA-3v8f) or with none (GHSA-p9g2, GHSA-v4xv and most older Cursor advisories); the page shows both as the Software label. ClawHub's advisories are `other:openclaw/clawhub`. The ruleset (member side, `Ruleset._bound`) read `other:<name>` for the first and the name alone for the second.

Checking every channel product (step 3 of the issue) found a second gap: Gemini CLI's only advisory in GitHub's database, GHSA-wpqr-6v78-jr5g (critical, 2026-04-24), is a repository advisory of `google-github-actions/run-gemini-cli` whose package rows include `npm:@google/gemini-cli`. Gemini CLI's one authority is `github.com/google-gemini/gemini-cli/`, which has published no advisory.

## What the rules post for it (issue step 1)

With the authority fixed the page confirms the advisory (fixed 3.32.25, range `<3.32.25`, severity word high). The level stays notice: GitHub's database has no entry, so the poster has no structured `ghsa` reading; the record carries no model-read flag (`injection_exec`, `trojanized`); the severity word sets no level (9kgk); and CWE-347 is in none of the channel rows. A notice is held, posted to the catalog, counted in the daily digest's line and in Monday's weekly summary on the feed. It is never a root. Its age does not matter: AGE_LIMIT only lowers what is above notice.

## Success criteria

1. On the poster, after the release is installed, a scheduled run that read a collector record holding the finding no longer skips it: the catalog holds a block with id `GHSA-9c7f-cw7v-hw39:cursor-agent`, product Cursor, level notice (or the state's held list, until the catalog pass sends it). Nothing is posted or composed by hand.
2. A gate test, one case per channel product, fails when no authority of the product covers the last advisory its vendor published that names it (from a fixture), or when the ruleset does not read that advisory's package as the product; a product with no such advisory, or no repository authority, states why. Against the authorities before this change it fails for Cursor and Gemini CLI.
3. A member's check reads a `cursor/cursor` repository advisory with package `other:Cursor` or `:Cursor` as Cursor's.
4. The whole gate (`scripts/test-gate.sh`) passes, the trust-root test included, with the committed certificate unchanged. Under 600 changed lines.

## Approach

- `spec/scope.json`: Cursor `authority` becomes `["github.com/cursor/cursor/", "cursor.com/"]`; `match` gains `other:cursor`. Gemini CLI `authority` gains `github.com/google-github-actions/run-gemini-cli/`.
- `spec/primary-domains.json`: owners gain `cursor` and `google-github-actions`.
- `spec/ruleset.json` and `aitools_alerts/ruleset.py`: version 4. `Ruleset._bound` reads a package whose ecosystem is empty or `other` by its name, then as `other:<name>`; the description says so.
- `aitools_alerts/poster/rules.py` `_is_product`: a block with no registry (`ecosystem == ""`) is read by the same two keys. The page cannot tell `other` from none, and the ruleset now reads both the same way, so poster and member agree.
- Tests: the fixture and `tests/poster/test_channel_authority.py` (per-product cases, the old entries failing, block matching with negatives, the ruleset reading both spellings, an end-to-end run that holds a notice, lists it in the digest and the weekly summary, and sends its catalog block); `tests/test_verify_repository.py` (Cursor has a repository; the no-repository example becomes `mcp-remote`; a Cursor notice confirmed from `cursor/cursor` under both spellings); the tests that assert version 3.
- `CHANGELOG.md`: an Unreleased entry.

## The ruleset pin (blast radius)

The ruleset digest is SHA-256 over `{ruleset, scope}`. The committed checkpoint key certificate pins `{version 3, digest 33900c02…, min_version 3}`, and `tests/test_trust_root.py` requires this checkout not to be out of date under it, with the digest equal when the versions are equal. `ruleset.outdated` is true below `min_version`, or at the pinned version with another digest.

- Version 4 is above the pin: a CLI of this release is not out of date, and the trust-root test passes with the certificate unchanged.
- A CLI of 0.8.4 or earlier is version 3 with the pinned digest: unchanged.
- Claims the poster signs name ruleset 4. `check_claim` gives `unknown` for them on a version-3 CLI, and `verify.claimed` then returns False: for a thread whose higher level rests on such a claim, that CLI cannot confirm a lowering below high from its own reads; the lowering waits for 72 hours of signed checkpoints, and an unconfirmed withdrawal does not hide the thread. Alerts stay longer, never shorter, until the member upgrades.
- `cli._pinned_exactly` lets a CLI leave a relay-bot critical it cannot judge out of its interrupts only at the pinned version and digest. Under the committed pin that is version 3; a version-4 CLI interrupts for such a critical. A later pin of version 4 moves it to version 4. Both directions interrupt more, never less.
- A later certificate should pin `{4, new digest, min_version 3}`. That needs the root key; it is optional for this release and is not part of this change.

## Alternatives considered

- **Keep version 3 and re-sign the pin with the new digest.** Rejected (found by the independent review): the committed trust-root test fails until the root signs, and once it signs, every CLI of 0.2.0 to 0.8.4 is version 3 with another digest, so out of date. A rollback would need yet another certificate, because `cert_order` refuses an older one.
- **Make `cursor` an identity.** Rejected: any finding whose product text is the bare word would then be Cursor (`tests/test_schema.py` forbids it for that reason).
- **Match a Software block against the entry's display name inside the vendor's own repository.** Rejected: the member's ruleset would still find no product.
- **Leave Gemini CLI for another issue.** Rejected: step 3 asks for every channel entry, and the fix is one prefix and one owner.

## Rollback

Revert the merge and install the previous release on the poster (backup taken before install). No certificate changes, so the rollback needs none. A notice already posted to the catalog stays there; claims of ruleset 4 already posted stay readable to both sides as above.

## Open questions

None blocking. Follow-up ai-tools-alerts#m50q: whether the poster should read a vendor repository advisory's fields when GitHub's database lacks it (as the member's check does), and whether CWE-347 belongs in a channel row; both are ruleset decisions.
