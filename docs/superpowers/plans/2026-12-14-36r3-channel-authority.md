# Plan: channel product authority (ai-tools-alerts#36r3)

Spec: `docs/superpowers/specs/2026-12-14-36r3-channel-authority-design.md`. One chunk; one release; one rollout.

## Chunk 1: scope, primary list, ruleset 4, poster rule, tests, changelog

- [x] `spec/scope.json` line 7 (Cursor): authority `["github.com/cursor/cursor/", "cursor.com/"]`; `match` adds `"other:cursor"`. Line 8 (Gemini CLI): authority adds `"github.com/google-github-actions/run-gemini-cli/"`.
- [x] `spec/primary-domains.json` github.com row: owners add `"cursor"` and `"google-github-actions"`.
- [x] `spec/ruleset.json`: `version` 4; the description's package-identity sentence and its version sentence. `aitools_alerts/ruleset.py`: `VERSION = 4`; `_bound` reads ecosystem `""` or `other` by name, then `other:name`.
- [x] `aitools_alerts/poster/rules.py` `_is_product`: a block with ecosystem `""` is read by name, then `other:name`.
- [x] `tests/fixtures/scope/channel-advisories.json`: per channel product, the last advisory naming it and its package as the API states it, or null with `why`.
- [x] `tests/poster/test_channel_authority.py`: parametrized per product; the old Cursor and Gemini CLI entries fail; `_is_product` positives and negatives; `_bound` for both spellings; another repository naming Cursor is not Cursor's; end-to-end: held notice, digest line, weekly summary, catalog block (id, level, product, range, fix).
- [x] `tests/test_verify_repository.py`: `repositories("Cursor") == ("cursor/cursor",)`; the no-repository case uses `mcp-remote`; a Cursor notice confirmed for ecosystem `other` and `""`.
- [x] Tests that assert ruleset version 3 updated to the new version.
- [x] `CHANGELOG.md`: Unreleased entry naming both sides of the pin.

Verify:
- `python3 -m pytest -q tests/poster/test_channel_authority.py tests/test_verify_repository.py tests/test_ruleset.py tests/test_trust_root.py tests/test_schema.py` green.
- Against the old authorities the channel test fails for both Cursor and Gemini CLI (parametrized cases; `test_the_check_fails_for_cursor_and_gemini_cli_as_they_were`).
- The real pages of GHSA-9c7f-cw7v-hw39 and GHSA-wpqr-6v78-jr5g through `rules.evidence` with the new spec: `ok`, structured.
- Whole gate: `scripts/test-gate.sh` (public scan and full suite) in a single-branch clone of the committed head.

Acceptance: spec success criteria 2-4. Diff under 600 lines.

## Release and rollout (after the pull request merges)

1. Fetch, rebase, read the newest tag; take the next free version. Version bump in `pyproject.toml` and `aitools_alerts/__init__.py`, the changelog heading, signed tag on the release commit, as ai-tools-alerts#55r9's close-out did. If another session's change is ready, one release may carry both; name it in each close-out.
2. `notice:` comment naming the rollback first, then on the poster host: verify the tag, back up the tool env and state, install from `git archive` of the tagged commit between scheduled runs.
3. Acceptance on the live poster: find the first scheduled run after the install whose collector record is newer than the install and holds the finding (read the record). The log's skip counts carry no ids, so the evidence is the state: `catalog_known` holds a block for `GHSA-9c7f-cw7v-hw39:cursor-agent` under Cursor at notice, and `catalog_state` holds that key with the same digest and a non-null event id (a refused send records a null one); the exported block is then read back from the mirror's catalog. Before the catalog pass sends it, the held list holds it; a weekly summary may have moved it from there.
4. Pin pull request: README, mirror and VM page name the new tag and commit (the README's setup check requires the newest tag).
5. Optional, needs the root key: a later certificate pins `{4, this release's digest, min_version 3}`.

Rollback: install the previous release from the backup; revert the merge.
