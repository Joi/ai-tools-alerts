# Plan: the collector record's own limit, and an alert on repeated refusal

Spec: `docs/superpowers/specs/2026-12-09-55r9-collector-record-limit-and-alert-design.md`. Issue: ai-tools-alerts#55r9. Poster only; under 600 changed lines with tests and documents.

Tests are written first in each chunk and seen to fail on the code as it is.

## Chunk 1: limit-and-reason

Files: `aitools_alerts/poster/inputs.py`, `aitools_alerts/poster/main.py` (`gather`), `tests/poster/test_inputs.py`, `tests/poster/test_main.py`.

- [ ] Test (`test_inputs.py`): `test_a_collector_record_of_the_december_shape_is_read`. Build a record with `schema_version` 1, 959 findings each carrying `host_evidence`, `affected_hosts` and `rationale` padding, and a `host_coverage` list, so the file is at least 18,894,667 bytes; assert `collector_record(root, None, counts)`, called with the three arguments every release has passed, returns it with its 959 findings and counts nothing; then, separately, that the new `info` argument receives the file's size. On the code before this change the first assertion fails on the size (`None`, `collector unreadable`), not on the signature.
- [ ] Test (`test_inputs.py`): `test_a_collector_record_over_the_limit_is_refused_as_too_large`, with `MAX_COLLECTOR` patched to 1,000 bytes: `rejected == [(name, "too large (<n> bytes, limit 1000)")]`, `counts["collector too large"] == 1`, `counts["collector unreadable"] == 0`. And a record that is not JSON is still `unreadable`. And `test_a_collector_record_that_grows_past_the_limit_during_the_read_is_too_large`: with `Path.stat` made to report a small size for the record, the reason is `too large (over 1000 bytes, limit 1000)` and the count is `collector too large`.
- [ ] Test (`test_main.py`): a run over a record of the December size ends `collector:ok` and admits its one real finding (the padding findings carry no source and are skipped by the adapter).
- [ ] `inputs.py`: add `MAX_COLLECTOR = 64 * 1024 * 1024` beside `MAX_RECORD` with a comment naming the issue. In `collector_record` (line 760 on): new optional `info: dict | None = None`; stat the file, set `info["size"]`; over the limit, count and append the `too large` reason; else `read_json(path, MAX_COLLECTOR)`. The stat goes inside the existing `try`, so an `OSError` there is `unreadable`. Add `class TooLarge(ValueError)`; `read_json` raises it in place of the bare `ValueError("file too large")` (every caller that catches `ValueError` is unchanged); `collector_record` catches it before `ValueError`.
- [ ] `main.py` `gather` (line 3192 on): new optional `col_out: dict | None`; pass an `info` dict to `collector_record`; after the collector branch fill `col_out` with `run` (the refused record's name, or the read one's), `reason` (the refusal reason, including one `from_collector` gave) and `size`.
- [ ] Verify: `python3 -m pytest tests/poster/test_inputs.py tests/poster/test_main.py -q`.

Acceptance: criteria 1 and 2 of the spec; every existing test still passes unchanged.

## Chunk 2: health-and-alert

Files: `aitools_alerts/poster/health.py` (new), `aitools_alerts/poster/inputs.py` (`Config`, `load_config`), `aitools_alerts/poster/main.py` (`run`), `tests/poster/test_health.py` (new), `tests/poster/test_inputs.py`.

- [ ] Tests (`test_health.py`), each through `main.run` with the `env` fixture pattern of `test_main.py` (import its helpers) and a real executable written to `tmp_path` that appends its standard input to a file:
  - three refusing runs: nothing after one and two; after the third the command has received one text that names the count 3, the reason and the record, the log has `alert:`, and the summary ends ` collector_refused=3`; the fourth run sends nothing and ends ` collector_refused=4`.
  - with `REPEAT_EVERY` patched to 2: the fifth refusing run alerts again.
  - a run that reads a record after three refusals sends the "read again after 3" text once, and the summary has no `collector_refused`; the next run sends nothing.
  - two refusals then a read: nothing is sent, the count is 0.
  - a record at 75% of a patched limit: one alert; a newer record read the same UTC day: none; a newer record read the next day: one; a newer record just under 75%: none. Each of these runs ends `collector:ok` (a run with no newer record is `collector:none` and is not judged).
  - a command that exits 1: the log says `alert command failed`, the run's exit code and summary are what they would be, and the next run delivers the owed text to a command that now works.
  - a command path that does not exist, and a command that sleeps past a patched timeout: the same, no exception.
  - no `alert_command`: the `alert:` line and the summary field only.
  - a health file holding `{not json`, and one holding a list: started again, logged, the run unaffected.
  - `collector:none` (no newer record) leaves a count of 2 at 2.
  - the health path is the checkpoint key file by the same name, by another case of it, through a symbolic link at the health path and through one at the key path; it is `secrets_helper`; it is `alert_command`; it is a link to a file the config does not name: in each, `health_free()` is false, `note` returns 0 and says the file is another configured file, and the other file and the link are what they were.
  - `inputs.write_json` made to fail for the health file alone (its directory is the ledger's, so an unwritable directory would stop the run before the step): logged each run, the exit code unchanged, nothing counted. Then, with a kept count of 2 and the write failing: two runs each deliver the same third-refusal text (at least once, by design).
  - with the catalog lane on (`catalog_channel` set, a catalog root owed) and an alert command that records its input and exits 1: the run exits 0, the catalog root is sent, and at that moment the command has already run and the ledger lock can be taken.
  - while a `Ledger` lock is held by the test, a run exits 1 and the health file is byte for byte what it was.
  - a refusal by `not validated` and one by `schema_version` count like `too large`.
  - the alert text holds no `/` path and no name from `strip_hosts` when the record is full of them.
- [ ] Tests (`test_inputs.py`): `alert_command = "relative/x"` and a non-string are a `ConfigError`; an absolute path loads as a `Path`; `Config.health_state` is `<ledger>.collector-health.json`.
- [ ] `inputs.py`: `Config.alert_command: Path | None = None`; `health_state` property; `load_config` accepts the key as `secrets_helper` is accepted. Move the body of `admit_turn_free` into `_free(self, own, *also)`; `admit_turn_free` is `_free(admit_turn, health_state)`, unchanged in what it allows (a link at the turn path stays allowed: its write replaces the link and nothing reads through it). `health_free()` is stricter, because the health file is read first: `not os.path.islink(health_state) and _free(health_state, admit_turn, secrets_helper, alert_command)`.
- [ ] `health.py`: constants `ALERT_AFTER = 3`, `REPEAT_EVERY = 24`, `NEAR = 0.75`, `TIMEOUT = 30.0`, `MAX_OWED = 2000`; `load(path, say)`, `note(config, status, info, mark, now, say) -> int` (the count after this run), `_send(command, text, say) -> bool`. `note` returns 0 with one log line when `config.health_free()` is false; otherwise it composes the texts of the spec, logs each as `alert: <text>`, sends `owed` plus the new text, and writes the file once with `inputs.write_json`, after the delivery attempt. `subprocess.run([str(command)], input=..., stdout=DEVNULL, stderr=DEVNULL, timeout=TIMEOUT, check=False)`, no shell.
- [ ] `main.py` `run`: keep `col_out` from `gather`; as the last statement inside the `with` block that holds the ledger lock (after the checkpoint step and the `withheld` line, line 3451 on), `if status is not None and config.collector_runs is not None:` call `health.note` inside `try/except Exception` (log `alert step stopped: <type>`); append ` collector_refused=N` to the summary when `N >= health.ALERT_AFTER`.
- [ ] Verify: `python3 -m pytest tests/poster -q`.

Acceptance: criteria 3 to 8 of the spec.

## Chunk 3: docs-and-release

Files: `README.md`, `CHANGELOG.md`, `pyproject.toml`, `aitools_alerts/__init__.py` if it carries the version.

- [ ] README, the poster section: one paragraph on the collector record's limit, the count, the three alerts, `alert_command` and the summary field; "remove `alert_command` before reinstalling an older version".
- [ ] CHANGELOG: `## 0.8.1 — 2026-12-09`, in the form of the earlier entries: what was wrong (with the dates and sizes, no host), what changed, rollback.
- [ ] Version 0.8.1 wherever 0.8.0 is stated as the package's version (`rg -n "0\.8\.0"`; the README's pinned tag and commit stay 0.8.0 until the pin pull request).
- [ ] Verify: `scripts/test-gate.sh` (the public scan, then the whole suite), exit 0.

Acceptance: the gate passes; the public scan finds no host name, home path or person in the diff.

## After the merge (rollout, on the issue, not in this branch)

1. Signed tag `v0.8.1` on the release commit; verify the signature.
2. On the poster machine: back up the tool environment, the state directory and the config; install from the verified tag's export; add `alert_command` to the config, naming a wrapper kept beside the config; `aitools-alerts-poster pending` before and after.
3. Test the route once, by hand, with a text that says it is a test.
4. Three consecutive scheduled runs with `collector:ok`; quote the lines. Measure the advisory-read rotation again.
5. Pin pull request (README, mirror page, VM page name v0.8.1 and its commit).

## Rollback

Remove `alert_command` from the config and reinstall 0.8.0 from the backup. The health file may stay.
