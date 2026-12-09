# The poster reads a collector record larger than 16 MiB, and says so when it cannot read one

ai-tools-alerts#55r9. Poster only.

## Problem

The poster reads the newest collector run record each hour. `inputs.collector_record` reads it with `read_json(path, MAX_RECORD)`, and `MAX_RECORD` is 16 MiB (16,777,216 bytes). `read_json` raises `ValueError("file too large")` past the limit, and the caller reports every `ValueError` as `unreadable`.

The record on the poster machine grew from 10.7 MB on 2026-11-15 to 18.9 MB on 2026-12-09, about 0.35 MB a day. It first passed 16 MiB at 2026-12-04T08:23Z. Its size moves by about 1 MB within a day, so until 12-07 some runs still read it; since 2026-12-07T19:23Z every run refuses it. 86 runs were refused in all. Each wrote two log lines, `collector <run> rejected: unreadable` and `skipped: collector unreadable=1`, and the summary said `collector:rejected`. Nothing else happened: the run exits 0, and nobody reads the log.

Two faults:

1. A fixed limit that the input was certain to outgrow, with a reason text ("unreadable") that hides the cause.
2. A refused input is a log line only. The poster can go on refusing for days with no one told.

What the record holds at 18.9 MB (959 findings): `host_evidence` 9.95 MB, `affected_hosts` 2.07 MB, `rationale` 1.92 MB, `sources` 0.43 MB, and `host_coverage` 1.05 MB. No post is built from the first three; the poster reads `affected_hosts` and the host names in `host_coverage` only to learn which names to scrub from what it does use (`candidates._finding_hosts`, `_record_hosts`), so a smaller record must keep the host names. Making the record smaller is the collector's work, in another repository, and is filed there; this change makes the poster read the record as it is.

Prior work searched: `kata search` for "collector unreadable run record", "poster collector rejected", "poster watcher". ai-tools-alerts#akq9 put the rejected input into the summary line (`inputs=...collector:rejected`); that is the field the log shows, and it is where this stopped. ai-tools-alerts#vszx is the rotation of advisory reads (measured for this issue: rotation, not starvation). The day-one watchers (ai-tools-alerts#21t7 and earlier) each watched one release for a day and then disarmed; none is permanent.

## Success criteria

1. A collector record of the 12-09 shape and size (959 findings, 18.9 MB, most of it in fields the poster does not read) is read: `inputs=...collector:ok`. A test builds such a record and fails on the code before this change.
2. A record over the new limit is refused with a reason that says `too large` and states the limit, never `unreadable`, whether the size is found by the stat or by the read (a file that grew between the two). A record that is not JSON is still `unreadable`.
3. The third consecutive run that refuses the collector record, for any reason, raises an alert: one line in the log that starts `alert:`, and, when the config names `alert_command`, that command run once with the alert text on standard input. A test runs three refusing runs against a real command and reads what it received.
4. While the refusals go on, the alert repeats every 24 further runs. The first run that reads a record after an alert says so once, the same way.
5. A record that is read but is at 75% of the limit or more raises the alert once a UTC day, so the limit is never again met unannounced.
6. None of this can change a run's exit code, delay an alert post or the checkpoint, or stop a run: a missing, failing or slow command, an unwritable or malformed health file, each ends in a log line. The catalog pass, which sends after the ledger lock is released, starts after the alert command and so at most 30 seconds later on a run that alerts.
7. The summary line is byte for byte what it was unless three or more runs in a row have refused; then it ends with `collector_refused=N`.
8. A poster of an earlier release reads the state this one leaves: no key is added to the run journal or the ledger.
9. The new file can never replace another file the config names (the checkpoint key above all, and the two executables): when its path is one of theirs, by name, by case or through a link in either direction, or is a link at all, nothing is read from it or written to it and nothing is counted.
10. Two runs never interleave on the new file, and a run's refusal is never counted after a later run's read.

## Approach

### The limit

`inputs.MAX_COLLECTOR = 64 * 1024 * 1024`, used only for `run-record.json`. `MAX_RECORD` stays 16 MiB for `job.json` and the poster's own files.

`collector_record` takes the file's size first. Over the limit: `counts["collector too large"] += 1` and the reason is `too large (<size> bytes, limit <limit>)`. Otherwise it reads with `read_json(path, MAX_COLLECTOR)`. `read_json` now raises `inputs.TooLarge`, a subclass of `ValueError`, when the file passes its limit, so every existing caller behaves as before; `collector_record` catches it first and refuses with `too large (over <limit> bytes, limit <limit>)`, for a file that grew between the stat and the read. Any other `OSError`, `ValueError` or `RecursionError` is `unreadable` as before. A new optional argument `info: dict` receives `size` when the size was read.

Why 64 MiB. It is 3.4 times the record today. At the measured growth it is reached in about 130 days, and criterion 5 gives notice about 45 days before that. Reading costs memory and time in proportion to the size: the 18.9 MB record takes under a second to parse on the poster machine (to be measured in the plan's verification), and a 64 MiB one a few hundred megabytes for a few seconds, once an hour, on a machine with far more. The record is a local file the collector on the same machine writes and whose `job.json` says it validated; the limit is a guard against a runaway writer, not against an attacker, who with write access to that directory could feed the poster any findings anyway. Every finding still passes `candidates.from_collector`, whose per-field limits are unchanged.

### The count and the alert

A new module `aitools_alerts/poster/health.py` and a new file beside the ledger, `<ledger>.collector-health.json` (`Config.health_state`), like `admit_turn` and the recompute state: never the journal, so an earlier release ignores it.

The file: `{"refused": int, "near": "YYYY-MM-DD" | null, "owed": str | null}`. Anything else, or a file that cannot be read, is started again with a log line.

`health.note(config, status, info, mark, now, say)` runs once a run, as the last step inside the ledger lock, after the sends and the checkpoint, only when the run read its inputs (`status` is not None) and `collector_runs` is set.

Why inside the lock. The ledger lock is exclusive and not waited for: a second run that starts while one holds it stops with exit 1 before it reads any input. So with the whole step under that lock (read the file, count, deliver, write the file), two runs cannot interleave on the file, and the counts are applied in the order the inputs were read. No second lock is needed. The cost is that a run which alerts may hold the ledger lock up to 30 seconds longer, on the third refusal and then once a day. Every alert post and the checkpoint of that run are already out. Two things wait for it: the catalog pass, which sends after the lock is released (ai-tools-alerts#q03f) and so starts up to 30 seconds later on such a run, and a second run started by hand in those seconds, which stops with exit 1 as it would at any other moment the lock is held. Delivering outside the lock was considered: the file would then be written twice, once under the lock and once after delivery outside it, and the second write could overwrite a count a later run had made. A catalog root that is 30 seconds late on the day something is wrong costs less than a count that can be lost. The count is of reads, not of posts: a run that read its inputs and then had a send fail or stop (exit 1) is counted like any other, so a record read in such a run ends a streak. Only a run that leaves the lock by an error nothing caught (a ledger that cannot be written, an internal error) counts nothing; it exits 1 and says why.

The file's path. `Config.health_free()` is the check `admit_turn_free` makes, shared in one helper, and two things more. The shared part: the health path, with its directory resolved, is none of the ledger, its lock, the journal, the KEV cache, the translation, checkpoint, recompute, sent, catalog and admit-turn files, the mirror directory or the checkpoint key file, each taken as named and as resolved, case-folded. More, because this file is read before it is written and a malformed one is started again: the list also holds `secrets_helper` and `alert_command`, and a health path that is a symbolic link is never free, whatever it points at (the admit turn allows a link at its own path, because its write replaces the link without reading through it; here the read comes first). When it is not free, `note` reads and writes nothing, logs `collector health file is another configured file; refusals are not counted`, and returns 0. It is not a config error: like the admit turn, a clash turns off this step alone, never a run. `status` is the collector's entry of the `inputs=` field; `info` holds the newest record's name, the refusal reason and the size.

- `rejected`: `refused += 1`. At `refused == ALERT_AFTER` (3), and every `REPEAT_EVERY` (24) runs after that, the alert text is: `aitools-alerts-poster: the collector record was refused in <n> runs in a row (<reason>; newest record <run>; last record read <mark or "none">). No collector finding is read until one is accepted.`
- `ok`: if `refused >= ALERT_AFTER`, the text is `aitools-alerts-poster: the collector record <run> was read again after <n> refused runs.` Then `refused = 0`. Then, if the size is at least `NEAR` (0.75) of the limit and `near` is not today's UTC date: the text is `aitools-alerts-poster: the collector record <run> is <size> bytes, <pct>% of the <limit>-byte limit; past the limit every run refuses it.` and `near` is set to today. (A recovery and a near-limit text in one run are sent as two lines of one alert.)
- `none` (no record newer than the last one read) and `off`: the count is unchanged. A collector that has stopped writing records is a different fault and is not judged here.

A file that is not an object of exactly this shape (`refused` an int of 0 or more, `near` a date or null, `owed` a string or null) is started again at zero with a log line; the collision check above is what makes that safe.

`note` returns the count, which the summary uses for criterion 7.

Delivery. Every alert text is logged as `alert: <text>`. When `config.alert_command` is set, the command is run with no arguments, the text and a newline on standard input, standard output and error discarded, a 30-second limit. Exit 0 is delivery. Anything else (non-zero exit, timeout, cannot start) is logged as `alert command failed: <what>` and the text is kept in `owed`; the next run sends `owed` first, joined with its own text if it has one, and clears it on delivery. So a route that is down for an hour delays the alert by an hour and loses nothing. `owed` is capped at 2,000 characters, the newest text kept.

The alert text holds the poster's own words, a run directory name (already matched against `RUN_DIR`), a reason from a fixed set, integers, and the watermark (also a run name). No host name, path or finding text enters it.

`alert_command` is a new config key: an absolute path, checked like `secrets_helper`. Unset, the alert is the `alert:` log line and the summary field only. The poster does not know what the command does; on the poster machine it is a two-line wrapper around the notifier the fleet's watchers already use. That is the "existing alert route" of the issue: this change adds the poster's way to reach it, not a second route.

`run()` wraps the whole step in `try/except Exception`, as it does the checkpoint and the catalog pass: `alert step stopped: <type>` is logged and the run goes on. When a text is due and a command is set, the file is written twice: first with the new count and the text as `owed`, then, after the command exits 0, with `owed` cleared. So the text outlives a command that fails and a run that stops in it, even when the run's own read has moved the collector watermark and no later run would compose the text again. Delivery is therefore at least once, not exactly once: a run that delivers and then stops, or cannot write the file the second time, sends the same text again on the next run. One loss remains: a run that can neither write the file nor deliver has the text in its log only. The file is read with `read_regular_json`, which never blocks on a FIFO or a device left at the path. The notifier has no way to refuse a repeat, and a second copy of an alert costs less than a lost one, so this is accepted and tested.

### Tests

Each of these is a test in the change, through `main.run` unless it says otherwise:

- the December shape: a 959-finding record of at least 18,894,667 bytes is read, by `collector_record` called as every release has called it (so that on the old code the test fails on the size and nothing else) and by a whole run that posts its one real finding;
- over the limit by stat, and over the limit by read with the stat made to lie: both `too large`, counted as `collector too large`; not JSON: `unreadable`;
- three refusing runs: nothing after one and two, one delivery after three, to a real executable that records its standard input; the fourth sends nothing; the summary field appears from the third run only;
- the repeat boundary (with `REPEAT_EVERY` patched): the alert returns exactly on the boundary;
- a read after three refusals: one "read again" text, the count back to 0, no summary field; a read after two: nothing sent;
- the near-limit text, each run reading a newer record so that it ends `collector:ok`: once per UTC day, again the next day, never below 75%;
- a command that exits non-zero, one that does not exist, one that outlives a patched timeout: logged, the exit code and the rest of the summary unchanged, the text delivered by the next run to a working command, and delivered once;
- no `alert_command`: the log line and the summary field only;
- a health file that is not JSON, one of the wrong shape, and a health file whose write fails (the failure injected for that file alone, since its directory is the ledger's): logged, started again or skipped, the run unaffected;
- a run that delivers and whose write then fails: the next run delivers the same text again;
- the health path equal to the checkpoint key file by name, by case and through a symbolic link in each direction, equal to `secrets_helper` or `alert_command`, and a link to a file the config does not name: the other file is byte for byte what it was, nothing is written, nothing is counted;
- with the catalog lane on and an alert command that fails: the catalog root is still sent, after the command and with the ledger lock free;
- `collector:none` leaves the count; refusals by `not validated` and by `schema_version` count as `too large` does;
- a second run while the ledger lock is held changes nothing in the health file;
- the alert text holds no path and no configured host name;
- the config key: a relative path or a non-string is a `ConfigError`, an absolute path loads.

### What does not change

The wire format, schema, manifest, ruleset, scope file, ledger and journal. What a run posts for a given record. The heartbeat adapter's own 16 MiB limit (its reason already says `too large`). A rollback is installing 0.8.0 after removing `alert_command` from the config (earlier releases refuse unknown keys); the health file can stay.

## Alternatives considered

- **Raise the limit and nothing else.** The same failure returns at the next limit, silently again. Refused.
- **No limit.** The limit still protects the hourly run from a writer that has gone wrong (a multi-gigabyte file would hold the ledger lock while it is parsed). Kept, and made visible before it is met.
- **Have the collector write a small record for the poster.** Right in the long run, and filed against the collector. It is a change in a private repository with its own queue, it does not make a refusal visible, and until it lands the poster reads nothing.
- **Parse the record as a stream and skip the large fields.** The standard library has no streaming JSON reader; writing one, or adding a dependency, to save memory the machine has is not worth the new parser in a path that handles untrusted text.
- **Fall back to the newest record under the limit.** Each record is a whole snapshot, so an older one states findings that may since have been withdrawn or changed; the poster would act on stale input and report `ok`.
- **A separate launchd watcher that greps the poster log.** A second job on the same machine that can fail on its own, with the alert rule kept outside this repository and outside its tests. The day-one watchers were this, and each stopped after a day.
- **Say it in the daily digest.** The digest is read by members; a fault in the operator's own pipeline is not theirs to act on, and its wording is approved text.
- **Exit non-zero on a refused input.** launchd does nothing with the exit code, and exit 1 already has several meanings (a send failed or its outcome is unknown, the ledger or the journal cannot be used, an internal error, a renewal that stopped, among others), which the summary's fields tell apart only in part.
- **A key in the run journal for the count.** An earlier release refuses a journal with a key it does not know, so a rollback would stop posting.

## Blast radius and rollback

One module added, three touched (`inputs.py`, `main.py`, README/CHANGELOG), poster only. The risk is in `run()`: the new step runs after every send and the checkpoint, last under the ledger lock, inside its own `try`. The alert command is an operator-configured executable run without a shell and without arguments.

Rollback: remove `alert_command` from the config, reinstall 0.8.0. The poster then refuses the record again until the collector's record is under 16 MiB.

## Assumes

- The operator's notifier is safe to call once an hour at worst (it is called on the third refusal, then daily).
- The collector keeps writing whole snapshots, so reading only the newest record after a gap loses nothing that still stands.

## Open questions

None that block. The collector-side reduction is filed separately and does not gate this.
