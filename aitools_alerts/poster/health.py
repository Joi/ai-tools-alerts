"""Whether the poster is reading the collector's record, said where someone sees it.

From 2026-12-04 the collector's record was larger than the poster's limit and every
run refused it; the only trace was a log line nobody read (ai-tools-alerts#55r9). So a
run now counts the runs in a row that refused the record, for whatever reason, in a
small file beside the ledger (``Config.health_state``; never the journal), and raises
an alert:

- on the ``ALERT_AFTER``-th refusal in a row, and every ``REPEAT_EVERY`` runs after it;
- once when a record is read again after such an alert;
- once a UTC day when a record that was read is at ``NEAR`` of ``inputs.MAX_COLLECTOR``
  or more, so the limit is not met unannounced again.

An alert is a log line starting ``alert:`` and, when the config names ``alert_command``,
that command run with the text on standard input: no shell, no arguments. The text is
written to the file as owed before the command runs and cleared when it exits 0, so a
command that fails, or a run that stops in it, leaves the text for the next run, which
sends it first. Delivery is at least once. The one loss: a run that can neither write
the file nor deliver has the text in its log only.

``note`` is called last under the ledger lock, which is exclusive and never waited
for, so two runs cannot interleave on the file and the counts apply in the order the
inputs were read. Nothing here may change a run's exit code: ``main.run`` wraps the
call, and every failure inside ends in a log line.

The text holds this module's own words, run directory names, a refusal reason and
integers: never a path, a host name or anything a finding says.
"""

from __future__ import annotations

import datetime as _dt
import re
import subprocess

from aitools_alerts.poster import inputs

ALERT_AFTER = 3  # refused runs in a row before anyone is told: one or two can be a record being replaced
REPEAT_EVERY = 24  # runs between reminders while it goes on (a day of hourly runs)
NEAR = 0.75  # of inputs.MAX_COLLECTOR: at the growth measured in 2026-12, weeks of notice
TIMEOUT = 30.0  # the alert command, start to exit; the ledger lock is held
MAX_OWED = 2000  # characters of undelivered text kept, the newest
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
# What may follow "refused (": the reasons inputs.collector_record and candidates.from_collector give.
_REASON = re.compile(r"[a-z_ ]{1,40}(?: \((?:over )?\d{1,12} bytes, limit \d{1,12}\))?")
_NEW = {"refused": 0, "near": None, "owed": None}


def _ok(st) -> bool:
    return (isinstance(st, dict) and set(st) == set(_NEW)
            and type(st["refused"]) is int and st["refused"] >= 0
            and (st["near"] is None or (isinstance(st["near"], str) and bool(_DATE.fullmatch(st["near"]))))
            and (st["owed"] is None or isinstance(st["owed"], str)))


def load(path, say) -> dict:
    """The health file, or a fresh one. The caller has checked ``Config.health_free``."""
    try:
        st = inputs.read_regular_json(path, inputs.MAX_RECORD)  # never blocks on a FIFO left at the path
    except FileNotFoundError:
        return dict(_NEW)
    except (OSError, ValueError, RecursionError):
        st = None
    if not _ok(st):
        say("collector health file was unreadable; the count of refused records starts again")
        return dict(_NEW)
    return st


def _run_name(v) -> str:
    return v if isinstance(v, str) and inputs.RUN_DIR.fullmatch(v) else "none"


def _send(command, text: str, say) -> bool:
    """Whether ``command`` took ``text`` on standard input and exited 0."""
    try:
        done = subprocess.run([str(command)], input=(text + "\n").encode("utf-8"), stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=TIMEOUT, check=False)
    except subprocess.TimeoutExpired:
        say(f"alert command failed: no exit in {TIMEOUT:g} seconds; the alert is sent again next run")
        return False
    except (OSError, ValueError) as e:
        say(f"alert command failed: {type(e).__name__}; the alert is sent again next run")
        return False
    if done.returncode != 0:
        say(f"alert command failed: exit {done.returncode}; the alert is sent again next run")
        return False
    return True


def note(config, status: str, info: dict, mark, now: int, say) -> int:
    """Count this run's collector read, alert when due, and return the number of runs in
    a row that have refused the record. ``status`` is the collector's word in the
    summary's ``inputs=`` field; ``info`` is what ``main.gather`` knows of the newest
    record (``run``, ``size``, ``reason``); ``mark`` is the last record read."""
    if not config.health_free():
        say("collector health file is another configured file; refusals are not counted")
        return 0
    st = load(config.health_state, say)
    before = dict(st)
    run, texts = _run_name(info.get("run")), []
    if status == "rejected":
        st["refused"] += 1
        n = st["refused"]
        if n >= ALERT_AFTER and (n - ALERT_AFTER) % REPEAT_EVERY == 0:
            reason = info.get("reason")
            reason = reason if isinstance(reason, str) and _REASON.fullmatch(reason) else "refused"
            texts.append(f"aitools-alerts-poster: the collector record was refused in {n} runs in a row "
                         f"({reason}; newest record {run}; last record read {_run_name(mark)}). "
                         "No collector finding is read until one is accepted.")
    elif status == "ok":
        if st["refused"] >= ALERT_AFTER:
            texts.append(f"aitools-alerts-poster: the collector record {run} was read again after "
                         f"{st['refused']} refused runs.")
        st["refused"] = 0
        size, today = info.get("size"), _dt.datetime.fromtimestamp(now, _dt.timezone.utc).strftime("%Y-%m-%d")
        if type(size) is int and size >= NEAR * inputs.MAX_COLLECTOR and st["near"] != today:
            st["near"] = today
            texts.append(f"aitools-alerts-poster: the collector record {run} is {size} bytes, "
                         f"{size * 100 // inputs.MAX_COLLECTOR}% of the {inputs.MAX_COLLECTOR}-byte limit; "
                         "past the limit every run refuses it.")
    for t in texts:
        say(f"alert: {t}")
    def keep() -> None:
        try:
            inputs.write_json(config.health_state, st)
        except (OSError, TypeError, ValueError) as e:
            say(f"collector health file not written: {type(e).__name__}")

    due = "\n".join(([st["owed"]] if st["owed"] else []) + texts)
    if due and config.alert_command is not None:
        # Owed before it is sent, so a run that stops in the command, or a command that
        # fails, leaves the text for the next run even when this one's record has moved on.
        st["owed"] = due[-MAX_OWED:]
        keep()
        if _send(config.alert_command, due, say):
            st["owed"] = None
            keep()
    elif st != before:
        keep()
    return st["refused"]
