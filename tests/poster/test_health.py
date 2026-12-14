"""A collector record refused run after run raises an alert (ai-tools-alerts#55r9).

Through ``main.run`` with the fixtures of test_main, and a real executable as the
alert command: it appends its standard input to a file the test reads."""

import json
import os
import stat
from dataclasses import replace

import pytest

from aitools_alerts.poster import health, inputs
from aitools_alerts.poster.ledger import Ledger
from test_main import T0, FakeRelay, env, finding  # noqa: F401  (env is a fixture)

HOUR = 3600


def script(path, body):
    path.write_text("#!/bin/sh\n" + body + "\n")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


@pytest.fixture
def alerts(env, tmp_path):
    """The alert command is set; returns a function giving the texts it has received."""
    got = tmp_path / "alerts.txt"
    env.config = replace(env.config, alert_command=script(tmp_path / "alert", f'cat >> "{got}"'))
    return lambda: got.read_text().splitlines() if got.exists() else []


def refuse(env, name="2026-11-05T000000Z", schema=2):
    """A validated record the adapter refuses (schema_version): read again every run."""
    d = env.col / name
    d.mkdir(exist_ok=True)
    (d / "run-record.json").write_text(json.dumps({"schema_version": schema, "findings": []}))
    (d / "job.json").write_text(json.dumps({"steps": {"validate": {"out": "ok"}}}))


def runs(env, n, start=0):
    return [env.run(now=T0 + (start + i) * HOUR)[:2] for i in range(n)]


def count(env):
    return json.loads(env.config.health_state.read_text())["refused"]


def test_the_third_refused_run_in_a_row_alerts_once(env, alerts, capsys):
    refuse(env)
    (c1, s1), (c2, s2) = runs(env, 2)
    assert (c1, c2) == (0, 0) and alerts() == [] and "collector_refused" not in s1 + s2
    assert "alert:" not in capsys.readouterr().err
    (c3, s3), = runs(env, 1, 2)
    assert c3 == 0 and s3.endswith(" collector_refused=3") and "collector:rejected" in s3
    assert alerts() == ["aitools-alerts-poster: the collector record was refused in 3 runs in a row "
                        "(schema_version; newest record 2026-11-05T000000Z; last record read none). "
                        "No collector finding is read until one is accepted."]
    assert "aitools-alerts-poster: alert: aitools-alerts-poster: the collector record was refused in 3" \
        in capsys.readouterr().err
    (c4, s4), = runs(env, 1, 3)
    assert c4 == 0 and s4.endswith(" collector_refused=4") and len(alerts()) == 1  # told once, not every hour


def test_the_alert_repeats_on_the_boundary_only(env, alerts, monkeypatch):
    monkeypatch.setattr(health, "REPEAT_EVERY", 2)
    refuse(env)
    seen = []
    for i in range(7):
        env.run(now=T0 + i * HOUR)
        seen.append(len(alerts()))
    assert seen == [0, 0, 1, 1, 2, 2, 3]  # runs 3, 5 and 7


def test_too_large_and_not_validated_count_alike_and_the_text_says_which(env, alerts, monkeypatch):
    env.collector([finding()], name="2026-11-05T000000Z")
    size = (env.col / "2026-11-05T000000Z" / "run-record.json").stat().st_size
    monkeypatch.setattr(inputs, "MAX_COLLECTOR", 10)
    runs(env, 2)
    monkeypatch.setattr(inputs, "MAX_COLLECTOR", 64 * 1024 * 1024)
    env.collector([finding()], validate="failed", name="2026-11-05T010000Z")
    (_, s), = runs(env, 1, 2)
    assert s.endswith(" collector_refused=3")
    assert alerts() == ["aitools-alerts-poster: the collector record was refused in 3 runs in a row "
                        "(not validated; newest record 2026-11-05T010000Z; last record read none). "
                        "No collector finding is read until one is accepted."]
    monkeypatch.setattr(inputs, "MAX_COLLECTOR", 10)
    monkeypatch.setattr(health, "REPEAT_EVERY", 1)
    (d := env.col / "2026-11-05T010000Z" / "job.json").write_text(d.read_text().replace("failed", "ok"))
    runs(env, 1, 3)
    assert f"(too large ({size} bytes, limit 10); newest record 2026-11-05T010000Z" in alerts()[1]


def test_a_read_after_an_alert_says_so_once_and_the_count_starts_again(env, alerts):
    refuse(env)
    runs(env, 3)
    env.collector([finding()], name="2026-11-05T030000Z")
    (code, s), = runs(env, 1, 3)
    assert code == 0 and "collector:ok" in s and "collector_refused" not in s and count(env) == 0
    assert alerts()[1:] == ["aitools-alerts-poster: the collector record 2026-11-05T030000Z was read again "
                            "after 3 refused runs."]
    runs(env, 1, 4)  # no newer record: collector:none
    assert len(alerts()) == 2


def test_two_refusals_then_a_read_tell_no_one(env, alerts, capsys):
    refuse(env)
    runs(env, 2)
    assert count(env) == 2
    env.collector([finding()], name="2026-11-05T030000Z")
    (_, s), = runs(env, 1, 2)
    assert "collector:ok" in s and count(env) == 0 and alerts() == []  # nothing for a streak of two
    assert "alert:" not in capsys.readouterr().err


def test_the_count_is_of_reads_whatever_became_of_the_sends(env, alerts):
    """A run that read the record and then failed a send exits 1; the record was still read."""
    refuse(env)
    runs(env, 3)
    env.collector([finding()], name="2026-11-05T030000Z")
    code, s, _ = env.run(now=T0 + 3 * HOUR, relay=FakeRelay("fail"))
    assert code == 1 and "failed=1" in s and "collector:ok" in s and count(env) == 0
    assert len(alerts()) == 2 and "was read again after 3 refused runs" in alerts()[1]


def test_no_newer_record_leaves_the_count(env, alerts):
    env.collector([finding()], name="2026-11-05T000000Z")
    runs(env, 1)
    env.config.health_state.write_text(json.dumps({"refused": 2, "near": None, "owed": None}))
    (_, s), = runs(env, 1, 1)
    assert "collector:none" in s and count(env) == 2 and alerts() == []


def test_a_record_near_the_limit_alerts_once_a_utc_day(env, alerts, monkeypatch):
    env.collector([finding()], name="2026-11-05T000000Z")
    size = (env.col / "2026-11-05T000000Z" / "run-record.json").stat().st_size
    monkeypatch.setattr(inputs, "MAX_COLLECTOR", size * 4 // 3)  # the record is 75% of it
    (code, s), = runs(env, 1)
    assert code == 0 and "collector:ok" in s and "collector_refused" not in s
    limit = inputs.MAX_COLLECTOR
    assert alerts() == [f"aitools-alerts-poster: the collector record 2026-11-05T000000Z is {size} bytes, "
                        f"{size * 100 // limit}% of the {limit}-byte limit; past the limit every run refuses it."]
    env.collector([finding()], name="2026-11-05T010000Z")
    runs(env, 1, 1)
    assert len(alerts()) == 1  # the same UTC day
    env.collector([finding()], name="2026-11-06T010000Z")
    runs(env, 1, 24)
    assert len(alerts()) == 2
    monkeypatch.setattr(inputs, "MAX_COLLECTOR", size * 4 // 3 + 2)  # a little under 75% now
    env.collector([finding()], name="2026-11-07T010000Z")
    runs(env, 1, 48)
    assert len(alerts()) == 2


@pytest.mark.parametrize("body, said", [("exit 1", "alert command failed: exit 1"),
                                        ("sleep 5", "alert command failed: no exit in 0.2 seconds"),
                                        (None, "alert command failed: FileNotFoundError")])
def test_a_failing_alert_command_changes_no_run_and_the_text_is_sent_by_the_next(env, tmp_path, monkeypatch,
                                                                                 capsys, body, said):
    monkeypatch.setattr(health, "TIMEOUT", 0.2)
    cmd = tmp_path / "alert"
    if body is not None:
        script(cmd, body)
    env.config = replace(env.config, alert_command=cmd)
    refuse(env)
    runs(env, 2)
    plain = replace(env.config, alert_command=None, ledger=tmp_path / "other" / "ledger.json",
                    kev_cache=tmp_path / "other" / "kev.json")
    (code, s), = runs(env, 1, 2)
    assert code == 0 and s.endswith(" collector_refused=3") and said in capsys.readouterr().err
    owed = json.loads(env.config.health_state.read_text())["owed"]
    assert owed.startswith("aitools-alerts-poster: the collector record was refused in 3 runs in a row")
    got = tmp_path / "alerts.txt"
    script(cmd, f'cat >> "{got}"')
    monkeypatch.setattr(health, "TIMEOUT", 30.0)  # the short limit was for the command that fails
    runs(env, 1, 3)
    assert got.read_text().splitlines() == [owed]  # delivered once, by the next run
    assert json.loads(env.config.health_state.read_text())["owed"] is None
    runs(env, 1, 4)
    assert got.read_text().splitlines() == [owed]
    # The same three runs with no alert command at all end in the same summary line.
    env.config = plain
    assert [x for _, x in runs(env, 3)][2] == s


def test_without_an_alert_command_the_log_and_the_summary_say_it(env, capsys):
    refuse(env)
    out = runs(env, 3)
    assert [c for c, _ in out] == [0, 0, 0] and out[2][1].endswith(" collector_refused=3")
    assert capsys.readouterr().err.count("alert: aitools-alerts-poster: the collector record was refused in 3") == 1
    assert json.loads(env.config.health_state.read_text()) == {"refused": 3, "near": None, "owed": None}


@pytest.mark.parametrize("content", ["{not json", "[1, 2]", '{"refused": -1, "near": null, "owed": null}',
                                     '{"refused": 1, "near": "today", "owed": null}', '{"refused": 2}'])
def test_a_malformed_health_file_is_started_again(env, alerts, capsys, content):
    env.config.health_state.parent.mkdir(parents=True, exist_ok=True)
    env.config.health_state.write_text(content)
    refuse(env)
    (code, s), = runs(env, 1)
    assert code == 0 and "collector:rejected" in s and count(env) == 1 and alerts() == []
    assert "collector health file was unreadable; the count of refused records starts again" in capsys.readouterr().err


def test_a_health_file_that_cannot_be_written_changes_no_run(env, alerts, monkeypatch, capsys):
    refuse(env)
    real = inputs.write_json

    def write(path, data):
        if path == env.config.health_state:
            raise PermissionError(13, "no")
        return real(path, data)
    monkeypatch.setattr(inputs, "write_json", write)
    out = runs(env, 3)
    assert [c for c, _ in out] == [0, 0, 0] and "collector_refused" not in out[2][1]  # nothing could be counted
    assert capsys.readouterr().err.count("collector health file not written: PermissionError") == 3

    # A run that delivers and then cannot write (or stops) delivers the same text again: the
    # count it reached was never kept. Twice is the accepted cost; an alert lost is not.
    monkeypatch.setattr(inputs, "write_json", real)
    env.config.health_state.write_text(json.dumps({"refused": 2, "near": None, "owed": None}))
    monkeypatch.setattr(inputs, "write_json", write)
    runs(env, 2, 3)
    assert len(alerts()) == 2 and alerts()[0] == alerts()[1] and "refused in 3 runs in a row" in alerts()[0]

    def boom(*a, **k):
        raise RuntimeError("anything at all")
    monkeypatch.setattr(health, "load", boom)
    (code, s), = runs(env, 1, 5)
    assert code == 0 and "collector:rejected" in s and "alert step stopped: RuntimeError" in capsys.readouterr().err


def _key_config(tmp_path, key):
    return inputs.Config(collector_runs=tmp_path / "c", ledger=tmp_path / "state" / "ledger.json",
                         kev_cache=tmp_path / "state" / "kev.json", checkpoint_key_file=key,
                         relay_ssh_host="relay", relay_put_wrapper="/usr/local/bin/put")


@pytest.mark.parametrize("how", ["name", "case", "link", "key-is-link"])
def test_the_health_file_never_replaces_another_configured_file(tmp_path, how):
    """A malformed health file is started again, so a key file at its path would be lost."""
    state = tmp_path / "state"
    state.mkdir()
    health_path = state / "ledger.json.collector-health.json"
    key = {"name": health_path, "case": state / "LEDGER.json.collector-health.JSON",
           "link": tmp_path / "key", "key-is-link": tmp_path / "key"}[how]
    if how == "link":  # the health path is a link to the key
        key.write_bytes(b"\x01" * 32)
        health_path.symlink_to(key)
    elif how == "key-is-link":  # the key path is a link to a file at the health path
        health_path.write_bytes(b"\x01" * 32)
        key.symlink_to(health_path)
    else:
        key.write_bytes(b"\x01" * 32)
    cfg = _key_config(tmp_path, key)
    assert not cfg.health_free()  # a link at the health path would be read through: never free
    said = []
    for _ in range(4):
        n = health.note(cfg, "rejected", {"run": "2026-11-05T000000Z", "reason": "unreadable"}, None, T0, said.append)
    assert (tmp_path / "key" if how in ("link", "key-is-link") else key).read_bytes() == b"\x01" * 32
    assert n == 0 and said == ["collector health file is another configured file; refusals are not counted"] * 4
    assert health_path.is_symlink() == (how == "link")  # nothing was written
    assert cfg.admit_turn_free() and not replace(cfg, checkpoint_key_file=cfg.admit_turn).admit_turn_free()


@pytest.mark.parametrize("key", ["secrets_helper", "alert_command"])
def test_the_health_file_is_never_one_of_the_configured_executables(tmp_path, key):
    cfg = inputs.Config(ledger=tmp_path / "ledger.json", kev_cache=tmp_path / "kev.json")
    cfg = replace(cfg, **{key: cfg.health_state})
    cfg.health_state.write_text("#!/bin/sh\nexit 0\n")
    said = []
    assert not cfg.health_free()
    assert health.note(cfg, "rejected", {"run": "2026-11-05T000000Z", "reason": "unreadable"}, None, T0, said.append) == 0
    assert cfg.health_state.read_text() == "#!/bin/sh\nexit 0\n" and len(said) == 1


def test_a_link_at_the_health_path_to_no_configured_file_is_not_read_either(tmp_path):
    cfg = inputs.Config(ledger=tmp_path / "ledger.json", kev_cache=tmp_path / "kev.json")
    (tmp_path / "elsewhere").write_text("not ours")
    cfg.health_state.symlink_to(tmp_path / "elsewhere")
    assert not cfg.health_free() and cfg.admit_turn_free()
    assert health.note(cfg, "rejected", {}, None, T0, lambda m: None) == 0
    assert (tmp_path / "elsewhere").read_text() == "not ours" and cfg.health_state.is_symlink()


def test_the_admit_turn_and_the_health_file_are_never_one_file(tmp_path):
    cfg = inputs.Config(ledger=tmp_path / "ledger.json", kev_cache=tmp_path / "kev.json")
    assert cfg.health_state == tmp_path / "ledger.json.collector-health.json"
    assert cfg.health_free() and cfg.admit_turn_free()
    assert not replace(cfg, kev_cache=cfg.health_state).health_free()
    assert not replace(cfg, kev_cache=cfg.admit_turn).admit_turn_free()


def test_a_run_that_cannot_take_the_ledger_lock_counts_nothing(env, alerts):
    refuse(env)
    runs(env, 2)
    before = env.config.health_state.read_bytes()
    with Ledger(env.config.ledger):
        code, summary, _ = env.run(now=T0 + 2 * HOUR)
    assert code == 1 and "inputs=-" in summary and "collector_refused" not in summary
    assert env.config.health_state.read_bytes() == before and alerts() == []


def test_the_alert_text_holds_no_path_host_or_finding_text(env, alerts, tmp_path):
    env.config = replace(env.config, strip_hosts=("buildhost",))
    d = env.col / "2026-11-05T000000Z"
    d.mkdir()
    (d / "run-record.json").write_text(json.dumps(
        {"schema_version": 2, "findings": [{"id": "CVE-2026-1", "product": "buildhost /home/someone secret"}]}))
    (d / "job.json").write_text(json.dumps({"steps": {"validate": {"out": "ok"}}}))
    runs(env, 3)
    (text,) = alerts()
    assert "/" not in text and "buildhost" not in text and "someone" not in text and str(tmp_path) not in text
    said = []
    health.note(replace(env.config, alert_command=None), "rejected",
                {"run": "../../etc/passwd", "reason": "a reason\nwith /a/path and buildhost"}, "x" * 80,
                T0, said.append)  # whatever gather hands over, only a run name and a known reason are said
    assert said == []
    st = json.loads(env.config.health_state.read_text())
    env.config.health_state.write_text(json.dumps({**st, "refused": 2}))
    health.note(replace(env.config, alert_command=None), "rejected",
                {"run": "../../etc/passwd", "reason": "a reason\nwith /a/path and buildhost"}, "x" * 80,
                T0, said.append)
    assert said == ["alert: aitools-alerts-poster: the collector record was refused in 3 runs in a row "
                    "(refused; newest record none; last record read none). "
                    "No collector finding is read until one is accepted."]


def test_owed_text_is_capped_and_joined_with_the_new_text(env, tmp_path, monkeypatch):
    monkeypatch.setattr(health, "REPEAT_EVERY", 1)
    monkeypatch.setattr(health, "MAX_OWED", 300)
    env.config = replace(env.config, alert_command=tmp_path / "missing")
    refuse(env)
    runs(env, 5)
    owed = json.loads(env.config.health_state.read_text())["owed"]
    assert len(owed) == 300 and owed.endswith("refused in 5 runs in a row (schema_version; newest record "
                                              "2026-11-05T000000Z; last record read none). "
                                              "No collector finding is read until one is accepted.")
    assert os.path.exists(env.config.health_state)


def test_the_catalog_pass_still_sends_after_a_failing_alert_command(env, tmp_path, monkeypatch):
    """The alert command runs under the ledger lock, before the catalog pass (q03f), which
    waits for it for at most ``health.TIMEOUT`` and sends whatever the command did."""
    import test_main
    from test_catalog import CATALOG
    monkeypatch.setitem(test_main.NAME, CATALOG, "catalog")
    got = tmp_path / "alerts.txt"
    env.config = replace(env.config, alert_command=script(tmp_path / "alert", f'cat >> "{got}"; exit 1'))
    env.collector([finding()], name="2026-11-05T000000Z")
    env.run(relay=FakeRelay("ok", "unknown"), catalog_channel=CATALOG)  # the catalog root is owed
    refuse(env, "2026-11-05T010000Z")
    for i in (1, 2):  # twenty minutes apart: the fourth run stays before the digest hour
        env.run(now=T0 + i * 1200, relay=FakeRelay("unknown"), catalog_channel=CATALOG)
    relay, seen = FakeRelay(), []

    def sender(channel_id, text, reply_to=None, claim=None):
        with Ledger(env.config.ledger):  # the lock is free again by now
            seen.append((test_main.NAME[channel_id], got.exists()))
        return relay(channel_id, text, reply_to, claim)
    code, summary, _ = env.run(now=T0 + 3600, relay=sender, catalog_channel=CATALOG)
    assert code == 0 and seen == [("catalog", True)], summary  # the alert was tried first; the root still went
    assert summary.endswith(" catalog=1/0 collector_refused=3")


def test_a_fifo_at_the_health_path_never_holds_the_run(env, alerts, capsys):
    env.config.health_state.parent.mkdir(parents=True, exist_ok=True)
    os.mkfifo(env.config.health_state)
    refuse(env)
    (code, s), = runs(env, 1)  # an open for reading would block for ever with no writer
    assert code == 0 and "collector:rejected" in s and count(env) == 1
    assert "collector health file was unreadable" in capsys.readouterr().err


def test_a_recovery_text_survives_a_failed_command_and_a_failed_second_write(env, tmp_path, monkeypatch):
    """The read that ends a streak moves the watermark, so no later run would compose the
    text again: it is written as owed before the command runs."""
    cmd = script(tmp_path / "alert", "exit 1")
    env.config = replace(env.config, alert_command=cmd)
    refuse(env)
    runs(env, 3)
    env.collector([finding()], name="2026-11-05T030000Z")
    runs(env, 1, 3)
    st = json.loads(env.config.health_state.read_text())
    assert st["refused"] == 0 and st["owed"].count("refused in 3 runs in a row") == 1
    assert st["owed"].endswith("2026-11-05T030000Z was read again after 3 refused runs.")
    got = tmp_path / "alerts.txt"
    script(cmd, f'cat >> "{got}"')
    real, calls = inputs.write_json, []

    def write(path, data):  # the write after a delivery fails: the text stays owed
        if path == env.config.health_state:
            calls.append(data["owed"])
            if data["owed"] is None:
                raise OSError(28, "full")
        return real(path, data)
    monkeypatch.setattr(inputs, "write_json", write)
    (_, s), = runs(env, 1, 4)  # collector:none, and still the owed text goes out
    assert "collector:none" in s and len(got.read_text().splitlines()) == 2 and calls == [st["owed"], None]
    monkeypatch.setattr(inputs, "write_json", real)
    runs(env, 1, 5)
    assert len(got.read_text().splitlines()) == 4  # at least once: again, and now it is recorded
    assert json.loads(env.config.health_state.read_text())["owed"] is None
    runs(env, 1, 6)
    assert len(got.read_text().splitlines()) == 4
