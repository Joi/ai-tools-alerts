"""The poster's inputs (Task B4): config, run state, the KEV fetch, run dirs. No network."""

import dataclasses
import json
import threading
import time
from pathlib import Path
from collections import Counter

import pytest

from aitools_alerts.poster import inputs
from aitools_alerts.poster.ledger import LedgerError

ADV = {"id": "CVE-2026-0001", "aliases": [], "level": "high", "advisory_severity": None,
       "title": "Claude Code: security advisory (CVE-2026-0001)",
       "products": [{"name": "Claude Code", "ecosystem": "claude-code", "affected": None, "fixed": "2.1.0"}],
       "actions": [{"verb": "upgrade", "target": "Claude Code", "value": "2.1.0"}],
       "sources": [{"url": "https://github.com/anthropics/claude-code/security/advisories/GHSA-abcd-efgh-ijkl",
                    "published_at": None}],
       "posted_by": "relay-bot", "posted_at": 1_800_000_000, "expires_at": None}


def item(**kw):
    base = {"key": "root:Claude Code:CVE-2026-0001:feed", "kind": "root", "scope": "Claude Code",
            "ids": ["CVE-2026-0001"], "channel": "feed", "text": "t", "adv": ADV, "exploited": False,
            "date": None, "sent": None, "root": None}
    base.update(kw)
    return base


def digest_item(**kw):
    base = dict(key="digest:2026-11-05", kind="digest", scope=None, ids=["digest:2026-11-05"],
                adv={"held": [], "cutoff": 1, "roots": []}, date="2026-11-05")
    base.update(kw)
    return item(**base)

LM = "Tue, 03 Nov 2026 10:00:00 GMT"
CATALOG = {"vulnerabilities": [{"cveID": "CVE-2026-0001"}]}


# ---------------------------------------------------------------- config


def test_load_config_defaults_and_expands(tmp_path):
    cfg = tmp_path / "config.toml"
    cfg.write_text('heartbeat_runs = "~/hb"\ncollector_runs = "/srv/c"\n')
    c = inputs.load_config(cfg)
    assert c.heartbeat_runs.is_absolute() and "~" not in str(c.heartbeat_runs)
    assert (c.digest_hour, c.backfill_days) == (9, 2)
    assert c.state == c.ledger.with_name("ledger.json.poster-state.json")


def test_config_unknown_key_is_error(tmp_path):
    cfg = tmp_path / "config.toml"
    cfg.write_text('private_key = "no"\n')
    with pytest.raises(inputs.ConfigError, match="unknown keys"):
        inputs.load_config(cfg)


@pytest.mark.parametrize("text", ["digest_hour = 24\n", "digest_hour = true\n", "backfill_days = -1\n",
                                  "ledger = 3\n", 'ledger = ""\n', "not toml =\n"])
def test_config_bad_types_are_errors(tmp_path, text):
    cfg = tmp_path / "config.toml"
    cfg.write_text(text)
    with pytest.raises(inputs.ConfigError):
        inputs.load_config(cfg)


def test_deployment_keys_default_empty_and_load(tmp_path):
    cfg = tmp_path / "config.toml"
    cfg.write_text("")
    c = inputs.load_config(cfg)
    assert (c.strip_hosts, c.internal_host_suffixes, c.relay_key_secret) == ((), (), None)
    assert c.relay_url == "https://buzz.ai-tools.md"
    with pytest.raises(inputs.ConfigError, match="relay_key_secret and secrets_helper"):
        c.check_relay()
    cfg.write_text('strip_hosts = ["HostAlpha", "hostbeta"]\ninternal_host_suffixes = [".corp.example"]\n'
                   'relay_url = "https://relay.example.net"\nrelay_key_secret = "RELAY_TEST_NSEC"\n'
                   'secrets_helper = "/opt/secrets/secrets.sh"\n')
    c = inputs.load_config(cfg)
    assert c.strip_hosts == ("hostalpha", "hostbeta") and c.internal_host_suffixes == (".corp.example",)
    assert (c.relay_url, c.relay_key_secret) == ("https://relay.example.net", "RELAY_TEST_NSEC")
    c.check_relay()


def test_the_retired_send_wrapper_is_refused_by_name(tmp_path):
    cfg = tmp_path / "config.toml"
    cfg.write_text('relay_send_wrapper = "x"\n')
    with pytest.raises(inputs.ConfigError, match="relay_send_wrapper.*retired"):
        inputs.load_config(cfg)


def test_the_ssh_host_serves_only_the_checkpoint_route(tmp_path):
    """relay_ssh_host names the put-only route for the checkpoint (nfm3), so it comes with
    the checkpoint key and the put command or not at all; posts never use it."""
    cfg = tmp_path / "config.toml"
    cfg.write_text('relay_ssh_host = "op@relay.example.net"\n')
    with pytest.raises(inputs.ConfigError, match="go together"):
        inputs.load_config(cfg)
    cfg.write_text('relay_ssh_host = "-oProxyCommand=x"\n')
    with pytest.raises(inputs.ConfigError, match="ssh host"):
        inputs.load_config(cfg)


@pytest.mark.parametrize("text", ['strip_hosts = "hostalpha"\n', 'strip_hosts = [""]\n', "strip_hosts = [3]\n",
                                  'strip_hosts = ["a b"]\n', 'internal_host_suffixes = ["corp.example"]\n',
                                  'relay_url = "http://relay.example.net"\n', 'relay_url = "https://relay.example.net/x"\n',
                                  'relay_url = "https://u@relay.example.net"\n', 'relay_url = "https://relay:444"\n',
                                  'relay_url = "https://Relay.example.net"\n', 'relay_url = 3\n',
                                  'relay_key_secret = "lower"\n', 'relay_key_secret = "A B"\n',
                                  'relay_key_secret = ""\n', 'relay_key_secret = 3\n',
                                  'strip_hosts = ["a"]\n', 'strip_hosts = [".."]\n', 'strip_hosts = [".corp"]\n',
                                  'internal_host_suffixes = ["."]\n', 'internal_host_suffixes = ["..io"]\n'])
def test_deployment_keys_bad_values_are_errors(tmp_path, text):
    cfg = tmp_path / "config.toml"
    cfg.write_text(text)
    with pytest.raises(inputs.ConfigError):
        inputs.load_config(cfg)


def test_missing_config_is_error(tmp_path):
    with pytest.raises(inputs.ConfigError):
        inputs.load_config(tmp_path / "absent.toml")


# ---------------------------------------------------------------- state


def test_state_fresh_has_backfill_floor(tmp_path):
    st = inputs.load_state(tmp_path / "s.json", 1_800_000_000, 2)
    assert st["since"] == st["digest_at"] == 1_800_000_000 - 2 * 86400
    assert st["outbox"] == [] and st["heartbeat"] is None


def test_state_roundtrip_atomic(tmp_path):
    path = tmp_path / "d" / "s.json"
    st = inputs.new_state(1_800_000_000, 2)
    st["outbox"] += [item(), item(key="copy:Claude Code:CVE-2026-0001:critical", kind="copy",
                                  channel="critical", adv=None, sent="ab" * 32), digest_item()]
    st["held"].append({"scope": "Claude Code", "adv": ADV})
    inputs.save_state(path, st)
    assert inputs.load_state(path, 0, 0) == st
    assert [p.name for p in path.parent.iterdir()] == ["s.json"]


@pytest.mark.parametrize("mutate", [
    lambda st: st.pop("outbox"),
    lambda st: st.update(since="0"),
    lambda st: st.update(extra=1),
    lambda st: st["outbox"].append({"key": "k"}),
    lambda st: st["outbox"].append({"key": "k", "kind": "post", "scope": None, "ids": ["a"], "channel": "feed",
                                    "text": "t", "adv": None, "exploited": False, "date": None, "sent": None}),
    lambda st: st["held"].append({"adv": {}}),
    lambda st: st["held"].append({"scope": "X", "adv": ADV, "extra": 1}),
    lambda st: st["outbox"].extend([item(), item()]),  # one key twice
    lambda st: st["outbox"].append(item(sent="")),
    lambda st: st["outbox"].append(item(sent="AB" * 32)),
    lambda st: st["outbox"].append(item(adv={})),
    lambda st: st["outbox"].append(item(adv=None)),
    lambda st: st["outbox"].append(item(scope=None)),
    lambda st: st["outbox"].append(item(kind=[])),
    lambda st: st["outbox"].append(item(ids=[])),
    lambda st: st["outbox"].append(item(exploited=1)),
    lambda st: st["outbox"].append(item(channel="other")),
    lambda st: st["outbox"].append(digest_item(date="2026-13-40")),
    lambda st: st["outbox"].append(item(key="digest:x", kind="digest", scope=None, adv={"held": []},
                                        date="2026-11-05")),
    lambda st: st.update(schema_version=True),
    lambda st: st.update(since=True),
    lambda st: st.update(kev_since="junk"),
    lambda st: st.update(heartbeat="~"),
    lambda st: st.update(digest_date="2026-02-30"),
    lambda st: st["outbox"].append(item(key="reply:x", kind="reply")),  # a reply names its root
    lambda st: st["outbox"].append(item(root="ab" * 32)),  # a root names none
    lambda st: st["deferred"].append({"id": "x"}),
    lambda st: st.update(waiting=[]),  # 0dvh
    lambda st: st["waiting"].update({"no-scope": 1}),
    lambda st: st["waiting"].update({"Claude Code|x": "1"}),
    lambda st: st["waiting"].update({f"Claude Code|{i}": 1 for i in range(inputs.MAX_WAITING + 1)}),
])
def test_malformed_state_is_ledger_error(tmp_path, mutate):
    st = inputs.new_state(0, 0)
    mutate(st)
    path = tmp_path / "s.json"
    path.write_text(json.dumps(st))
    with pytest.raises(LedgerError):
        inputs.load_state(path, 0, 0)


def test_unreadable_state_is_ledger_error(tmp_path):
    path = tmp_path / "s.json"
    path.write_text("{not json")
    with pytest.raises(LedgerError):
        inputs.load_state(path, 0, 0)


# ---------------------------------------------------------------- KEV


class Fetch:
    def __init__(self, status=200, body=None, headers=None, exc=None):
        self.status, self.exc = status, exc
        self.body = json.dumps(CATALOG).encode() if body is None else body
        self.headers_out = {"Last-Modified": LM} if headers is None else headers
        self.seen = []

    def __call__(self, url, headers):
        assert url == inputs.KEV_URL
        self.seen.append(dict(headers))
        if self.exc:
            raise self.exc
        return self.status, self.headers_out, b"" if self.status == 304 else self.body


def test_kev_fetch_not_modified_uses_cache(tmp_path):
    cache = tmp_path / "kev.json"
    cache.write_text(json.dumps({"last_modified": LM, "catalog": CATALOG}))
    f = Fetch(status=304)
    assert inputs.load_kev(cache, f) == CATALOG
    assert f.seen == [{"If-Modified-Since": LM}]


def test_kev_200_writes_cache(tmp_path):
    cache = tmp_path / "kev.json"
    f = Fetch(headers={"last-modified": LM})
    assert inputs.load_kev(cache, f) == CATALOG and f.seen == [{}]
    assert json.loads(cache.read_text()) == {"last_modified": LM, "catalog": CATALOG}


def test_kev_304_without_cache_is_none(tmp_path):
    assert inputs.load_kev(tmp_path / "kev.json", Fetch(status=304)) is None


@pytest.mark.parametrize("fetch", [Fetch(status=500), Fetch(exc=OSError("down")),
                                   Fetch(body=b"not json"), Fetch(body=b"[]"),
                                   Fetch(body=json.dumps({"vulnerabilities": {}}).encode())])
def test_kev_error_or_bad_shape_returns_none(tmp_path, fetch):
    cache = tmp_path / "kev.json"
    cache.write_text(json.dumps({"last_modified": LM, "catalog": CATALOG}))
    assert inputs.load_kev(cache, fetch) is None
    assert json.loads(cache.read_text())["catalog"] == CATALOG  # a bad fetch never overwrites the cache


def test_kev_oversize_returns_none(tmp_path, monkeypatch):
    monkeypatch.setattr(inputs, "MAX_KEV", 10)
    assert inputs.load_kev(tmp_path / "kev.json", Fetch()) is None


def test_kev_stalled_fetch_hits_deadline(tmp_path):
    release = threading.Event()

    def stall(url, headers):
        release.wait(10)
        return 200, {}, json.dumps(CATALOG).encode()

    t0 = time.monotonic()
    try:
        assert inputs.load_kev(tmp_path / "kev.json", stall, deadline=0.2) is None
        assert time.monotonic() - t0 < 1.0
    finally:
        release.set()


# ---------------------------------------------------------------- run dirs


def _mk(root, name, *files):
    d = root / name
    d.mkdir(parents=True)
    for f in files:
        (d / f).write_text("{}")
    return d


def test_heartbeat_dirs_after_watermark(tmp_path):
    for n in ("2026-11-04T000000Z", "2026-11-04T060000Z", "2026-11-04T120000Z"):
        _mk(tmp_path, n, "run.json")
    _mk(tmp_path, "2026-11-04T180000Z", "feeds.json")  # in progress: no run.json
    _mk(tmp_path, "2026-11-04", "run.json")  # not a run dir name
    names = lambda ds: [d.name for d in ds]
    assert names(inputs.heartbeat_dirs(tmp_path, None)) == ["2026-11-04T120000Z"]
    assert names(inputs.heartbeat_dirs(tmp_path, "2026-11-04T000000Z")) == \
        ["2026-11-04T060000Z", "2026-11-04T120000Z"]
    assert inputs.heartbeat_dirs(tmp_path, "2026-11-04T120000Z") == []
    assert inputs.heartbeat_dirs(tmp_path / "absent", None) == []


def test_heartbeat_dirs_cap(tmp_path):
    for h in range(60):
        _mk(tmp_path, f"2026-11-04T{h // 6:02d}{h % 6 * 10:02d}00Z", "run.json")
    dirs = inputs.heartbeat_dirs(tmp_path, "2026-01-01T000000Z")
    assert len(dirs) == inputs.MAX_RUN_DIRS and dirs[-1].name == "2026-11-04T095000Z"


def _collector(root, name, validate="ok", record=None):
    d = root / name
    d.mkdir(parents=True)
    (d / "run-record.json").write_text(json.dumps(record or {"schema_version": 1, "findings": []}))
    (d / "job.json").write_text(json.dumps({"steps": {"validate": {"out": validate}}}))


def test_collector_newest_validated_only(tmp_path):
    counts = Counter()
    _collector(tmp_path, "2026-11-05T030000Z")
    _mk(tmp_path, "2026-11-05", "run-record.json")  # the collector's date-only copy
    name, rec = inputs.collector_record(tmp_path, None, counts)
    assert name == "2026-11-05T030000Z" and rec["schema_version"] == 1
    assert inputs.collector_record(tmp_path, "2026-11-05T030000Z", counts) is None
    _collector(tmp_path, "2026-11-05T040000Z", validate="failed")
    assert inputs.collector_record(tmp_path, "2026-11-05T030000Z", counts) is None
    assert counts["collector not validated"] == 1
    (tmp_path / "2026-11-05T050000Z").mkdir()
    (tmp_path / "2026-11-05T050000Z" / "run-record.json").write_text("{}")  # no job.json
    assert inputs.collector_record(tmp_path, None, counts) is None


@pytest.mark.parametrize("line", ['alert_command = "bin/alert"', "alert_command = 3", 'alert_command = ""',
                                  'alert_command = ["/bin/alert"]'])
def test_config_alert_command_must_be_an_absolute_path(tmp_path, line):
    cfg = tmp_path / "config.toml"
    cfg.write_text(line + "\n")
    with pytest.raises(inputs.ConfigError, match="alert_command must be an absolute path"):
        inputs.load_config(cfg)
    cfg.write_text('alert_command = "/usr/local/bin/alert"\n')
    assert inputs.load_config(cfg).alert_command == Path("/usr/local/bin/alert")
    cfg.write_text("")
    assert inputs.load_config(cfg).alert_command is None


def december_record(real=()):
    """A record of the shape and size the poster refused from 2026-12-04 on (55r9): 959
    findings and 18.9 MB, most of it host evidence, hosts and rationale the poster never reads."""
    pad = "x" * 14_500
    filler = [{"id": f"CVE-2026-{200000 + i}", "product": "padding", "sources": [],
               "host_evidence": [{"host": f"h{i % 32}", "evidence": pad}], "affected_hosts": [pad[:2_500]],
               "rationale": pad[:2_500]} for i in range(959 - len(real))]
    return {"schema_version": 1, "run_id": "r", "status": "partial", "source_coverage": [],
            "host_coverage": [{"host": f"h{i}", "packages": ["p" * 30_000]} for i in range(32)],
            "inventory_errors": [], "findings": [*real, *filler]}


def test_a_collector_record_of_the_december_shape_is_read(tmp_path):
    _collector(tmp_path, "2026-12-09T102304Z", record=december_record())
    size = (tmp_path / "2026-12-09T102304Z" / "run-record.json").stat().st_size
    assert size >= 18_894_667  # the file of 12-09
    counts = Counter()
    got = inputs.collector_record(tmp_path, None, counts)  # as every release has called it
    assert got is not None and not counts, "a record of the December size is refused"
    name, rec = got
    assert name == "2026-12-09T102304Z" and len(rec["findings"]) == 959
    assert inputs.MAX_RECORD < size < inputs.MAX_COLLECTOR
    refused, info = [], {}
    assert inputs.collector_record(tmp_path, None, counts, refused, info)[0] == name
    assert refused == [] and not counts and info == {"size": size}


def test_a_collector_record_that_grows_past_the_limit_during_the_read_is_too_large(tmp_path, monkeypatch):
    _collector(tmp_path, "2026-12-09T102304Z", record={"schema_version": 1, "findings": ["x" * 2000]})
    real = Path.stat

    class Small:  # the real answer in every field but the size (is_file reads st_mode)
        st_size = 10

        def __init__(self, st):
            self._st = st

        def __getattr__(self, name):
            return getattr(self._st, name)

    def stat(self, **kw):  # the size as it was before the collector finished writing
        st = real(self, **kw)
        return Small(st) if self.name == "run-record.json" else st
    monkeypatch.setattr(Path, "stat", stat)
    monkeypatch.setattr(inputs, "MAX_COLLECTOR", 1000)
    counts, refused, info = Counter(), [], {}
    assert inputs.collector_record(tmp_path, None, counts, refused, info) is None
    assert refused == [("2026-12-09T102304Z", "too large (over 1000 bytes, limit 1000)")]
    assert counts == {"collector too large": 1}
    with pytest.raises(ValueError):  # TooLarge is the ValueError every other caller catches
        inputs.read_json(tmp_path / "2026-12-09T102304Z" / "run-record.json", 1000)


def test_a_collector_record_over_the_limit_is_refused_as_too_large(tmp_path, monkeypatch):
    monkeypatch.setattr(inputs, "MAX_COLLECTOR", 1000)
    _collector(tmp_path, "2026-12-09T102304Z", record={"schema_version": 1, "findings": ["x" * 2000]})
    size = (tmp_path / "2026-12-09T102304Z" / "run-record.json").stat().st_size
    counts, refused, info = Counter(), [], {}
    assert inputs.collector_record(tmp_path, None, counts, refused, info) is None
    assert refused == [("2026-12-09T102304Z", f"too large ({size} bytes, limit 1000)")]
    assert counts == {"collector too large": 1} and info == {"size": size}
    _collector(tmp_path, "2026-12-09T112304Z")
    (tmp_path / "2026-12-09T112304Z" / "run-record.json").write_text("{not json")  # small, and not JSON
    counts, refused = Counter(), []
    assert inputs.collector_record(tmp_path, None, counts, refused) is None
    assert refused == [("2026-12-09T112304Z", "unreadable")] and counts == {"collector unreadable": 1}


def test_load_channels_reads_spec():
    ch = inputs.load_channels()
    assert set(ch) >= {"feed", "critical"}


def test_duplicate_json_keys_in_state_are_refused(tmp_path):
    st = inputs.new_state(0, 0)
    st["outbox"].append(item(sent="ab" * 32))
    text = json.dumps(st).replace('"sent": "' + "ab" * 32 + '"', '"sent": "' + "ab" * 32 + '", "sent": null')
    path = tmp_path / "s.json"
    path.write_text(text)
    with pytest.raises(LedgerError):
        inputs.load_state(path, 0, 0)


@pytest.mark.parametrize("text", [
    'ledger = "/s/l.json"\nkev_cache = "/s/l.json"\n',
    'ledger = "/s/l.json"\nkev_cache = "/s/l.json.lock"\n',
    'ledger = "/s/l.json"\nkev_cache = "/s/l.json.poster-state.json"\n',
    'ledger = "relative/l.json"\n',
    'ledger = "/s/ledger.json"\nkev_cache = "/s/LEDGER.json"\n',
    'ledger = "/s/ledger.json"\nkev_cache = "/s/LEDGER.json.lock"\n',
])
def test_overlapping_or_relative_paths_are_refused(tmp_path, text):
    cfg = tmp_path / "config.toml"
    cfg.write_text(text)
    with pytest.raises(inputs.ConfigError):
        inputs.load_config(cfg)


def test_two_ledgers_in_one_directory_have_two_journals():
    a = inputs.Config(ledger=inputs.Path("/s/a.json"))
    assert a.state != dataclasses.replace(a, ledger=inputs.Path("/s/b.json")).state


@pytest.mark.parametrize("catalog", [{"vulnerabilities": {}}, {"items": []},
                                     {"vulnerabilities": [], "items": [{"cveID": "CVE-2026-1"}]}])
def test_bad_cached_catalog_means_an_unconditional_fetch(tmp_path, catalog):
    cache = tmp_path / "kev.json"
    cache.write_text(json.dumps({"last_modified": LM, "catalog": catalog}))
    f = Fetch(status=304)
    assert inputs.load_kev(cache, f) is None and f.seen == [{}]


def test_fetch_kev_reports_status(tmp_path):
    cache = tmp_path / "kev.json"
    assert inputs.fetch_kev(cache, Fetch(status=304)) == (None, "unavailable")  # no cache to serve
    assert inputs.fetch_kev(cache, Fetch(headers={"last-modified": LM})) == (CATALOG, "ok")
    assert inputs.fetch_kev(cache, Fetch(status=304)) == (CATALOG, "304")
    assert inputs.fetch_kev(cache, Fetch(status=500)) == (None, "unavailable")


def test_read_kev_file_never_fetches_or_caches(tmp_path, monkeypatch):
    monkeypatch.setattr(inputs, "urllib_fetch", None)
    monkeypatch.setattr(inputs, "write_json", None)
    f = tmp_path / "k.json"
    f.write_text(json.dumps({"vulnerabilities": [{"cveID": "CVE-2099-0001", "vulnerabilityName": "SYNTHETIC TEST x"}]}))
    assert inputs.read_kev_file(f)["vulnerabilities"][0]["cveID"] == "CVE-2099-0001"
    f.write_text('{"vulnerabilities": [{"vulnerabilityName": "SYNTHETIC TEST"}], "vulnerabilities": []}')
    with pytest.raises(inputs.ConfigError):
        inputs.read_kev_file(f)  # duplicate keys are refused, as every strict read


@pytest.mark.parametrize("kw", [dict(relay_key_secret="lower", secrets_helper=Path("/h")),
                                dict(relay_key_secret="K", secrets_helper=Path("h")),
                                dict(relay_key_secret="K", secrets_helper=Path("/h"), relay_url="http://x.example"),
                                dict(relay_key_secret=3, secrets_helper=Path("/h"))])
def test_check_relay_validates_a_config_built_in_code(kw):
    with pytest.raises(inputs.ConfigError):
        inputs.Config(**kw).check_relay()


def test_two_letter_suffix_loads(tmp_path):
    cfg = tmp_path / "config.toml"
    cfg.write_text('internal_host_suffixes = [".io"]\n')
    assert inputs.load_config(cfg).internal_host_suffixes == (".io",)


def test_a_state_written_before_waiting_loads(tmp_path):  # 0dvh
    st = inputs.new_state(0, 0)
    del st["waiting"]
    path = tmp_path / "s.json"
    path.write_text(json.dumps(st))
    assert inputs.load_state(path, 0, 0)["waiting"] == {}


def test_the_recompute_state_is_a_file_of_its_own(tmp_path):  # ny5g
    led = tmp_path / "ledger.json"
    cfg = inputs.Config(ledger=led, kev_cache=tmp_path / "kev.json")
    assert cfg.recompute_state == tmp_path / "ledger.json.recompute.json"
    cfg.check_paths()
    with pytest.raises(inputs.ConfigError, match="must differ"):
        inputs.Config(ledger=led, kev_cache=cfg.recompute_state).check_paths()


def test_admissions_turn_is_a_file_of_its_own_and_a_clash_is_no_config_error(tmp_path):  # vszx
    led = tmp_path / "ledger.json"
    cfg = inputs.Config(ledger=led, kev_cache=tmp_path / "kev.json")
    assert cfg.admit_turn == tmp_path / "ledger.json.admit-turn.json" and cfg.admit_turn_free()
    cfg.check_paths()
    clash = inputs.Config(ledger=led, kev_cache=cfg.admit_turn)
    clash.check_paths()  # the turn stops no run: it is only not kept
    assert not clash.admit_turn_free()
    assert not inputs.Config(ledger=led, kev_cache=tmp_path / "kev.json",
                             checkpoint_key_file=tmp_path / "LEDGER.json.admit-turn.JSON").admit_turn_free()
    led.write_text("{}")
    cfg.admit_turn.symlink_to(led)  # damage at the path itself: the next write replaces the link, not the ledger
    cfg.check_paths()
    assert cfg.admit_turn_free()
    inputs.write_json(cfg.admit_turn, {"after": "x"})
    assert not cfg.admit_turn.is_symlink() and led.read_text() == "{}"
    lock = led.with_name(led.name + ".lock")
    lock.symlink_to(cfg.admit_turn)  # the other way round: the lock IS the turn file, and a write would replace
    assert not cfg.admit_turn_free()  # the inode a running poster holds locked
    lock.unlink()
    assert cfg.admit_turn_free()


def test_a_root_item_may_carry_its_prose_floor(tmp_path):  # ny5g
    path = tmp_path / "s.json"
    st = inputs.new_state(1_800_000_000, 2)
    st["outbox"].append(item(floor="high"))
    inputs.save_state(path, st)
    assert inputs.load_state(path, 0, 0)["outbox"][0]["floor"] == "high"
    for bad in (item(floor="severe"), item(floor=None), digest_item(floor="high")):  # a level, on a root only
        st["outbox"] = [bad]
        inputs.save_state(path, st)
        with pytest.raises(LedgerError, match="malformed"):
            inputs.load_state(path, 0, 0)


def test_a_catalog_reached_through_a_redirect_is_marked(tmp_path):  # ny5g: a 3xx is not the catalog's own answer
    import email.message
    import io
    import urllib.request
    import urllib.response

    body = json.dumps(CATALOG).encode()

    class Fake(urllib.request.HTTPSHandler):
        def __init__(self, hops, end=200):
            super().__init__()
            self.hops, self.urls, self.end = hops, [], end

        def https_open(self, req):
            self.urls.append(req.full_url)
            msg = email.message.Message()
            if len(self.urls) <= self.hops:
                msg["Location"] = "https://www.cisa.gov/elsewhere.json"
                resp = urllib.response.addinfourl(io.BytesIO(b""), msg, req.full_url, 302)
            else:
                resp = urllib.response.addinfourl(io.BytesIO(body if self.end == 200 else b""), msg, req.full_url, self.end)
            resp.msg = "x"
            return resp

    direct, moved = Fake(0), Fake(1)
    status, hdrs, got = inputs.urllib_fetch(inputs.KEV_URL, {}, handlers=(direct,))
    assert (status, got) == (200, body) and inputs.REDIRECTED not in hdrs
    status, hdrs, got = inputs.urllib_fetch(inputs.KEV_URL, {}, handlers=(moved,))
    assert (status, got) == (200, body) and hdrs[inputs.REDIRECTED] == "1" and len(moved.urls) == 2
    info = {}
    fetch = lambda url, headers: inputs.urllib_fetch(url, headers, handlers=(Fake(1),))  # noqa: E731
    assert inputs.fetch_kev(tmp_path / "kev.json", fetch, info=info) == (CATALOG, "ok") and info == {"redirected": True}
    fetch = lambda url, headers: inputs.urllib_fetch(url, headers, handlers=(Fake(0),))  # noqa: E731
    assert inputs.fetch_kev(tmp_path / "kev2.json", fetch, info=info)[1] == "ok" and info == {"redirected": False}
    # A redirect that ends in "not modified" is marked too, and so is what fetch_kev says of the cached copy.
    status, hdrs, got = inputs.urllib_fetch(inputs.KEV_URL, {}, handlers=(Fake(1, 304),))
    assert (status, got) == (304, b"") and hdrs[inputs.REDIRECTED] == "1"
    assert inputs.REDIRECTED not in inputs.urllib_fetch(inputs.KEV_URL, {}, handlers=(Fake(0, 304),))[1]
    fetch = lambda url, headers: inputs.urllib_fetch(url, headers, handlers=(Fake(1, 304),))  # noqa: E731
    assert inputs.fetch_kev(tmp_path / "kev2.json", fetch, info=info) == (CATALOG, "304") and info == {"redirected": True}
    fetch = lambda url, headers: inputs.urllib_fetch(url, headers, handlers=(Fake(0, 304),))  # noqa: E731
    assert inputs.fetch_kev(tmp_path / "kev2.json", fetch, info=info) == (CATALOG, "304") and info == {"redirected": False}
