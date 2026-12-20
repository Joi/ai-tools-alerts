"""Mirror exporter (Task C1). Throwaway keys only; no relay data."""
import base64
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

import aitools_alerts
from aitools_alerts import TRUST_ROOT_PUBKEY, nostr, pull, schema

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "mirror" / "export_mirror.py"
REAL_MANIFEST = ROOT / "trust" / "manifest.json"
ATOM = "{http://www.w3.org/2005/Atom}"
# the packaged channel ids: the CLI reader, which some tests feed the export to, binds events to them
FEED_ID, CRIT_ID = (json.loads((ROOT / "spec" / "channels.json").read_text())[k] for k in ("feed", "critical"))
NAMES = {"manifest.json", "root.pub", "feed.json", "critical.json", "index.html", "feed.atom", "feed.ja.atom"}

spec = importlib.util.spec_from_file_location("export_mirror", SCRIPT)
em = importlib.util.module_from_spec(spec)
spec.loader.exec_module(em)

ROOT_SEC, ROOT_PUB = nostr.keygen()
CUR_SEC, CUR_PUB = nostr.keygen()
BOT_SEC, BOT_PUB = nostr.keygen()
STRANGER_SEC, _ = nostr.keygen()


def advisory_post(title: str, body: str) -> str:
    adv = schema.validate({
        "id": "AITA-TEST-0101", "aliases": [], "level": "high",
        "advisory_severity": None, "title": title,
        "products": [{"name": "Example Tool", "ecosystem": "npm", "affected": "<1.2.0", "fixed": "1.2.0"}],
        "actions": [{"verb": "upgrade", "target": "Example Tool", "value": "1.2.0"}],
        "sources": [{"url": "https://example.com/advisory", "published_at": None}],
        "posted_by": "curator", "posted_at": 1793865600, "expires_at": None,
    })
    return schema.render_post(adv, body)


def ev(sec, content, created_at=1793865600, tags=(), kind=9, ch="feed"):
    tags = [list(t) for t in tags]
    if not any(t[0] == "h" for t in tags):  # the relay tags every channel message
        tags.insert(0, ["h", {"feed": FEED_ID, "critical": CRIT_ID}[ch]])
    return nostr.sign_event(sec, {"created_at": created_at, "kind": kind,
                                  "tags": tags, "content": content})


@pytest.fixture
def env(tmp_path, monkeypatch):
    """Channels file, a manifest signed by a throwaway root, an output dir."""
    monkeypatch.setattr(em, "TRUST_ROOT_PUBKEY", ROOT_PUB)
    monkeypatch.setattr(em, "CATALOG_SPEC", tmp_path / "no-catalog-channel.json")  # q03f: off unless a test says
    root_pub = tmp_path / "root.pub"
    root_pub.write_text(ROOT_PUB + "\n")
    monkeypatch.setattr(em, "ROOT_PUB", root_pub)
    channels = tmp_path / "channels.json"
    channels.write_text(json.dumps({"feed": FEED_ID, "critical": CRIT_ID}))
    man = nostr.sign_event(ROOT_SEC, {
        "created_at": 1793865600, "kind": 30078, "tags": [["d", "aitools-alerts-manifest"]],
        "content": json.dumps({"version": 1, "issued_at": "2026-11-05T08:00:00Z", "posters": [
            {"pubkey": CUR_PUB, "role": "curator", "name": "Curator"},
            {"pubkey": BOT_PUB, "role": "relay-bot", "name": "bot"}]}),
    })
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps(man, indent=2))
    out = tmp_path / "out"
    out.mkdir()
    return channels, manifest, out


def rows_reader(feed, critical=()):
    data = {"feed": list(feed), "critical": list(critical)}
    calls = []

    def read(name, cid):
        calls.append((name, cid))
        return data[name]
    read.calls = calls
    return read


def run_export(env, reader, now=1793865900, **kw):
    channels, manifest, out = env
    return em.export(channels, manifest, out, reader, now=now, **kw)


def leftovers(out):
    return [p.name for p in out.iterdir() if p.name.startswith(".")]


# ---------------------------------------------------------------- plan tests

def test_export_writes_atomically(env, monkeypatch):
    out = env[2]
    real_replace = os.replace
    seen = []

    def spy(src, dst):
        seen.append((Path(src), Path(dst)))
        assert Path(src).exists()
        real_replace(src, dst)
    monkeypatch.setattr(em.os, "replace", spy)
    run_export(env, rows_reader([ev(CUR_SEC, "hello")]))
    assert {d.name for _, d in seen} == NAMES
    assert [d.name for _, d in seen] == ["manifest.json", "root.pub", "critical.json", "feed.json", "index.html",
                                       "feed.atom", "feed.ja.atom"]
    for src, dst in seen:
        assert src.parent == dst.parent == out
        assert src.name.startswith(".") and not src.exists()
    for name in NAMES:
        assert (out / name).stat().st_mode & 0o777 == 0o644
    assert leftovers(out) == []

    # A failure mid-write removes its temp file and leaves earlier files alone.
    (out / "feed.json").write_text("previous")
    n = {"calls": 0}

    def flaky(src, dst):
        n["calls"] += 1
        if n["calls"] == 4:
            raise OSError("disk full")
        real_replace(src, dst)
    monkeypatch.setattr(em.os, "replace", flaky)
    with pytest.raises(OSError):
        run_export(env, rows_reader([ev(CUR_SEC, "hello again")]))
    assert (out / "feed.json").read_text() == "previous"
    assert leftovers(out) == []


def test_exported_events_verify(env, capsys):
    good1 = ev(CUR_SEC, "one", 1793865600)
    good2 = ev(BOT_SEC, "two\nlines", 1793865660)
    extra = dict(ev(STRANGER_SEC, "three", 1793865720), channel_id="x")
    skewed = dict(ev(CUR_SEC, "skewed", 1793865780))
    skewed["created_at"] += 1  # what a rounding mismatch looks like
    flipped = ev(CUR_SEC, "flipped", 1793865840)
    flipped["sig"] = ("0" if flipped["sig"][0] != "0" else "1") + flipped["sig"][1:]
    missing = {k: v for k, v in ev(CUR_SEC, "nosig").items() if k != "sig"}
    rows = [good1, skewed, good2, flipped, "not an object", extra, missing]
    channels, manifest, out = env
    assert em.main(["--channels", str(channels), "--manifest", str(manifest), "--out", str(out),
                    "--rows-from", _write(out.parent / "rows.json", {"feed": rows, "critical": []})]) == 0
    doc = json.loads((out / "feed.json").read_text())
    assert set(doc) == {"generated_at", "channel", "events"}
    assert doc["channel"] == "feed"
    assert len(doc["generated_at"]) == 20 and doc["generated_at"].endswith("Z")
    assert [e["content"] for e in doc["events"]] == ["one", "two\nlines"]  # "three": not a poster
    for e in doc["events"]:
        assert set(e) == set(em.NIP01_KEYS)
        assert nostr.verify_event(e)
    assert json.loads((out / "critical.json").read_text())["events"] == []
    err = capsys.readouterr().err
    assert "feed kept=2 malformed=1 bad_sig=3 other_kind=0 not_poster=1 capped=0" in err
    assert "skewed" not in err and "flipped" not in err


def test_atom_has_one_entry_per_root(env):
    a = ev(CUR_SEC, advisory_post("Alpha", "Upgrade Example Tool now.\nSecond line."), 1793865600)
    reply = ev(CUR_SEC, "level: high", 1793865610, tags=[("e", a["id"], "", "reply")])
    b = ev(BOT_SEC, "First line\nmore", 1793865620)
    c = ev(STRANGER_SEC, "spoofed alert", 1793865630)
    d = ev(BOT_SEC, "to be retracted", 1793865640)
    d_retract = ev(CUR_SEC, "retract\nwrong product", 1793865650, tags=[("e", d["id"], "", "reply")])
    e = ev(BOT_SEC, "stays", 1793865660)
    e_fake = ev(STRANGER_SEC, "retract", 1793865670, tags=[("e", e["id"], "", "reply")])
    b_bot = ev(BOT_SEC, "retract", 1793865680, tags=[("e", b["id"], "", "reply")])  # relay-bot cannot retract
    run_export(env, rows_reader([a, reply, b, c, d, d_retract, e, e_fake, b_bot]))
    tree = ET.parse(env[2] / "feed.atom")
    entries = tree.getroot().findall(f"{ATOM}entry")
    assert [x.findtext(f"{ATOM}id") for x in entries] == [
        f"urn:nostr:event:{e['id']}", f"urn:nostr:event:{d['id']}",
        f"urn:nostr:event:{b['id']}", f"urn:nostr:event:{a['id']}"]
    withdrawn = entries[1]
    assert withdrawn.findtext(f"{ATOM}title") == "Retracted: to be retracted"
    assert withdrawn.findtext(f"{ATOM}content") == "retract\nwrong product"
    assert withdrawn.findtext(f"{ATOM}updated") == "2026-11-05T08:00:50Z"
    assert withdrawn.findtext(f"{ATOM}published") == "2026-11-05T08:00:40Z"
    assert entries[0].findtext(f"{ATOM}title") == "stays"
    assert entries[2].findtext(f"{ATOM}title") == "First line"
    alpha = entries[3]
    assert alpha.findtext(f"{ATOM}title") == "Alpha"
    assert alpha.findtext(f"{ATOM}content") == "Upgrade Example Tool now.\nSecond line."
    assert alpha.find(f"{ATOM}author/{ATOM}name").text == "Curator"
    assert alpha.find(f"{ATOM}link").get("href") == "https://buzz.ai-tools.md/alerts/feed.json"
    assert entries[2].findtext(f"{ATOM}content") == "First line\nmore"
    assert tree.getroot().findtext(f"{ATOM}updated") == "2026-11-05T08:01:00Z"


# ---------------------------------------------------------------- edges

def _write(path, obj):
    Path(path).write_text(json.dumps(obj))
    return str(path)


def test_psql_path_parses_lines(env, monkeypatch):
    good = ev(CUR_SEC, "multi\nline")
    argvs = []

    class Done:
        returncode = 0
        stdout = json.dumps(good) + "\n\n{not json\n"

    def fake_run(argv, **kw):
        argvs.append((argv, kw))
        return Done()
    monkeypatch.setattr(em.subprocess, "run", fake_run)
    result = run_export(env, em.psql_reader(["fake-psql", "-At", "-c"]))
    assert result["channels"]["feed"]["kept"] == 1 and result["channels"]["feed"]["malformed"] == 1
    assert [a[0][-1] for a in argvs] == [em.QUERY.format(channel_id=FEED_ID),
                                         em.QUERY.format(channel_id=CRIT_ID)]
    assert em.QUERY.format(channel_id=FEED_ID) == (
        "SELECT json_build_object('id',encode(id,'hex'),'pubkey',encode(pubkey,'hex'),"
        "'created_at',extract(epoch from created_at)::bigint,'kind',kind,'tags',tags,"
        "'content',content,'sig',encode(sig,'hex')) FROM events WHERE channel_id = "
        f"'{FEED_ID}' AND deleted_at IS NULL ORDER BY created_at")
    for argv, kw in argvs:
        assert argv[:3] == ["fake-psql", "-At", "-c"] and len(argv) == 4
        assert kw["timeout"] == em.PSQL_TIMEOUT and not kw.get("shell")
    assert em.DEFAULT_PSQL == ["docker", "exec", "buzz-prod-postgres-1", "psql",
                               "-U", "buzz", "-d", "buzz", "-At", "-c"]


@pytest.mark.parametrize("failure", ["exit", "timeout", "missing"])
def test_read_failure_writes_nothing(env, monkeypatch, failure):
    out = env[2]
    (out / "feed.json").write_text("previous")

    def fake_run(argv, **kw):
        if failure == "timeout":
            raise subprocess.TimeoutExpired(argv, kw["timeout"])
        if failure == "missing":
            raise FileNotFoundError(argv[0])

        class Failed:
            returncode = 2
            stdout = "secret row content"
        return Failed()
    monkeypatch.setattr(em.subprocess, "run", fake_run)
    with pytest.raises(em.ExportError) as exc:
        run_export(env, em.psql_reader(["fake-psql"]))
    assert "secret row content" not in str(exc.value)
    assert sorted(p.name for p in out.iterdir()) == ["feed.json"]
    assert (out / "feed.json").read_text() == "previous"


@pytest.mark.parametrize("channels", [
    {"feed": "x' OR 1=1 --", "critical": CRIT_ID},
    {"feed": FEED_ID, "critical": CRIT_ID.upper()},
    {"feed": FEED_ID, "critical": CRIT_ID, "../x": FEED_ID},
    {"feed": FEED_ID},
    ["not", "an", "object"],
])
def test_bad_channels_refused(env, channels):
    path, _, out = env
    path.write_text(json.dumps(channels))
    reader = rows_reader([])
    with pytest.raises(em.ExportError):
        run_export(env, reader)
    assert reader.calls == [] and list(out.iterdir()) == []


def test_bad_manifest_refused(env, monkeypatch, capsys):
    channels, manifest, out = env
    other, _ = nostr.keygen()
    forged = json.loads(manifest.read_text())
    forged = nostr.sign_event(other, forged)
    manifest.write_text(json.dumps(forged))
    assert em.main(["--channels", str(channels), "--manifest", str(manifest), "--out", str(out),
                    "--rows-from", _write(out.parent / "rows.json", {"feed": [], "critical": []})]) == 1
    assert list(out.iterdir()) == []
    assert "nothing written" in capsys.readouterr().err


def test_manifest_copied_verbatim(env, monkeypatch):
    monkeypatch.setattr(em, "TRUST_ROOT_PUBKEY", TRUST_ROOT_PUBKEY)  # the real root
    monkeypatch.setattr(em, "ROOT_PUB", ROOT / "trust" / "root.pub")
    channels, _, out = env
    em.export(channels, REAL_MANIFEST, out, rows_reader([]))
    assert (out / "manifest.json").read_bytes() == REAL_MANIFEST.read_bytes()
    assert (out / "root.pub").read_bytes() == (ROOT / "trust" / "root.pub").read_bytes()
    assert (out / "root.pub").stat().st_mode & 0o777 == 0o644


@pytest.mark.parametrize("content", [nostr.keygen()[1] + "\n", None, ROOT_PUB.encode() + b"\xff"])
def test_wrong_root_pub_refused(env, monkeypatch, capsys, content):
    """Another key, no file, or a non-ASCII byte: exit 1 and nothing written."""
    channels, manifest, out = env
    if content is None:
        em.ROOT_PUB.unlink()
    elif isinstance(content, bytes):
        em.ROOT_PUB.write_bytes(content)
    else:
        em.ROOT_PUB.write_text(content)
    assert em.main(["--channels", str(channels), "--manifest", str(manifest), "--out", str(out),
                    "--rows-from", _write(out.parent / "rows.json", {"feed": [], "critical": []})]) == 1
    assert list(out.iterdir()) == []
    err = capsys.readouterr().err
    assert "trust/root.pub" in err and "nothing written" in err


def test_cli_rows_from_end_to_end(tmp_path):
    """The script runs from the checkout with python3 -I (as the unit does):
    the sys.path insertion finds aitools_alerts. Real manifest and channels."""
    out = tmp_path / "out"
    out.mkdir()
    rows = _write(tmp_path / "rows.json",
                  {"feed": [ev(STRANGER_SEC, "not a poster")], "critical": []})
    proc = subprocess.run(
        [sys.executable, "-I", str(SCRIPT), "--channels", str(ROOT / "spec" / "channels.json"),
         "--manifest", str(REAL_MANIFEST), "--out", str(out), "--rows-from", rows],
        cwd=tmp_path, capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    assert {p.name for p in out.iterdir()} == NAMES
    assert json.load(open(out / "feed.json"))["events"] == []  # a non-poster never reaches the mirror
    root = ET.parse(out / "feed.atom").getroot()
    assert root.findall(f"{ATOM}entry") == []
    assert "feed kept=0 malformed=0 bad_sig=0 other_kind=0 not_poster=1 capped=0" in proc.stderr


def test_missing_out_dir_refused(env):
    channels, manifest, out = env
    with pytest.raises(em.ExportError):
        em.export(channels, manifest, out / "absent", rows_reader([]))


def test_atom_strips_xml_illegal_chars(env):
    run_export(env, rows_reader([ev(CUR_SEC, "bell\x07 and esc\x1b[31m red￾")]))
    entry = ET.parse(env[2] / "feed.atom").getroot().find(f"{ATOM}entry")
    assert entry.findtext(f"{ATOM}title") == "bell and esc[31m red"


def test_reserved_channel_name_refused(env):
    path, _, out = env
    path.write_text(json.dumps({"feed": FEED_ID, "critical": CRIT_ID,
                                "manifest": "0aaaaaaa-1111-4222-8333-444444444444"}))
    with pytest.raises(em.ExportError):
        run_export(env, rows_reader([]))
    assert list(out.iterdir()) == []


def test_retract_needs_marked_reply(env):
    a = ev(BOT_SEC, "alpha", 1793865600)
    b = ev(BOT_SEC, "beta", 1793865610)
    c = ev(BOT_SEC, "gamma", 1793865620)
    mention = ev(CUR_SEC, "retract", 1793865630, tags=[("e", a["id"])])  # unmarked: a mention
    marked = ev(CUR_SEC, "retract", 1793865640,
                tags=[("e", c["id"], "", "mention"), ("e", b["id"], "", "root")])
    run_export(env, rows_reader([a, b, c, mention, marked]))
    titles = {x.findtext(f"{ATOM}id"): x.findtext(f"{ATOM}title") for x in
              ET.parse(env[2] / "feed.atom").getroot().findall(f"{ATOM}entry")}
    assert titles == {f"urn:nostr:event:{a['id']}": "alpha",
                      f"urn:nostr:event:{b['id']}": "Retracted: beta",
                      f"urn:nostr:event:{c['id']}": "gamma"}


def test_atom_body_ignores_quoted_block(env):
    real = advisory_post("Real", "Human body.")
    quoted = "Example:\n````\n```aitools-alert\n{}\n```\n````\n"
    run_export(env, rows_reader([ev(CUR_SEC, real + "\n" + quoted)]))
    entry = ET.parse(env[2] / "feed.atom").getroot().find(f"{ATOM}entry")
    assert entry.findtext(f"{ATOM}title") == "Real"
    assert entry.findtext(f"{ATOM}content") == "Human body."


def test_future_dated_event_is_not_published(env):
    """ai-tools-alerts#gefy: an event dated ahead of the exporter's clock would be the
    newest signed event for every released reader and hide a frozen mirror from them."""
    now = 1793865900
    far = ev(CUR_SEC, "year ten thousand", schema.MAX_TIMESTAMP + 1)
    ahead = ev(BOT_SEC, "eleven minutes ahead", now + pull.MAX_AHEAD_S + 1)
    edge = ev(BOT_SEC, "ten minutes ahead", now + pull.MAX_AHEAD_S)
    ok = ev(CUR_SEC, "normal")
    result = run_export(env, rows_reader([far, ahead, edge, ok]))
    assert result["channels"]["feed"]["kept"] == 2 and result["channels"]["feed"]["future"] == 2
    assert "future=2" in em.summary_line(result)
    feed = json.loads((env[2] / "feed.json").read_text())["events"]
    assert [e["content"] for e in feed] == ["ten minutes ahead", "normal"]
    entries = ET.parse(env[2] / "feed.atom").getroot().findall(f"{ATOM}entry")
    assert sorted(x.findtext(f"{ATOM}title") for x in entries) == ["normal", "ten minutes ahead"]
    run_export(env, rows_reader([ahead]), now=now + 1)  # its date has come: published
    assert len(json.loads((env[2] / "feed.json").read_text())["events"]) == 1


@pytest.mark.parametrize("tags", [[], [("h", "11111111-2222-4333-8444-555555555555")],
                                  [("h", FEED_ID), ("h", CRIT_ID)], [("h",)]])
def test_event_not_bound_to_an_alert_channel_is_not_published(env, tags):
    """The reader drops an event without exactly one h tag naming an alert channel
    (pull._bound); the exporter publishes nothing the reader would drop."""
    odd = nostr.sign_event(CUR_SEC, {"created_at": 1793865600, "kind": 9, "tags": [list(t) for t in tags],
                                     "content": advisory_post("Unbound", "x")})
    result = run_export(env, rows_reader([odd, ev(CUR_SEC, "normal")]))
    assert result["channels"]["feed"]["unbound"] == 1 and result["channels"]["feed"]["kept"] == 1
    assert "Unbound" not in "".join(p.read_text() for p in env[2].iterdir())


def test_unit_execstart_runs_from_fresh_checkout(tmp_path):
    """The install layout the service assumes: a checkout at ~/ai-tools-alerts
    holding aitools_alerts/, mirror/, spec/, trust/, and ~/alerts-mirror.
    Runs the unit's own ExecStart (with %h = a fixture home) plus --rows-from."""
    import shlex
    import shutil
    home = tmp_path / "home"
    co = home / "ai-tools-alerts"
    for d in ("aitools_alerts", "mirror", "spec", "trust"):
        shutil.copytree(ROOT / d, co / d, ignore=shutil.ignore_patterns("__pycache__"))
    (home / "alerts-mirror").mkdir()
    unit = (ROOT / "mirror" / "aitools-alerts-mirror.service").read_text()
    line = next(x for x in unit.splitlines() if x.startswith("ExecStart="))
    argv = shlex.split(line[len("ExecStart="):].replace("%h", str(home)))
    assert argv[:2] == ["/usr/bin/python3", "-I"]
    rows = _write(tmp_path / "rows.json", {"feed": [], "critical": []})
    proc = subprocess.run([sys.executable] + argv[1:] + ["--rows-from", rows],
                          cwd=tmp_path, capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    # A release that ships a certificate the exporter can use (root-signed,
    # bound to the shipped manifest, not expired) serves it from the first run;
    # checkpoint.json waits for the poster's first put to the inbox. Past the
    # certificate's expiry the exporter rightly withholds it, and so does this.
    shipped = set()
    cert_path = ROOT / "trust" / "checkpoint-key.json"
    if cert_path.exists():
        import time
        from aitools_alerts import TRUST_ROOT_PUBKEY, checkpoint as cpt, manifest as mf
        cert = cpt.load_cert(cert_path)
        shipped_m = mf.load(ROOT / "trust" / "manifest.json")
        assert cpt.verify_cert(cert, TRUST_ROOT_PUBKEY)
        if cpt.cert_problem(cert, shipped_m, time.time()) is None:
            shipped = {"checkpoint-key.json"}
    assert {p.name for p in (home / "alerts-mirror").iterdir()} == NAMES | shipped


def test_psql_rows_keep_unicode_line_separators(env, monkeypatch):
    """psql prints JSON with U+0085/U+2028/U+2029 unescaped (only "\\n" is a
    row boundary); a signed event containing them must survive."""
    odd = ev(CUR_SEC, "paste\u2028from a web page\u0085and\u2029more")
    plain = ev(CUR_SEC, "plain")

    class Done:
        returncode = 0
        stdout = "\n".join(json.dumps(e, ensure_ascii=False) for e in (odd, plain)) + "\n"
    monkeypatch.setattr(em.subprocess, "run", lambda argv, **kw: Done())
    result = run_export(env, em.psql_reader(["fake-psql"]))
    assert result["channels"]["feed"] == {"kept": 2, "capped": 0}
    assert [e["id"] for e in json.loads((env[2] / "feed.json").read_text())["events"]] == [odd["id"], plain["id"]]


def test_deeply_nested_row_is_malformed_not_a_crash(env, monkeypatch):
    class Done:
        returncode = 0
        stdout = "[" * 200000 + "]" * 200000 + "\n" + json.dumps(ev(CUR_SEC, "ok")) + "\n"
    monkeypatch.setattr(em.subprocess, "run", lambda argv, **kw: Done())
    result = run_export(env, em.psql_reader(["fake-psql"]))
    assert result["channels"]["feed"]["kept"] == 1 and result["channels"]["feed"]["malformed"] == 1


def test_retraction_is_published_as_a_withdrawal(env):
    """Two generations: readers keep entries they already fetched, so the
    retracted root must reappear as a withdrawal under the same id, and the
    feed's updated time must move forward."""
    root = ev(BOT_SEC, "Upgrade now", 1793865600)
    later = ev(BOT_SEC, "Unrelated", 1793865700)
    run_export(env, rows_reader([root, later]))
    first = ET.parse(env[2] / "feed.atom").getroot()
    retract = ev(CUR_SEC, "retract\nwrong advice", 1793865800, tags=[("e", root["id"], "", "root")])
    run_export(env, rows_reader([root, later, retract]))
    second = ET.parse(env[2] / "feed.atom").getroot()
    assert second.findtext(f"{ATOM}updated") > first.findtext(f"{ATOM}updated")
    top = second.find(f"{ATOM}entry")
    assert top.findtext(f"{ATOM}id") == f"urn:nostr:event:{root['id']}"
    assert top.findtext(f"{ATOM}title") == "Retracted: Upgrade now"
    assert "Upgrade now" not in top.findtext(f"{ATOM}content")


@pytest.mark.parametrize("delta", [0, -300])
def test_withdrawal_updated_advances_past_root(env, delta):
    """A retraction stamped at or before its root (a fast poster clock) still
    moves the entry's updated past the time readers already have."""
    root = ev(BOT_SEC, "Upgrade now", 1793865600)
    run_export(env, rows_reader([root]))
    before = ET.parse(env[2] / "feed.atom").getroot().find(f"{ATOM}entry").findtext(f"{ATOM}updated")
    retract = ev(CUR_SEC, "retract", 1793865600 + delta, tags=[("e", root["id"], "", "root")])
    run_export(env, rows_reader([root, retract]))
    entry = ET.parse(env[2] / "feed.atom").getroot().find(f"{ATOM}entry")
    assert entry.findtext(f"{ATOM}title") == "Retracted: Upgrade now"
    assert entry.findtext(f"{ATOM}updated") > before


@pytest.mark.parametrize("title", ["Example Tool: looks real", "y" * 300])
def test_atom_marks_a_synthetic_root(env, title):
    adv = schema.asdict(schema.parse_post(advisory_post("t", "CRITICAL: Example Tool: looks real")))
    adv.update(id="CVE-2099-0010", title=title)  # a root posted before readers marked it
    content = f"CRITICAL: Example Tool: looks real\n\n```{schema.INFO_STRING}\n{json.dumps(adv)}\n```\n"
    run_export(env, rows_reader([ev(CUR_SEC, content)]))
    entry = ET.parse(env[2] / "feed.atom").getroot().find(f"{ATOM}entry")
    assert entry.findtext(f"{ATOM}title").startswith("SYNTHETIC TEST: ")


# ---------------------------------------------------------------- launch readiness (hgs0)

# NIP-29 admin and group-metadata kinds the relay stores in a channel, signed
# by the relay-bot key with no e tag, content empty or JSON as the relay writes it.
ADMIN_KINDS = (9000, 9001, 9005, 9007, 39000, 39001, 39002, 40099)


def admin_rows(created_at=1793865000):
    return [ev(BOT_SEC, "" if k < 39000 else json.dumps({"name": "security-feed"}),
               created_at + i, tags=[("h", FEED_ID)], kind=k)
            for i, k in enumerate(ADMIN_KINDS)]


def test_admin_kinds_dropped_from_every_output(env):
    root = ev(CUR_SEC, advisory_post("Alpha", "Upgrade now."), 1793865600)
    result = run_export(env, rows_reader(admin_rows() + [root], admin_rows() + [root]))
    out = env[2]
    for name in ("feed.json", "critical.json"):
        evs = json.loads((out / name).read_text())["events"]
        assert [e["id"] for e in evs] == [root["id"]] and {e["kind"] for e in evs} == {9}
    entries = ET.parse(out / "feed.atom").getroot().findall(f"{ATOM}entry")
    assert [x.findtext(f"{ATOM}title") for x in entries] == ["Alpha"]
    assert "(untitled)" not in (out / "feed.atom").read_text()
    assert result["channels"]["feed"]["other_kind"] == len(ADMIN_KINDS)
    line = em.summary_line(result)
    assert "feed kept=1 malformed=0 bad_sig=0 other_kind=8 not_poster=0 capped=0" in line
    assert "index advisories=1" in line


def test_blank_root_is_not_an_atom_entry(env):
    run_export(env, rows_reader([ev(BOT_SEC, "  \n\t\n"), ev(BOT_SEC, "")]))
    assert ET.parse(env[2] / "feed.atom").getroot().findall(f"{ATOM}entry") == []


def _pull(out, tmp_path, monkeypatch):
    from aitools_alerts import pull
    from aitools_alerts.state import State
    home = tmp_path / ("home-" + out.name)
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_STATE_HOME", str(home / "state"))
    st = State.load()
    # The exporter publishes no checkpoint until ai-tools-alerts#nfm3: read its output
    # as the poster does, every verified event.
    res = pull.fetch(out.as_uri() + "/", st, root_pubkey=ROOT_PUB, now=1793866000, checkpoint=False)
    assert res.error is None, res.error
    return [(t.root_id, t.adv.title, t.adv.level, t.retracted) for t in pull.advisories(State.load(), checkpointed=False)]


def test_filtered_mirror_is_accepted_by_the_cli_reader(env, tmp_path, monkeypatch):
    channels, manifest, out = env
    root = ev(CUR_SEC, advisory_post("Alpha", "Upgrade now."), 1793865600)
    lower = ev(CUR_SEC, "level: notice", 1793865700, tags=[("e", root["id"], "", "root")])
    chat = [root, lower]
    run_export(env, rows_reader(admin_rows() + chat, admin_rows() + [root]))
    with_admin = _pull(out, tmp_path, monkeypatch)
    clean_out = tmp_path / "clean"
    clean_out.mkdir()
    em.export(channels, manifest, clean_out, rows_reader(chat, [root]), now=1793865900)
    assert with_admin == _pull(clean_out, tmp_path, monkeypatch)
    assert with_admin == [(root["id"], "Alpha", "notice", False)]


def _adv_post(title, adv_id="AITA-TEST-0101", level="high", url="https://example.com/advisory"):
    adv = schema.asdict(schema.parse_post(advisory_post(title, "x")))
    adv.update(id=adv_id, title=title, level=level,
               sources=[{"url": url, "published_at": None}])
    return f"{title}\n\n```{schema.INFO_STRING}\n{json.dumps(adv)}\n```\n"


def page(env):
    return (env[2] / "index.html").read_bytes().decode("utf-8")


def test_index_page_lists_advisories(env):
    a = ev(CUR_SEC, _adv_post("Alpha", "AITA-TEST-0001", "critical",
                               "https://github.com/anthropics/claude-code/security/advisories/GHSA-xxxx"), 1793865600)
    b = ev(BOT_SEC, _adv_post("Beta", "AITA-TEST-0002"), 1793952000)
    gone = ev(CUR_SEC, "retract\nwrong product", 1793952100, tags=[("e", b["id"], "", "root")])
    run_export(env, rows_reader(admin_rows() + [a, b, gone]), now=1793952200)  # after the next-day events
    text = page(env)
    assert text.startswith("<!DOCTYPE html>") and '<meta charset="utf-8">' in text
    assert "<script" not in text.lower() and not re.search(r"\son[a-z]+\s*=", text, re.I)
    assert text.count("<section") == 4
    assert [m for m in re.findall(r'<section id="([a-z]+)"', text)] == ["about", "advisories", "subscribe", "ja"]
    about = text.split('<section id="about">')[1].split("</section>")[0]
    assert about.count(". ") + about.count(".</p>") == 2  # two sentences
    items = re.findall(r"<li><span class=\"level level-([a-z]+)\">[a-z]+</span> ([^<]*)<br>", text)
    assert items == [("high", "Retracted: Beta"), ("critical", "Alpha")]
    assert '<time datetime="2026-11-06">' in text and '<time datetime="2026-11-05">' in text
    assert 'href="https://example.com/advisory">' in text and "(not a primary source)" in text
    assert 'href="https://github.com/anthropics/claude-code/security/advisories/GHSA-xxxx"' in text
    assert text.count("(not a primary source)") == 1
    assert (env[2] / "index.html").stat().st_mode & 0o777 == 0o644


def test_index_subscribe_block(env):
    channels, manifest, out = env
    em.export(channels, manifest, out, rows_reader([]), now=1793865900,
              mirror_url="https://mirror.example.invalid/alerts")
    sub = page(env).split('<section id="subscribe">')[1].split("</section>")[0]
    assert 'href="https://mirror.example.invalid/alerts/feed.atom"' in sub
    assert em.PIPX_LINE in sub and em.PIPX_LINE in (ROOT / "README.md").read_text()
    assert em.PIPX_LINE == f"pipx install git+{em.REPO_URL}@{em.RELEASE_COMMIT}"
    assert em.RELEASE_TAG in sub and em.RELEASE_COMMIT in sub
    assert "#security-feed" in sub and "#security-critical" in sub and "buzz.ai-tools.md" in sub
    assert f'href="{em.REPO_URL}"' in sub
    assert f'href="{em.VERIFY_URL}"' in sub and em.RELEASE_SIGNER_FP in sub
    assert em.VERIFY_URL == em.REPO_URL + "#verify-the-release"
    assert "No advisories yet." in page(env)


def test_release_signer_file_matches_mirror_and_readme():
    line = (ROOT / "trust" / "allowed_signers").read_bytes()
    assert line == (b"19930+Joi@users.noreply.github.com ssh-ed25519 "
                    b"AAAAC3NzaC1lZDI1NTE5AAAAIL3Wufipxot75mXmXHbCsK0PYDG9McQzlxx0NKSq2fZ5\n")
    digest = hashlib.sha256(base64.b64decode(line.split()[2])).digest()
    assert em.RELEASE_SIGNER_FP == "SHA256:" + base64.b64encode(digest).decode().rstrip("=")
    readme = (ROOT / "README.md").read_text()
    assert "### Verify the release" in readme and em.RELEASE_SIGNER_FP in readme
    tag = em.RELEASE_TAG  # the README verifies the pinned release, then checks out its commit
    assert f"git -c gpg.ssh.allowedSignersFile=trust/allowed_signers tag -v {tag}" in readme
    assert f"git rev-parse '{tag}^{{commit}}'" in readme
    assert f"git checkout --detach {em.RELEASE_COMMIT}" in readme


def test_index_escapes_post_text(env):
    hostile = '<script>alert(1)</script> & "q" <img src=x onerror=alert(2)>'
    run_export(env, rows_reader([ev(CUR_SEC, _adv_post(hostile))]))
    text = page(env)
    assert "<script" not in text and "<img" not in text
    assert "&lt;script&gt;alert(1)&lt;/script&gt; &amp; &quot;q&quot;" in text


def test_index_skips_synthetic_and_untrusted(env):
    synth = ev(BOT_SEC, _adv_post("Probe", "CVE-2099-0001"), 1793865600)
    stranger = ev(STRANGER_SEC, _adv_post("Spoofed"), 1793865610)
    real = ev(BOT_SEC, _adv_post("Real one", "AITA-TEST-0003"), 1793865620)
    result = run_export(env, rows_reader([synth, stranger, real]))
    text = page(env)
    assert "Real one" in text and "Probe" not in text and "Spoofed" not in text
    assert result["index_advisories"] == 1


def test_index_caps_the_list(env):
    roots = [ev(BOT_SEC, _adv_post(f"Item {i:02d}", f"AITA-TEST-{1000 + i}"), 1793865600 + i)
             for i in range(em.INDEX_LIMIT + 5)]
    run_export(env, rows_reader(roots))
    titles = re.findall(r"</span> (Item \d\d)<br>", page(env))
    assert len(titles) == em.INDEX_LIMIT and titles[0] == f"Item {em.INDEX_LIMIT + 4:02d}"


def test_index_reads_both_channels_as_the_cli_does(env):
    root = ev(BOT_SEC, _adv_post("Cross", "AITA-TEST-0004", "critical"), 1793865600)
    gone = ev(CUR_SEC, "retract", 1793865700, tags=[("e", root["id"], "", "root")])
    run_export(env, rows_reader([root], [gone]))  # the retraction is only in critical.json
    assert "Retracted: Cross" in page(env)


def test_index_honours_manifest_retracted_and_curator_level(env, monkeypatch):
    channels, manifest, out = env
    doc = json.loads(manifest.read_text())
    content = json.loads(doc["content"])
    content["retracted"] = ["AITA-TEST-0005"]
    man = nostr.sign_event(ROOT_SEC, {"created_at": doc["created_at"], "kind": doc["kind"],
                                      "tags": doc["tags"], "content": json.dumps(content)})
    manifest.write_text(json.dumps(man))
    listed = ev(BOT_SEC, _adv_post("Listed", "AITA-TEST-0005"), 1793865600)
    lowered = ev(BOT_SEC, _adv_post("Lowered", "AITA-TEST-0006", "critical"), 1793865610)
    lower = ev(CUR_SEC, "level: notice", 1793865620, tags=[("e", lowered["id"], "", "root")])
    run_export(env, rows_reader([listed, lowered, lower]))
    text = page(env)
    assert "Retracted: Listed" in text
    assert '<span class="level level-notice">notice</span> Lowered' in text


def test_index_shows_a_curator_s_hold_on_a_bot_thread_until_it_lapses(env):
    """ai-tools-alerts#c1g2: a curator's lowering or retraction of a relay-bot thread holds 14 days."""
    from aitools_alerts import pull
    lowered = ev(BOT_SEC, _adv_post("Lowered", "AITA-TEST-0006", "critical"), 1793865610)
    gone = ev(BOT_SEC, _adv_post("Gone", "AITA-TEST-0007", "critical"), 1793865611)
    replies = [ev(CUR_SEC, "level: notice", 1793865620, tags=[("e", lowered["id"], "", "root")]),
               ev(CUR_SEC, "retract", 1793865620, tags=[("e", gone["id"], "", "root")])]
    run_export(env, rows_reader([lowered, gone, *replies]), now=1793865620 + pull.CURATOR_HOLD_S)
    text = page(env)
    assert '<span class="level level-notice">notice</span> Lowered' in text and "Retracted: Gone" in text
    run_export(env, rows_reader([lowered, gone, *replies]), now=1793865621 + pull.CURATOR_HOLD_S)
    text = page(env)
    assert '<span class="level level-critical">critical</span> Lowered' in text
    assert '<span class="level level-critical">critical</span> Gone' in text and "Retracted" not in text


def test_index_drops_threads_the_cli_ages_out(env):
    old = ev(BOT_SEC, _adv_post("Ancient", "AITA-TEST-0007"), 1793865900 - pull_retention() - 1)
    fresh = ev(BOT_SEC, _adv_post("Fresh", "AITA-TEST-0008"), 1793865800)
    result = run_export(env, rows_reader([old, fresh]))
    assert "Ancient" not in page(env) and "Fresh" in page(env)
    assert result["index_advisories"] == 1


def pull_retention():
    from aitools_alerts import pull
    return pull.RETENTION_S


def test_index_skips_far_future_advisory(env):
    future = ev(BOT_SEC, _adv_post("Future", "AITA-TEST-0009"), schema.MAX_TIMESTAMP + 1)
    now_one = ev(BOT_SEC, _adv_post("Now", "AITA-TEST-0010"), 1793865600)
    run_export(env, rows_reader([future, now_one]))
    assert "Future" not in page(env) and "Now" in page(env)


@pytest.mark.parametrize("url", ["javascript:alert(1)//", "http://example.com/alerts/",
                                 "https:///alerts/", 'https://example.com/"onmouseover=x',
                                 "https://evil.example\\@buzz.ai-tools.md/alerts/",
                                 "https://buzz.ai-tools.md/al\nerts/"])
def test_mirror_url_must_be_https(env, url):
    channels, manifest, out = env
    with pytest.raises(em.ExportError):
        em.export(channels, manifest, out, rows_reader([]), now=1793865900, mirror_url=url)
    assert list(out.iterdir()) == []


def test_index_source_href_attribute_is_escaped(env):
    from html.parser import HTMLParser
    url = "https://example.com/a?b=\"x'&c=<d>"  # the schema accepts this as an https URL
    run_export(env, rows_reader([ev(BOT_SEC, _adv_post("Quoted", url=url))]))
    hrefs, attrs = [], []

    class P(HTMLParser):
        def handle_starttag(self, tag, a):
            attrs.extend(k for k, _ in a)
            if tag == "a":
                hrefs.extend(v for k, v in a if k == "href")
    P().feed(page(env))
    assert url in hrefs
    assert not any(k.startswith("on") for k in attrs)



def test_only_current_manifest_posters_reach_the_mirror(env):
    """Directive c:yjb4ze: the relay is members-only and the mirror public, so a
    member's reply, and a revoked poster's root, never reach any output."""
    REVOKED_SEC, _ = nostr.keygen()  # signed posts once, no longer in the manifest
    root = ev(CUR_SEC, advisory_post("Kept", "Upgrade now."), 1793865600)
    member = ev(STRANGER_SEC, "I am affected too, my token is in ~/.env", 1793865610,
                tags=[("e", root["id"], "", "root")])
    revoked = ev(REVOKED_SEC, _adv_post("Revoked test", "AITA-TEST-0011"), 1793865620)
    result = run_export(env, rows_reader([root, member, revoked], [root, revoked]))
    out = env[2]
    for name in ("feed.json", "critical.json"):
        assert [e["id"] for e in json.loads((out / name).read_text())["events"]] == [root["id"]]
    every = "".join((out / n).read_text() for n in ("feed.json", "critical.json", "feed.atom", "index.html"))
    assert "my token" not in every and "Revoked test" not in every
    assert result["channels"]["feed"]["not_poster"] == 2
    assert result["channels"]["critical"]["not_poster"] == 1


def test_atom_subtitle_points_agents_at_the_cli(env):
    run_export(env, rows_reader([]))
    sub = ET.parse(env[2] / "feed.atom").getroot().findtext(f"{ATOM}subtitle")
    assert "humans and feed readers" in sub and "CLI" in sub and "verifies" in sub


def test_index_says_channels_are_for_members(env):
    run_export(env, rows_reader([]))
    sub = page(env).split('<section id="subscribe">')[1].split("</section>")[0]
    assert "for ai-tools community members" in sub and "auth token" in sub
    assert "No account is needed" in sub and "feed.json" in sub
    assert "join" not in sub.lower()
    assert sub.count("<ul>") == sub.count("</ul>") == 1


def test_index_marks_expired(env):
    post = _adv_post("Old news", "AITA-TEST-0012")
    adv = json.loads(post.split("```" + schema.INFO_STRING + "\n")[1].split("\n```")[0])
    adv["expires_at"] = 1793865700  # before the export's now (1793865900)
    content = f"Old news\n\n```{schema.INFO_STRING}\n{json.dumps(adv)}\n```\n"
    run_export(env, rows_reader([ev(CUR_SEC, content, 1793865600)]))
    assert "Expired: Old news" in page(env)
    # a relay-bot block's expiry is not read (ai-tools-alerts#r0ra): readers compute it from the claim
    run_export(env, rows_reader([ev(BOT_SEC, content, 1793865600)]))
    assert "Old news" in page(env) and "Expired: " not in page(env)


def test_index_and_cli_agree_on_a_far_future_retraction(env, tmp_path, monkeypatch):
    """A retraction dated past 9999-12-31 is future-dated: not published, so neither
    the page nor a reader of this mirror applies it (ai-tools-alerts#gefy)."""
    root = ev(BOT_SEC, _adv_post("Withdrawn", "AITA-TEST-0013"), 1793865600)
    gone = ev(CUR_SEC, "retract", schema.MAX_TIMESTAMP + 1, tags=[("e", root["id"], "", "root")])
    result = run_export(env, rows_reader([root, gone]))
    assert result["channels"]["feed"]["future"] == 1
    assert "Retracted: Withdrawn" not in page(env) and "Withdrawn" in page(env)
    assert _pull(env[2], tmp_path, monkeypatch) == [(root["id"], "Withdrawn", "high", False)]



def test_channel_files_keep_the_newest_events_under_the_caps(env, monkeypatch):
    """Directive c:bv22zx: newest N events, then newest-first under a byte cap,
    counted; the CLI limits are never reached."""
    monkeypatch.setattr(em, "MAX_CHANNEL_EVENTS", 5)
    rows = [ev(BOT_SEC, f"post {i:02d}", 1793865000 + i) for i in range(8)]
    result = run_export(env, rows_reader(list(reversed(rows)), rows[:2]))
    feed = json.loads((env[2] / "feed.json").read_text())["events"]
    # The newest five by created_at, whatever the row order; the row order is kept.
    assert [e["content"] for e in feed] == [f"post {i:02d}" for i in range(7, 2, -1)]
    # posts 00 and 01 are also in critical.json: their threads go from both files.
    assert result["channels"]["feed"]["capped"] == 3 and result["channels"]["critical"]["capped"] == 2
    assert "capped=3" in em.summary_line(result)

    monkeypatch.setattr(em, "MAX_CHANNEL_EVENTS", 2000)
    big = [ev(BOT_SEC, "x" * 3000 + f" {i:03d}", 1793865000 + i) for i in range(40)]
    one = len(json.dumps(big[0], separators=(",", ":"))) + 1
    limit = len(em.channel_doc("feed", [], "2026-11-05T08:05:00Z")) + 10 * one
    monkeypatch.setattr(em, "MAX_CHANNEL_BYTES", limit)
    result = run_export(env, rows_reader(big))
    data = (env[2] / "feed.json").read_bytes()
    assert len(data) <= limit
    kept = json.loads(data)["events"]
    assert [e["id"] for e in kept] == [e["id"] for e in big[-10:]]
    assert result["channels"]["feed"]["capped"] == 30


def test_caps_sit_inside_the_cli_limits():
    from aitools_alerts import pull
    assert em.MAX_CHANNEL_EVENTS <= pull.MAX_EVENTS // 2
    assert em.MAX_CHANNEL_BYTES <= pull.MAX_FETCH_BYTES // 2



def test_cap_keeps_threads_whole_across_channels(env, monkeypatch):
    """Fresheyes on the cap: a root kept in critical.json must keep its
    retraction from feed.json, however many later feed events there are."""
    monkeypatch.setattr(em, "MAX_CHANNEL_EVENTS", 3)
    root = ev(BOT_SEC, _adv_post("Withdrawn", "AITA-TEST-0014", "critical"), 1793865000)
    gone = ev(CUR_SEC, "retract", 1793865010, tags=[("e", root["id"], "", "root")])
    later = [ev(BOT_SEC, f"later {i}", 1793865100 + i) for i in range(3)]
    run_export(env, rows_reader([root, gone] + later, [root]))
    feed = [e["id"] for e in json.loads((env[2] / "feed.json").read_text())["events"]]
    crit = [e["id"] for e in json.loads((env[2] / "critical.json").read_text())["events"]]
    # The thread does not fit: its root goes from both files, its curator
    # retraction stays (cached roots must still be withdrawn).
    assert root["id"] not in feed and crit == []
    assert "Withdrawn" not in page(env)

    monkeypatch.setattr(em, "MAX_CHANNEL_EVENTS", 5)
    run_export(env, rows_reader([root, gone] + later, [root]))
    feed = [e["id"] for e in json.loads((env[2] / "feed.json").read_text())["events"]]
    assert gone["id"] in feed and root["id"] in feed
    assert "Retracted: Withdrawn" in page(env)


def test_cap_skips_an_oversized_event_and_keeps_older_ones(env, monkeypatch):
    small = ev(BOT_SEC, _adv_post("Small", "AITA-TEST-0015"), 1793865000)
    huge = ev(BOT_SEC, "x" * 20000, 1793865100)
    limit = len(em.channel_doc("feed", [], "2026-11-05T08:05:00Z")) + 5000
    monkeypatch.setattr(em, "MAX_CHANNEL_BYTES", limit)
    result = run_export(env, rows_reader([small, huge]))
    assert [e["id"] for e in json.loads((env[2] / "feed.json").read_text())["events"]] == [small["id"]]
    assert result["channels"]["feed"]["capped"] == 1
    assert "Small" in page(env)



def test_retraction_reaches_a_cli_that_cached_an_outgrown_thread(env, tmp_path, monkeypatch):
    """Delta review of the cap: two exports, two pulls into one client state.
    The thread outgrows the cap only when the retraction arrives; the cached
    root must still end retracted."""
    from aitools_alerts import pull
    from aitools_alerts.state import State
    home = tmp_path / "client"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    root = ev(BOT_SEC, _adv_post("Outgrown", "AITA-TEST-0016", "critical"), 1793865000)
    talk = [ev(BOT_SEC, f"note {i}", 1793865010 + i, tags=[("e", root["id"], "", "root")]) for i in range(2)]
    monkeypatch.setattr(em, "MAX_CHANNEL_EVENTS", 3)
    run_export(env, rows_reader([root] + talk, [root]))
    assert pull.fetch(env[2].as_uri() + "/", State.load(), root_pubkey=ROOT_PUB, now=1793866000, checkpoint=False).error is None
    gone = ev(CUR_SEC, "retract", 1793865100, tags=[("e", root["id"], "", "root")])
    result = run_export(env, rows_reader([root] + talk + [gone], [root]))
    feed = [e["id"] for e in json.loads((env[2] / "feed.json").read_text())["events"]]
    assert feed == [gone["id"]] and result["channels"]["feed"]["capped"] == 3
    assert pull.fetch(env[2].as_uri() + "/", State.load(), root_pubkey=ROOT_PUB, now=1793866000, checkpoint=False).error is None
    [t] = pull.advisories(State.load(), checkpointed=False)
    assert t.root_id == root["id"] and t.retracted

    # The same under the byte cap.
    big = ev(CUR_SEC, "retract\n" + "y" * 50, 1793865200, tags=[("e", root["id"], "", "root")])
    monkeypatch.setattr(em, "MAX_CHANNEL_EVENTS", 2000)
    limit = len(em.channel_doc("feed", [], "2026-11-05T08:05:00Z")) + em._event_size(big) + 10
    monkeypatch.setattr(em, "MAX_CHANNEL_BYTES", limit)
    run_export(env, rows_reader([root] + talk + [big], [root]))
    assert [e["id"] for e in json.loads((env[2] / "feed.json").read_text())["events"]] == [big["id"]]




# ---------------------------------------------------------------- Japanese feed

def _ja(target, text, at, sec=BOT_SEC, of=None):
    head = "lang: ja\n" + (f"of: {of}\n" if of else "")
    return ev(sec, head + "\n" + text, at, tags=[("e", target["id"], "", "root")])


def test_ja_atom_translated_untranslated_and_retracted(env, tmp_path):
    a = ev(BOT_SEC, advisory_post("Alpha", "English body."), 1793865600)
    b = ev(BOT_SEC, advisory_post("Beta", "Beta body."), 1793865610)
    d = ev(BOT_SEC, advisory_post("Delta", "Delta body."), 1793865620)
    lang = [_ja(a, "アルファ\n日本語の本文", 1793865700),
            _ja(b, "ブロック付き\n\n```aitools-alert\n{}\n```", 1793865710),  # ignored entirely
            _ja(d, "デルタ", 1793865715),
            ev(CUR_SEC, "retract\nwrong", 1793865720, tags=[("e", d["id"], "", "root")])]
    run_export(env, rows_reader([a, b, d, *lang]))
    feed = ET.parse(env[2] / "feed.ja.atom").getroot()
    assert feed.get("{http://www.w3.org/XML/1998/namespace}lang") == "ja"
    assert feed.findtext(f"{ATOM}title") == "ai-tools セキュリティアラート"
    assert feed.findtext(f"{ATOM}id").endswith("/feed.ja.atom")
    entries = {x.findtext(f"{ATOM}id"): x for x in feed.findall(f"{ATOM}entry")}
    en_ids = [x.findtext(f"{ATOM}id") for x in ET.parse(env[2] / "feed.atom").getroot().findall(f"{ATOM}entry")]
    assert list(entries) == [i + ":ja" for i in en_ids]  # same entries, same order
    ea, eb, ed = (entries[f"urn:nostr:event:{x['id']}:ja"] for x in (a, b, d))
    assert (ea.findtext(f"{ATOM}title"), ea.findtext(f"{ATOM}content")) == ("アルファ", "アルファ\n日本語の本文")
    assert ea.findtext(f"{ATOM}updated") == "2026-11-05T08:01:40Z"  # the translation's time
    assert (eb.findtext(f"{ATOM}title"), eb.findtext(f"{ATOM}content")) == ("Beta", "Beta body.")
    assert ed.findtext(f"{ATOM}title") == "撤回: デルタ" and ed.findtext(f"{ATOM}content") == "retract\nwrong"
    assert ed.findtext(f"{ATOM}updated") == "2026-11-05T08:02:01Z"  # past the thread's newest reply
    assert feed.findtext(f"{ATOM}updated") == "2026-11-05T08:02:01Z"
    # feed.atom is the same bytes with or without the lang replies.
    out2 = tmp_path / "out2"
    out2.mkdir()
    em.export(env[0], env[1], out2, rows_reader([a, b, d, lang[-1]]), now=1793865900)
    assert (env[2] / "feed.atom").read_bytes() == (out2 / "feed.atom").read_bytes()


def test_ja_atom_translation_rules_match_the_cli(env):
    a = ev(BOT_SEC, advisory_post("Alpha", "x"), 1793865600)
    c = ev(CUR_SEC, advisory_post("Curated", "x"), 1793865610)
    other = ev(BOT_SEC, advisory_post("Other", "x"), 1793865620)
    rows = [a, c, other,
            _ja(c, "ボットの訳", 1793865700),  # a bot translation counts on a curator thread (bq8v)
            ev(BOT_SEC, "lang: ja\n\n言及", 1793865710, tags=[("e", a["id"])]),  # unmarked: a mention
            _ja(other, "別スレッド", 1793865720, of=a["id"]),  # names another thread's root
            ev(BOT_SEC, "lang: ja\n\n同時刻B", 1793865730, tags=[("e", a["id"], "", "root")]),
            ev(BOT_SEC, "lang: ja\n\n同時刻A", 1793865730, tags=[("e", a["id"], "", "root")])]
    run_export(env, rows_reader(rows))
    first = {x.findtext(f"{ATOM}id"): x.findtext(f"{ATOM}title") for x in
                   ET.parse(env[2] / "feed.ja.atom").getroot().findall(f"{ATOM}entry")}
    winner = max(rows[-2:], key=lambda e: e["id"])["content"].split("\n")[-1]
    assert first == {f"urn:nostr:event:{a['id']}:ja": winner, f"urn:nostr:event:{c['id']}:ja": "ボットの訳",
                   f"urn:nostr:event:{other['id']}:ja": "Other"}
    run_export(env, rows_reader(rows[:-2] + rows[-1:] + rows[-2:-1]))  # tie order does not matter
    assert {x.findtext(f"{ATOM}id"): x.findtext(f"{ATOM}title") for x in
            ET.parse(env[2] / "feed.ja.atom").getroot().findall(f"{ATOM}entry")} == first


def test_index_has_a_japanese_section(env):
    channels, manifest, out = env
    em.export(channels, manifest, out, rows_reader([]), now=1793865900,
              mirror_url="https://mirror.example.invalid/alerts")
    ja = page(env).split('<section id="ja" lang="ja">')[1].split("</section>")[0]
    assert "<h2>日本語</h2>" in ja and 'href="https://mirror.example.invalid/alerts/feed.ja.atom"' in ja
    assert em.PIPX_LINE in ja and 'lang = "ja"' in ja and "#security-feed" in ja
    assert f'href="{em.VERIFY_URL}"' in ja and em.RELEASE_SIGNER_FP in ja


def test_ja_atom_updated_moves_forward_when_a_change_drops_a_translation(env):
    a = ev(BOT_SEC, advisory_post("Alpha", "x"), 1793865600)
    rows = [a, _ja(a, "アルファ", 1793865700)]
    run_export(env, rows_reader(rows))
    feed = ET.parse(env[2] / "feed.ja.atom").getroot()
    assert feed.find(f"{ATOM}entry").findtext(f"{ATOM}updated") == "2026-11-05T08:01:40Z"
    run_export(env, rows_reader(rows + [ev(CUR_SEC, "level: notice", 1793865800,
                                           tags=[("e", a["id"], "", "root")])]))
    entry = ET.parse(env[2] / "feed.ja.atom").getroot().find(f"{ATOM}entry")
    assert entry.findtext(f"{ATOM}title") == "Alpha"  # the translation was of the old version
    assert entry.findtext(f"{ATOM}updated") == "2026-11-05T08:03:20Z"


def test_ja_atom_translates_a_plain_digest_root(env):
    digest = ev(BOT_SEC, "Daily digest\nTwo advisories today.", 1793865600)
    curated = ev(CUR_SEC, "Curator note\ntext", 1793865610)
    run_export(env, rows_reader([digest, curated, _ja(digest, "今日のまとめ\n本日は二件", 1793865700),
                                 _ja(curated, "ボット", 1793865710)]))
    titles = {x.findtext(f"{ATOM}id"): (x.findtext(f"{ATOM}title"), x.findtext(f"{ATOM}content"))
              for x in ET.parse(env[2] / "feed.ja.atom").getroot().findall(f"{ATOM}entry")}
    assert titles[f"urn:nostr:event:{digest['id']}:ja"] == ("今日のまとめ", "今日のまとめ\n本日は二件")
    assert titles[f"urn:nostr:event:{curated['id']}:ja"][0] == "Curator note"


def test_ja_atom_survives_a_retraction_at_the_last_timestamp(env):
    a = ev(BOT_SEC, advisory_post("Alpha", "x"), 1793865600)
    run_export(env, rows_reader([a, ev(CUR_SEC, "retract", schema.MAX_TIMESTAMP,
                                       tags=[("e", a["id"], "", "root")])]),
               now=schema.MAX_TIMESTAMP)  # a clock that admits the retraction
    entry = ET.parse(env[2] / "feed.ja.atom").getroot().find(f"{ATOM}entry")
    assert entry.findtext(f"{ATOM}title") == "撤回: Alpha"


def test_exporter_clock_set_back_keeps_a_published_retraction(env):
    """The date bound is an admission check: a retraction already published stays
    published when the exporter's clock is set back behind it."""
    now = 1793865900
    root = ev(BOT_SEC, _adv_post("Withdrawn", "AITA-TEST-0020"), now - 7200)
    gone = ev(CUR_SEC, "retract", now, tags=[("e", root["id"], "", "root")])
    run_export(env, rows_reader([root, gone]), now=now)
    assert "Retracted: Withdrawn" in page(env)
    result = run_export(env, rows_reader([root, gone]), now=now - 3600)
    assert result["channels"]["feed"]["future"] == 0
    assert [e["id"] for e in json.loads((env[2] / "feed.json").read_text())["events"]] == [root["id"], gone["id"]]
    assert "Retracted: Withdrawn" in page(env)
    fresh = ev(BOT_SEC, "never published, dated ahead", now)  # still refused at admission
    result = run_export(env, rows_reader([root, gone, fresh]), now=now - 3600)
    assert result["channels"]["feed"]["future"] == 1


def test_future_event_published_by_an_older_exporter_is_withdrawn(env):
    """The output directory of the v0.1.4 exporter, which had no date bound, may hold
    an event dated years ahead: being in the old file is no proof it was admitted."""
    now = 1793865900
    far = ev(BOT_SEC, "ten years on", now + 3650 * 86400)
    ok = ev(CUR_SEC, "normal", now - 60)
    (env[2] / "feed.json").write_bytes(em.channel_doc("feed", [ok, far], em._iso(now - 300)))
    result = run_export(env, rows_reader([ok, far]), now=now)
    assert result["channels"]["feed"]["future"] == 1
    assert [e["id"] for e in json.loads((env[2] / "feed.json").read_text())["events"]] == [ok["id"]]


# ------------------------------------------- the certificate and the checkpoint (ai-tools-alerts#nfm3)

from aitools_alerts import checkpoint as cpt  # noqa: E402
from aitools_alerts import manifest as manifest_mod  # noqa: E402

CK_SEC, CK_PUB = nostr.keygen()
NOW = 1793865900


@pytest.fixture
def trust(env, tmp_path):
    """env plus a certificate for CK_PUB under the env manifest, and an inbox."""
    channels, manifest, out = env
    man = manifest_mod.load(manifest)
    cert = tmp_path / "checkpoint-key.json"
    cert.write_text(json.dumps(cpt.build_cert(ROOT_SEC, man, CK_PUB, 1793865600, 1793865600 + 120 * 86400)))
    inbox = tmp_path / "inbox"
    inbox.mkdir()

    class T:
        pass
    t = T()
    t.env, t.man, t.cert, t.inbox, t.out = env, man, cert, inbox, out

    def put(ids, seq, now=NOW - 60, sec=CK_SEC, man=None):
        ev = cpt.build_checkpoint(sec, man or t.man, seq, ids, now)
        (inbox / "checkpoint.json").write_text(json.dumps(ev))
        return ev

    def run(rows, critical=(), now=NOW, **kw):
        return em.export(channels, manifest, out, rows_reader(rows, critical), now=now,
                         checkpoint_key=kw.pop("checkpoint_key", cert), inbox=kw.pop("inbox", inbox), **kw)

    def served():
        p = out / "checkpoint.json"
        return cpt.load_checkpoint(p) if p.exists() else None
    t.put, t.run, t.served = put, run, served
    return t


def test_exporter_publishes_certificate_and_checkpoint_a_member_pull_accepts(trust, tmp_path, monkeypatch):
    a = ev(BOT_SEC, _adv_post("Alpha", "AITA-TEST-0001", "critical"), 1793865600)
    gone = ev(CUR_SEC, "retract", 1793865700, tags=[("e", a["id"], "", "root")])
    cp_ev = trust.put([a["id"], gone["id"]], seq=7)
    result = trust.run([a, gone])
    assert result["checkpoint"] == "published seq 7" and "checkpoint=published seq 7" in em.summary_line(result)
    assert json.loads((trust.out / "checkpoint.json").read_text()) == cp_ev
    assert cpt.verify_cert(cpt.load_cert(trust.out / "checkpoint-key.json"), ROOT_PUB)
    from aitools_alerts.state import State
    home = tmp_path / "member"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    st = State.load()
    res = pull.fetch(trust.out.as_uri() + "/", st, root_pubkey=ROOT_PUB, now=NOW + 60)  # the member's, checked pull
    assert res.error is None and pull.unverified(State.load(), NOW + 60) is None
    assert [(t.adv.title, t.retracted) for t in pull.advisories(State.load())] == [("Alpha", True)]


def test_checkpoint_is_written_after_the_event_files(trust, monkeypatch):
    a = ev(BOT_SEC, "one", 1793865600)
    trust.put([a["id"]], seq=1)
    order = []
    real = em.write_atomic
    monkeypatch.setattr(em, "write_atomic", lambda out, name, data: (order.append(name), real(out, name, data))[1])
    trust.run([a])
    assert order.index("manifest.json") < order.index("checkpoint-key.json") < order.index("feed.json") \
        < order.index("checkpoint.json") and order.index("critical.json") < order.index("checkpoint.json")


def test_candidate_is_held_back_until_its_events_are_exported(trust):
    a = ev(BOT_SEC, "one", 1793865600)
    b = ev(BOT_SEC, "two, just sent: the relay has not stored it yet", 1793865700)
    trust.put([a["id"]], seq=1)
    assert trust.run([a])["checkpoint"] == "published seq 1"
    trust.put([a["id"], b["id"]], seq=2)
    result = trust.run([a])
    assert result["checkpoint"] == "kept seq 1 (candidate lists 1 events not exported)" and trust.served().seq == 1
    assert trust.run([a, b])["checkpoint"] == "published seq 2" and trust.served().seq == 2
    assert trust.run([a, b])["checkpoint"] == "kept seq 2 (no newer candidate)"


@pytest.mark.parametrize("case, note", [
    ("another key", "refused (candidate not signed by the certified key)"),
    ("the bot key", "refused (candidate not signed by the certified key)"),
    ("another manifest", "refused (candidate: other manifest)"),
    ("dated ahead", "refused (candidate: dated ahead)"),
    ("older than published", "refused (candidate: older checkpoint)"),
    ("same number, other content", "refused (candidate: conflicting checkpoint)"),
    ("malformed", "refused (candidate malformed)"),
])
def test_exporter_refuses_a_bad_candidate_and_keeps_serving_the_published_one(trust, case, note):
    a = ev(BOT_SEC, "one", 1793865600)
    b = ev(BOT_SEC, "two", 1793865610)
    trust.put([a["id"]], seq=5)
    assert trust.run([a, b])["checkpoint"] == "published seq 5"
    before = (trust.out / "checkpoint.json").read_bytes()
    if case == "another key":
        trust.put([a["id"], b["id"]], seq=6, sec=nostr.keygen()[0])
    elif case == "the bot key":
        trust.put([a["id"], b["id"]], seq=6, sec=BOT_SEC)
    elif case == "another manifest":
        other = nostr.sign_event(ROOT_SEC, {"created_at": 1793865601, "kind": 30078, "tags": [["d", "aitools-alerts-manifest"]],
                                            "content": json.dumps({"version": 2, "issued_at": "2026-11-05T08:00:01Z", "posters": [
                                                {"pubkey": CUR_PUB, "role": "curator", "name": "Curator"}]})})
        trust.put([a["id"]], seq=6, man=manifest_mod.load(json.dumps(other).encode()))
    elif case == "dated ahead":
        trust.put([a["id"], b["id"]], seq=6, now=NOW + pull.MAX_AHEAD_S + 1)
    elif case == "older than published":
        trust.put([a["id"]], seq=4, now=NOW - 30)
    elif case == "same number, other content":
        trust.put([a["id"], b["id"]], seq=5)
    else:
        (trust.inbox / "checkpoint.json").write_text("{")
    result = trust.run([a, b])
    assert result["checkpoint"] == note and (trust.out / "checkpoint.json").read_bytes() == before
    assert len(json.loads((trust.out / "feed.json").read_text())["events"]) == 2  # the export itself goes on


@pytest.mark.parametrize("case, note", [
    ("by a stranger", "refused (certificate not signed by the trust root)"),
    ("expired", "refused (certificate: expired)"),
    ("another manifest", "refused (certificate: other manifest)"),
    ("unreadable", "refused (certificate unreadable)"),
])
def test_a_bad_certificate_is_not_published_and_the_export_goes_on(trust, case, note):
    a = ev(BOT_SEC, "one", 1793865600)
    trust.put([a["id"]], seq=1)
    if case == "by a stranger":
        trust.cert.write_text(json.dumps(cpt.build_cert(nostr.keygen()[0], trust.man, CK_PUB, 1793865600, 1793965600)))
    elif case == "expired":
        trust.cert.write_text(json.dumps(cpt.build_cert(ROOT_SEC, trust.man, CK_PUB, 1793765600, 1793765700)))
    elif case == "another manifest":
        other = replace_manifest_id(trust.man)
        trust.cert.write_text(json.dumps(cpt.build_cert(ROOT_SEC, other, CK_PUB, 1793865600, 1793965600)))
    else:
        trust.cert.write_text("{")
    result = trust.run([a])
    assert result["checkpoint"] == note
    assert not (trust.out / "checkpoint-key.json").exists() and not (trust.out / "checkpoint.json").exists()
    assert len(json.loads((trust.out / "feed.json").read_text())["events"]) == 1


def replace_manifest_id(man):
    from dataclasses import replace as dc_replace
    return dc_replace(man, event={**man.event, "id": "0" * 64})


def test_without_the_options_or_the_certificate_file_nothing_new_is_published(trust, tmp_path):
    a = ev(BOT_SEC, "one", 1793865600)
    trust.put([a["id"]], seq=1)
    result = trust.run([a], checkpoint_key=None)
    assert result["checkpoint"] == "none" and "checkpoint" not in em.summary_line(result)
    result = trust.run([a], checkpoint_key=tmp_path / "absent.json")  # as on main before the rollout
    assert result["checkpoint"] == "none"
    assert {p.name for p in trust.out.iterdir()} == NAMES
    assert trust.run([a], inbox=None)["checkpoint"] == "none"  # the certificate alone is published
    assert (trust.out / "checkpoint-key.json").exists() and not (trust.out / "checkpoint.json").exists()


def test_events_a_published_checkpoint_lists_survive_the_caps(trust, monkeypatch):
    """The exact pinned events are kept, whatever their thread has grown to: here the
    pinned root's thread outgrows the count cap, then the byte cap."""
    monkeypatch.setattr(em, "MAX_CHANNEL_EVENTS", 6)
    root = ev(BOT_SEC, _adv_post("Pinned", "AITA-TEST-0031"), 1793865000)
    gone = ev(CUR_SEC, "retract", 1793865010, tags=[("e", root["id"], "", "root")])
    trust.put([root["id"], gone["id"]], seq=1)
    assert trust.run([root, gone])["checkpoint"] == "published seq 1"
    bloat = [ev(BOT_SEC, f"note {i}", 1793865100 + i, tags=[("e", root["id"], "", "root")]) for i in range(10)]
    newer = [ev(BOT_SEC, f"newer {i}", 1793865500 + i) for i in range(5)]
    trust.run([root, gone, *bloat, *newer])
    ids = [e["id"] for e in json.loads((trust.out / "feed.json").read_text())["events"]]
    assert root["id"] in ids and gone["id"] in ids and len(ids) <= 6
    monkeypatch.setattr(em, "MAX_CHANNEL_EVENTS", 2000)
    monkeypatch.setattr(em, "MAX_CHANNEL_BYTES", 6000)
    fat = [ev(BOT_SEC, "x" * 1500, 1793865200 + i, tags=[("e", root["id"], "", "root")]) for i in range(6)]
    trust.run([root, gone, *fat])
    ids = [e["id"] for e in json.loads((trust.out / "feed.json").read_text())["events"]]
    assert root["id"] in ids and gone["id"] in ids


def test_two_checkpoints_with_disjoint_events_are_both_served_during_the_move(trust, monkeypatch):
    monkeypatch.setattr(em, "MAX_CHANNEL_EVENTS", 10)
    first = [ev(BOT_SEC, f"first {i}", 1793865000 + i) for i in range(5)]
    second = [ev(BOT_SEC, f"second {i}", 1793865100 + i) for i in range(5)]
    late = ev(BOT_SEC, "not exported yet", 1793865200)
    trust.put([e["id"] for e in first], seq=1)
    assert trust.run(first)["checkpoint"] == "published seq 1"
    trust.put([e["id"] for e in second] + [late["id"]], seq=2)
    result = trust.run([*first, *second])  # the candidate waits for one event; both sets are served meanwhile
    assert result["checkpoint"].startswith("kept seq 1")
    ids = {e["id"] for e in json.loads((trust.out / "feed.json").read_text())["events"]}
    assert ids == {e["id"] for e in first + second}
    monkeypatch.setattr(em, "MAX_CHANNEL_EVENTS", 8)  # now the union no longer fits: the published one wins
    result = trust.run([*first, *second, late])
    ids = {e["id"] for e in json.loads((trust.out / "feed.json").read_text())["events"]}
    assert {e["id"] for e in first} <= ids and result["checkpoint"].startswith("kept seq 1")
    monkeypatch.setattr(em, "MAX_CHANNEL_EVENTS", 20)
    assert trust.run([*first, *second, late])["checkpoint"] == "published seq 2"


def test_after_a_key_rotation_the_published_checkpoint_is_still_the_floor(trust):
    """The certificate now names a new key. The published checkpoint is the old key's and
    no longer verifies under it, but readers hold it: a new-key checkpoint dated before
    it must not be published."""
    a = ev(BOT_SEC, "one", 1793865600)
    trust.put([a["id"]], seq=9, now=NOW - 60)
    assert trust.run([a])["checkpoint"] == "published seq 9"
    new_sec, new_pub = nostr.keygen()
    trust.cert.write_text(json.dumps(cpt.build_cert(ROOT_SEC, trust.man, new_pub, 1793865700, 1793965700)))
    trust.put([a["id"]], seq=1, now=NOW - 120, sec=new_sec)
    assert trust.run([a])["checkpoint"] == "refused (candidate: older checkpoint)" and trust.served().seq == 9
    trust.put([a["id"]], seq=1, now=NOW - 30, sec=new_sec)
    assert trust.run([a])["checkpoint"] == "published seq 1" and trust.served().event["pubkey"] == new_pub


def test_unit_passes_the_checkpoint_options():
    unit = (ROOT / "mirror" / "aitools-alerts-mirror.service").read_text()
    assert "--checkpoint-key %h/ai-tools-alerts/trust/checkpoint-key.json --inbox %h/alerts-inbox" in unit


def test_an_older_certificate_never_replaces_the_one_being_served(trust):
    """A restored old deployment must not put an older certificate back: readers that hold
    the newer one refuse checkpoints by the key the older names."""
    a = ev(BOT_SEC, "one", 1793865600)
    trust.put([a["id"]], seq=1)
    old_cert = trust.cert.read_text()
    new_sec, new_pub = nostr.keygen()
    trust.cert.write_text(json.dumps(cpt.build_cert(ROOT_SEC, trust.man, new_pub, 1793865700, 1793965700)))
    trust.put([a["id"]], seq=1, sec=new_sec)
    assert trust.run([a])["checkpoint"] == "published seq 1"
    served = (trust.out / "checkpoint-key.json").read_bytes()
    trust.cert.write_text(old_cert)  # the old deployment comes back, with the old key's later checkpoint
    trust.put([a["id"]], seq=50, now=NOW - 10)
    result = trust.run([a])
    assert result["checkpoint"] == "refused (certificate: older certificate)"
    assert (trust.out / "checkpoint-key.json").read_bytes() == served and trust.served().event["pubkey"] == new_pub
    twin = cpt.build_cert(ROOT_SEC, trust.man, CK_PUB, 1793865700, 1793965700)  # the same second, another key
    trust.cert.write_text(json.dumps(twin))
    assert trust.run([a])["checkpoint"] == "refused (certificate: conflicting certificate)"


@pytest.mark.parametrize("junk", [b"", b"{", b"[]", b"\xff\xfe", b"[" * 5000 + b"]" * 5000, b'{"id": 1}'])
def test_a_hostile_inbox_or_output_file_never_stops_the_export(trust, junk):
    """The relay VM's user can write anything into the inbox and the output directory:
    the feed must still be exported."""
    a = ev(BOT_SEC, "one", 1793865600)
    (trust.inbox / "checkpoint.json").write_bytes(junk)
    (trust.out / "checkpoint.json").write_bytes(junk)
    (trust.out / "checkpoint-key.json").write_bytes(junk)
    result = trust.run([a])
    assert len(json.loads((trust.out / "feed.json").read_text())["events"]) == 1
    assert result["checkpoint"].startswith(("refused", "none"))


def test_a_published_file_with_a_bad_signature_is_no_floor(trust):
    """out/checkpoint.json is the VM user's to write: one that is well formed but not
    validly signed must not block a real candidate with its date or number."""
    a = ev(BOT_SEC, "one", 1793865600)
    fake = cpt.build_checkpoint(CK_SEC, trust.man, 10**9, [a["id"]], NOW + 10**6)
    fake["sig"] = fake["sig"][:-2] + ("00" if fake["sig"][-2:] != "00" else "11")
    (trust.out / "checkpoint.json").write_text(json.dumps(fake))
    trust.put([a["id"]], seq=3)
    assert trust.run([a])["checkpoint"] == "published seq 3" and trust.served().seq == 3


def test_a_candidates_events_are_reserved_ahead_of_the_thread_rule(trust, monkeypatch):
    """The candidate lists a root whose thread has outgrown the caps. Without the
    reservation the thread rule would skip the root and the candidate could never be published."""
    monkeypatch.setattr(em, "MAX_CHANNEL_EVENTS", 6)
    root = ev(BOT_SEC, _adv_post("Wanted", "AITA-TEST-0041"), 1793865000)
    bloat = [ev(BOT_SEC, f"note {i}", 1793865100 + i, tags=[("e", root["id"], "", "root")]) for i in range(10)]
    trust.put([root["id"]], seq=1)
    result = trust.run([root, *bloat])
    assert result["checkpoint"] == "published seq 1"
    assert root["id"] in [e["id"] for e in json.loads((trust.out / "feed.json").read_text())["events"]]


def test_index_lists_a_critical_and_its_channel_copy_once(env):  # 6e20
    """A critical posts a root in each channel: the page shows one row, the copy a curator
    changed last, Retracted when either copy is."""
    post = _adv_post("OpenSSH: known exploited vulnerability (CVE-2026-0001)", "CVE-2026-0001", "critical")
    crit, feed = ev(BOT_SEC, post, 1793865600), ev(BOT_SEC, post, 1793865601)
    run_export(env, rows_reader(admin_rows() + [feed], [crit]))
    items = re.findall(r"<li><span class=\"level level-([a-z]+)\">[a-z]+</span> ([^<]*)<br>", page(env))
    assert items == [("critical", "OpenSSH: known exploited vulnerability (CVE-2026-0001)")]
    lower = ev(CUR_SEC, "level: high", 1793865700, tags=[("e", crit["id"], "", "root")])
    run_export(env, rows_reader(admin_rows() + [feed], [crit, lower]))
    items = re.findall(r"<li><span class=\"level level-([a-z]+)\">[a-z]+</span> ([^<]*)<br>", page(env))
    assert [i[0] for i in items] == ["high"]
    gone = ev(CUR_SEC, "retract\nwrong", 1793865800, tags=[("e", feed["id"], "", "root")])
    run_export(env, rows_reader(admin_rows() + [feed, gone], [crit, lower]))
    items = re.findall(r"<li><span class=\"level level-([a-z]+)\">[a-z]+</span> ([^<]*)<br>", page(env))
    assert len(items) == 1 and items[0][1].startswith("Retracted: ")


# ---------------------------------------------------------------- catalog.json (q03f)

CAT_ID = "0c5d7a9e-3b1f-4c2a-9d8e-6f4a2b1c0e9d"


def catalog_env(env, doc=None):
    channels, manifest, out = env
    path = out.parent / "catalog-channel.json"
    path.write_text(json.dumps(doc if doc is not None else {"catalog": CAT_ID}))
    return path


def catalog_reader(feed=(), critical=(), catalog=(), fail=False):
    data = {"feed": list(feed), "critical": list(critical), "catalog": list(catalog)}

    def read(name, cid, limit=None):
        if name == "catalog" and fail:
            raise fail if isinstance(fail, Exception) else em.ExportError("channel catalog: psql timed out after 45s")
        rows = data[name]
        return rows if limit is None else rows[-limit:]
    return read


def cat_ev(content="catalog root", created_at=1793865600):
    return ev(BOT_SEC, content, created_at=created_at, tags=[["h", CAT_ID]])


def test_catalog_json_is_written_last_and_bound_to_the_catalog_alone(env):
    path = catalog_env(env)
    alert = ev(BOT_SEC, "an alert")
    cat = cat_ev()
    stray = ev(BOT_SEC, "an alert served as catalog")  # h names feed
    result = run_export(env, catalog_reader(feed=[alert, cat_ev("catalog served as feed")],
                                            critical=[cat_ev("catalog served as critical")], catalog=[cat, stray]),
                        catalog=path)
    out = env[2]
    feed = json.loads((out / "feed.json").read_text())
    assert json.loads((out / "critical.json").read_text())["events"] == []
    doc = json.loads((out / "catalog.json").read_text())
    assert [e["id"] for e in feed["events"]] == [alert["id"]]  # the catalog event in the feed rows is dropped
    assert doc["channel"] == "catalog" and [e["id"] for e in doc["events"]] == [cat["id"]]
    assert result["catalog"].startswith("kept=1 ") and "unbound=1" in result["catalog"]
    assert "catalog=kept=1" in em.summary_line(result)
    assert "catalog" not in result["channels"] and "catalog.json" not in (out / "index.html").read_text()


def test_no_catalog_file_writes_no_catalog_json(env):
    result = run_export(env, catalog_reader(feed=[ev(BOT_SEC, "x")]))
    assert result["catalog"] == "off" and not (env[2] / "catalog.json").exists()
    assert "catalog" not in em.summary_line(result)


@pytest.mark.parametrize("doc, fail, why", [
    ({"catalog": FEED_ID}, False, "names an alert channel"),
    ({"catalog": CAT_ID.upper()}, False, "canonical lowercase UUID"),
    ({"catalog": CAT_ID, "x": 1}, False, "canonical lowercase UUID"),
    (None, True, "psql timed out"),
    (None, RuntimeError("boom"), "RuntimeError"),
    (None, RecursionError(), "RecursionError"),
])
def test_a_catalog_failure_costs_the_alert_files_nothing(env, doc, fail, why):
    path = catalog_env(env, doc)
    alert = ev(BOT_SEC, "an alert")
    result = run_export(env, catalog_reader(feed=[alert], catalog=[cat_ev()], fail=fail), catalog=path)
    out = env[2]
    assert result["catalog"].startswith("skipped:") and why in result["catalog"]
    assert [e["id"] for e in json.loads((out / "feed.json").read_text())["events"]] == [alert["id"]]
    assert (out / "critical.json").exists() and not (out / "catalog.json").exists()


def test_a_reader_without_a_limit_skips_the_catalog_only(env):
    path = catalog_env(env)
    result = run_export(env, rows_reader([ev(BOT_SEC, "x")]), catalog=path)
    assert result["catalog"].startswith("skipped:") and (env[2] / "feed.json").exists()


def test_catalog_keeps_the_newest_under_the_caps(env, monkeypatch):
    monkeypatch.setattr(em, "MAX_CHANNEL_EVENTS", 2)
    path = catalog_env(env)
    evs = [cat_ev(f"root {i}", created_at=1793865600 + i) for i in range(4)]
    run_export(env, catalog_reader(catalog=evs), catalog=path)
    doc = json.loads((env[2] / "catalog.json").read_text())
    assert [e["id"] for e in doc["events"]] == [evs[2]["id"], evs[3]["id"]]


def test_psql_catalog_query_takes_the_newest_rows(monkeypatch):
    seen = []

    class Proc:
        returncode, stdout = 0, '{"a": 2}\n{"a": 1}\n'

    def fake_run(argv, **kw):
        seen.append(argv[-1])
        return Proc()
    monkeypatch.setattr(em.subprocess, "run", fake_run)
    read = em.psql_reader(["psql"])
    assert read("feed", FEED_ID) == [{"a": 2}, {"a": 1}] and seen[0].endswith("ORDER BY created_at")
    echo = "import sys; print(sys.argv[1], file=sys.stderr); sys.stdout.write('{\"a\": 2}\\n{\"a\": 1}\\n')"
    cat = em.psql_reader([sys.executable, "-c", echo])
    assert cat("catalog", CAT_ID, limit=5) == [{"a": 1}, {"a": 2}]
    assert em.CATALOG_QUERY.format(channel_id=CAT_ID, limit=5).endswith("ORDER BY created_at DESC LIMIT 5")


def test_a_slow_export_leaves_the_catalog_for_the_next_run(env, monkeypatch):
    path = catalog_env(env)
    clock = iter([0.0, float(em.CATALOG_START_BUDGET)])
    monkeypatch.setattr(em.time, "monotonic", lambda: next(clock))
    result = run_export(env, catalog_reader(feed=[ev(BOT_SEC, "x")], catalog=[cat_ev()]), catalog=path)
    assert result["catalog"].startswith("skipped:the export took") and not (env[2] / "catalog.json").exists()
    assert (env[2] / "feed.json").exists()


def test_main_exits_zero_when_only_the_catalog_fails(env, tmp_path):
    channels, manifest, out = env
    path = catalog_env(env, {"catalog": FEED_ID})
    rows = tmp_path / "rows.json"
    rows.write_text(json.dumps({"feed": [ev(BOT_SEC, "x")], "critical": []}))
    assert em.main(["--channels", str(channels), "--manifest", str(manifest), "--out", str(out),
                    "--rows-from", str(rows), "--catalog", str(path)]) == 0
    assert (out / "feed.json").exists() and not (out / "catalog.json").exists()


def test_a_fifo_catalog_file_is_skipped_without_blocking(env):
    path = env[2].parent / "catalog-channel.json"
    os.mkfifo(path)
    result = run_export(env, catalog_reader(feed=[ev(BOT_SEC, "x")]), catalog=path)
    assert result["catalog"] == "skipped:catalog file is not a regular file" and (env[2] / "feed.json").exists()


def test_the_catalog_step_is_cut_off_at_its_run_budget(env, monkeypatch):
    import time as _time
    monkeypatch.setattr(em, "CATALOG_RUN_BUDGET", 0.2)
    path = catalog_env(env)

    def slow(name, cid, limit=None):
        if name == "catalog":
            _time.sleep(5)
        return [ev(BOT_SEC, "x")] if name == "feed" else []
    t0 = _time.monotonic()
    result = run_export(env, slow, catalog=path)
    assert _time.monotonic() - t0 < 3
    assert result["catalog"] == "skipped:the catalog took more than 0.2s"
    assert (env[2] / "feed.json").exists() and not (env[2] / "catalog.json").exists()


@pytest.mark.parametrize("script", [
    "import sys; sys.stdout.write('\\u3042' * 400)",  # 400 characters, 1,200 bytes
    "import sys\nwhile True: sys.stdout.write('x' * 4096)",  # never ends: cut off by the bound
])
def test_catalog_psql_output_is_bounded_in_bytes_as_it_arrives(monkeypatch, script):
    import time as _time
    monkeypatch.setattr(em, "CATALOG_MAX_READ", 1000)
    read = em.psql_reader([sys.executable, "-c", script])
    t0 = _time.monotonic()
    with pytest.raises(em.ExportError, match="more than 1000 bytes"):
        read("catalog", CAT_ID, limit=5)
    assert _time.monotonic() - t0 < 10


def test_catalog_psql_timeout_kills_the_process(monkeypatch):
    monkeypatch.setattr(em, "CATALOG_PSQL_TIMEOUT", 0.3)
    read = em.psql_reader([sys.executable, "-c", "import time; time.sleep(30)"])
    with pytest.raises(em.ExportError, match="timed out"):
        read("catalog", CAT_ID, limit=5)


# ------------------------------- a relay-bot lowering on the page, as a reader applies it (ai-tools-alerts#0qbp)

WAIT = pull.UNCHECKED_LOWERING_S


def _bot_patch(**fields):
    return f"Update.\n\n```{schema.INFO_STRING}\n{json.dumps(fields)}\n```\n"


def _row(text, title):
    [li] = [li for li in re.findall(r"<li>.*?</li>", text, re.S) if title in li]
    return re.match(r'<li><span class="level level-([a-z]+)">', li).group(1), li


@pytest.fixture
def lowered(trust):
    """A relay-bot root at critical and the relay bot's lowering of it to high."""
    root = ev(BOT_SEC, _adv_post("OpenSSH flaw", "AITA-TEST-0201", "critical"), 1793865600)
    low = ev(BOT_SEC, _bot_patch(level="high"), 1793865650, tags=[("e", root["id"], "", "root")])
    trust.rows, trust.ids = [root, low], [root["id"], low["id"]]
    return trust


def _served_run(t, at, seq, ids=None, rows=None, critical=(), **kw):
    """The poster's checkpoint issued at ``at``, then an export a minute later."""
    t.put(t.ids if ids is None else ids, seq, now=at)
    result = t.run(t.rows if rows is None else rows, critical, now=at + 60, **kw)
    return result, page(t.env)


def test_a_relay_bot_lowering_shows_as_pending_until_72_hours_of_served_checkpoints(lowered):
    t0 = NOW - 60
    result, text = _served_run(lowered, t0, 1)
    level, li = _row(text, "OpenSSH flaw")
    assert level == "critical" and "lowering to high published, not yet applied" in li
    assert result["offers"] == "1" and "; offers=1" in em.summary_line(result)
    _, text = _served_run(lowered, t0 + WAIT - 1, 2)
    level, li = _row(text, "OpenSSH flaw")
    assert level == "critical" and "not yet applied" in li
    _, text = _served_run(lowered, t0 + WAIT, 3)
    level, li = _row(text, "OpenSSH flaw")
    assert level == "high" and "not yet applied" not in li
    record = json.loads(em.default_offers_path(lowered.out).read_text())
    assert record == {"version": 1, "checkpoint": lowered.served().event["id"], "offers": {lowered.ids[1]: t0}}


def test_the_wait_is_counted_between_served_checkpoints_never_by_a_date_or_this_clock(lowered):
    old = ev(BOT_SEC, _bot_patch(level="high"), 1793865600 - 30 * 86400,
             tags=[("e", lowered.rows[0]["id"], "", "root")])  # the reply's own date is a month back
    rows, ids = [lowered.rows[0], old], [lowered.rows[0]["id"], old["id"]]
    t0 = NOW - 60
    _served_run(lowered, t0, 1, ids, rows)
    # the exporter's clock 72 hours on, the same served checkpoint: still pending
    lowered.run(rows, now=t0 + WAIT + 3600)
    level, li = _row(page(lowered.env), "OpenSSH flaw")
    assert level == "critical" and "not yet applied" in li
    _, text = _served_run(lowered, t0 + WAIT, 2, ids, rows)
    assert _row(text, "OpenSSH flaw")[0] == "high"


def test_a_lowering_a_checkpoint_stops_listing_starts_again(lowered):
    t0 = NOW - 60
    _served_run(lowered, t0, 1)
    _served_run(lowered, t0 + 3600, 2, ids=[lowered.ids[0]])  # the reply is not listed
    assert json.loads(em.default_offers_path(lowered.out).read_text())["offers"] == {}
    _served_run(lowered, t0 + 7200, 3)
    _, text = _served_run(lowered, t0 + WAIT + 3600, 4)
    assert _row(text, "OpenSSH flaw")[0] == "critical"  # 72 hours from t0 + 7200, not from t0
    _, text = _served_run(lowered, t0 + 7200 + WAIT, 5)
    assert _row(text, "OpenSSH flaw")[0] == "high"


def test_a_withdrawal_shows_pending_then_notice_and_is_never_hidden(lowered):
    root = lowered.rows[0]
    gone = ev(BOT_SEC, _bot_patch(level="withdrawn"), 1793865650, tags=[("e", root["id"], "", "root")])
    rows, ids = [root, gone], [root["id"], gone["id"]]
    t0 = NOW - 60
    _, text = _served_run(lowered, t0, 1, ids, rows)
    level, li = _row(text, "OpenSSH flaw")
    assert level == "critical" and "withdrawal published, not yet applied" in li
    _, text = _served_run(lowered, t0 + 10 * WAIT, 2, ids, rows)
    level, li = _row(text, "OpenSSH flaw")
    assert level == "notice" and "not yet applied" not in li and "Retracted" not in li


def test_a_narrowing_is_recorded_and_applied_without_a_note_or_a_second_row(lowered):
    adv = schema.asdict(schema.parse_post(advisory_post("Two tools", "x")))
    two = [dict(adv["products"][0]), dict(adv["products"][0], name="Other Tool")]
    adv.update(id="AITA-TEST-0202", title="Two tools", level="critical", products=two)
    content = f"Two tools\n\n```{schema.INFO_STRING}\n{json.dumps(adv)}\n```\n"
    feed_root = ev(BOT_SEC, content, 1793865600)
    copy = ev(BOT_SEC, content, 1793865601, ch="critical")
    # the narrowed list drops the first product, so the copy's first product name changes
    narrow = ev(BOT_SEC, _bot_patch(products=two[1:]), 1793865650, tags=[("e", feed_root["id"], "", "root")])
    ids = [feed_root["id"], copy["id"], narrow["id"]]
    t0 = NOW - 60
    _, text = _served_run(lowered, t0, 1, ids, [feed_root, narrow], [copy])
    assert json.loads(em.default_offers_path(lowered.out).read_text())["offers"] == {narrow["id"]: t0}
    assert len([li for li in re.findall(r"<li>.*?</li>", text) if "Two tools" in li]) == 1
    def products(at):
        record = json.loads(em.default_offers_path(lowered.out).read_text())["offers"]
        union = {e["id"]: e for e in (feed_root, narrow, copy)}
        since = em._since(record, lowered.served(), at + 60)
        [(_, t)] = [p for p in em._threads(union, lowered.man, at + 60, since) if p[0].root_id == feed_root["id"]]
        return [p.name for p in t.adv.products]
    _, text = _served_run(lowered, t0 + WAIT - 1, 2, ids, [feed_root, narrow], [copy])
    assert products(t0 + WAIT - 1) == ["Example Tool", "Other Tool"]
    _, text = _served_run(lowered, t0 + WAIT, 3, ids, [feed_root, narrow], [copy])
    assert products(t0 + WAIT) == ["Other Tool"]
    [li] = [li for li in re.findall(r"<li>.*?</li>", text) if "Two tools" in li]
    assert "critical" in li and "not yet applied" not in li


def test_the_record_lives_beside_the_served_directory(lowered, tmp_path):
    t0 = NOW - 60
    _served_run(lowered, t0, 1)
    path = em.default_offers_path(lowered.out)
    assert path.parent == lowered.out.parent and path.exists() and path.stat().st_mode & 0o777 == 0o600
    assert not [p for p in lowered.out.iterdir() if "offers" in p.name]
    path.write_text("{not json")
    result, text = _served_run(lowered, t0 + WAIT, 2)
    assert result["offers"] == "1 (reset)" and _row(text, "OpenSSH flaw")[0] == "critical"
    assert json.loads(path.read_text())["offers"] == {lowered.ids[1]: t0 + WAIT}
    outside = lowered.out.parent / "elsewhere.json"  # a valid, mature record bound to the served checkpoint
    outside.write_text(json.dumps({"version": 1, "checkpoint": lowered.served().event["id"],
                                   "offers": {lowered.ids[1]: t0 - WAIT}}))
    theirs = outside.read_bytes()
    path.unlink()
    path.symlink_to(outside)  # a link planted at the record's place is never followed
    result, text = _served_run(lowered, t0 + WAIT + 60, 3)
    assert result["offers"] == "1 (reset)" and outside.read_bytes() == theirs
    assert _row(text, "OpenSSH flaw")[0] == "critical"
    assert not path.is_symlink() and json.loads(path.read_text())["offers"] == {lowered.ids[1]: t0 + WAIT + 60}
    path.unlink()
    os.mkfifo(path)  # nor does a FIFO there hold the export
    result, _ = _served_run(lowered, t0 + WAIT + 120, 4)
    assert result["offers"] == "1 (reset)" and path.is_file()

@pytest.mark.parametrize("bad", [-1, True, 253402300800, 1.5, "1793865600"])
def test_a_record_with_an_impossible_time_is_reset(lowered, bad):
    _served_run(lowered, NOW - 60, 1)
    path = em.default_offers_path(lowered.out)
    doc = json.loads(path.read_text())
    doc["offers"][lowered.ids[1]] = bad
    path.write_text(json.dumps(doc))
    result, text = _served_run(lowered, NOW - 60 + WAIT, 2)
    assert result["offers"] == "1 (reset)" and _row(text, "OpenSSH flaw")[0] == "critical"


def test_a_record_that_missed_a_served_checkpoint_is_reset(lowered, monkeypatch):
    """A checkpoint that stopped listing the reply was published but the record was not
    saved (a failed write, or a run stopped between the two): the next run must not carry
    the old time past it."""
    t0 = NOW - 60
    _served_run(lowered, t0, 1)
    real = em.save_offers
    monkeypatch.setattr(em, "save_offers", lambda *a: (_ for _ in ()).throw(OSError("disk full")))
    result, _ = _served_run(lowered, t0 + WAIT - 3600, 2, ids=[lowered.ids[0]])  # the reply is not listed
    assert result["offers"] == "0 (unsaved)" and lowered.served().seq == 2
    monkeypatch.setattr(em, "save_offers", real)
    result, text = _served_run(lowered, t0 + WAIT, 3)
    level, li = _row(text, "OpenSSH flaw")
    assert result["offers"] == "1 (reset)" and level == "critical" and "not yet applied" in li
    assert json.loads(em.default_offers_path(lowered.out).read_text())["offers"] == {lowered.ids[1]: t0 + WAIT}


def test_a_held_back_candidate_does_not_count(lowered):
    t0 = NOW - 60
    _served_run(lowered, t0, 1)
    unsent = ev(BOT_SEC, "not stored yet", 1793865700)
    result, text = _served_run(lowered, t0 + WAIT, 2, ids=lowered.ids + [unsent["id"]])
    assert result["checkpoint"].startswith("kept seq 1") and lowered.served().seq == 1
    level, li = _row(text, "OpenSSH flaw")
    assert level == "critical" and "not yet applied" in li  # judged by seq 1, issued at t0
    assert json.loads(em.default_offers_path(lowered.out).read_text())["offers"] == {lowered.ids[1]: t0}


def test_a_checkpoint_that_lists_the_reply_but_not_its_root_starts_nothing(lowered):
    result, text = _served_run(lowered, NOW - 60, 1, ids=[lowered.ids[1]])
    level, li = _row(text, "OpenSSH flaw")
    assert result["offers"] == "0" and level == "critical" and "not yet applied" in li


def test_a_checkpoint_without_a_valid_certificate_is_no_evidence(lowered):
    """A published checkpoint kept only as the ordering floor (another key's, as after a
    key rotation) or one whose certificate no longer loads does not date the 72 hours,
    even with a record bound to it."""
    t0 = NOW - 60
    _served_run(lowered, t0, 1)
    path = em.default_offers_path(lowered.out)

    def bind_old_record(cp_ev):
        path.write_text(json.dumps({"version": 1, "checkpoint": cp_ev["id"], "offers": {lowered.ids[1]: t0 - WAIT}}))
    (lowered.inbox / "checkpoint.json").unlink()
    lowered.run(lowered.rows, now=t0 + 60)
    bind_old_record(json.loads((lowered.out / "checkpoint.json").read_text()))
    lowered.run(lowered.rows, now=t0 + 120)  # certified: the old entry has stood
    assert _row(page(lowered.env), "OpenSSH flaw")[0] == "high"
    other_sec, _ = nostr.keygen()  # a valid signature by a key no certificate names
    other = cpt.build_checkpoint(other_sec, lowered.man, 2, lowered.ids, t0 + 100)
    (lowered.out / "checkpoint.json").write_text(json.dumps(other))
    bind_old_record(other)
    result = lowered.run(lowered.rows, now=t0 + 180)
    level, li = _row(page(lowered.env), "OpenSSH flaw")
    assert level == "critical" and "not yet applied" in li and result["offers"] == "1"  # left as it is
    _served_run(lowered, t0 + 200, 3)
    bind_old_record(lowered.served().event)
    lowered.cert.write_text("{")
    lowered.run(lowered.rows, now=t0 + 300)
    assert _row(page(lowered.env), "OpenSSH flaw")[0] == "critical"


def test_the_two_copies_of_a_critical_go_down_together(lowered):
    post = _adv_post("Both channels", "AITA-TEST-0203", "critical")
    feed, crit = ev(BOT_SEC, post, 1793865601), ev(BOT_SEC, post, 1793865600, ch="critical")
    low_f = ev(BOT_SEC, _bot_patch(level="high"), 1793865650, tags=[("e", feed["id"], "", "root")])
    low_c = ev(BOT_SEC, _bot_patch(level="high"), 1793865650, tags=[("e", crit["id"], "", "root")], ch="critical")
    t0 = NOW - 60
    _served_run(lowered, t0, 1, [feed["id"], crit["id"], low_f["id"]], [feed, low_f], [crit])
    later = [feed["id"], crit["id"], low_f["id"], low_c["id"]]
    _served_run(lowered, t0 + 36000, 2, later, [feed, low_f], [crit, low_c])
    _, text = _served_run(lowered, t0 + WAIT, 3, later, [feed, low_f], [crit, low_c])
    level, li = _row(text, "Both channels")  # the feed copy's lowering has matured, the copy's has not
    assert level == "critical" and "lowering to high published, not yet applied" in li
    _, text = _served_run(lowered, t0 + 36000 + WAIT, 4, later, [feed, low_f], [crit, low_c])
    level, li = _row(text, "Both channels")
    assert level == "high" and "not yet applied" not in li


def test_no_record_is_written_when_the_export_refuses_or_has_no_checkpoint(lowered):
    path = em.default_offers_path(lowered.out)
    lowered.put(lowered.ids, 1, now=NOW - 60)
    with pytest.raises(em.ExportError):
        lowered.run(lowered.rows, mirror_url="http://insecure.example/")
    assert not path.exists()
    result = run_export(lowered.env, rows_reader(lowered.rows), now=NOW + 10 * WAIT)  # no checkpoint key
    level, li = _row(page(lowered.env), "OpenSSH flaw")
    assert level == "critical" and "not yet applied" in li and not path.exists()
    assert result["offers"] == "0"


def test_a_curator_s_hold_on_the_row_outranks_a_waiting_copy(lowered):
    post = _adv_post("Held", "AITA-TEST-0204", "critical")
    feed, crit = ev(BOT_SEC, post, 1793865601), ev(BOT_SEC, post, 1793865600, ch="critical")
    low_c = ev(BOT_SEC, _bot_patch(level="high"), 1793865650, tags=[("e", crit["id"], "", "root")], ch="critical")
    held = ev(CUR_SEC, "level: notice", 1793865660, tags=[("e", feed["id"], "", "root")])
    _, text = _served_run(lowered, NOW - 60, 1, [feed["id"], crit["id"], low_c["id"], held["id"]],
                          [feed, held], [crit, low_c])
    level, li = _row(text, "Held")
    assert level == "notice" and "not yet applied" not in li  # the curator's copy changed last, as in 6e20


def test_a_second_export_waits_for_none(lowered, tmp_path):
    fd = em._lock(lowered.out)
    try:
        lowered.put(lowered.ids, 1, now=NOW - 60)
        with pytest.raises(em.ExportError, match="another export"):
            lowered.run(lowered.rows)
        assert not (lowered.out / "index.html").exists()
    finally:
        os.close(fd)
    lowered.run(lowered.rows)
    assert (lowered.out / "index.html").exists()
    lock = lowered.out.parent / (lowered.out.name + ".export.lock")
    lock.unlink()
    lock.symlink_to(lowered.out / "manifest.json")  # a link at the lock's place: refused, nothing written
    before = (lowered.out / "manifest.json").read_bytes()
    with pytest.raises(em.ExportError, match="lock cannot be opened"):
        lowered.run(lowered.rows)
    assert (lowered.out / "manifest.json").read_bytes() == before


def test_without_a_checkpoint_key_the_record_is_kept_and_nothing_applies(lowered):
    t0 = NOW - 60
    _served_run(lowered, t0, 1)
    path = em.default_offers_path(lowered.out)
    served = lowered.served().event["id"]
    path.write_text(json.dumps({"version": 1, "checkpoint": served, "offers": {lowered.ids[1]: t0 - WAIT}}))
    before = path.read_bytes()
    result = run_export(lowered.env, rows_reader(lowered.rows), now=t0 + 60)  # no --checkpoint-key
    level, li = _row(page(lowered.env), "OpenSSH flaw")
    assert level == "critical" and "not yet applied" in li and path.read_bytes() == before


def test_the_record_is_written_after_the_served_files_and_only_when_it_changes(lowered, monkeypatch):
    seen = []
    real = os.replace
    monkeypatch.setattr(em.os, "replace", lambda s, d: (seen.append(Path(d).name), real(s, d)))
    _served_run(lowered, NOW - 60, 1)
    name = em.default_offers_path(lowered.out).name
    assert seen[-1] == name and seen.index("feed.ja.atom") < seen.index(name)
    seen.clear()
    lowered.run(lowered.rows, now=NOW + 60)  # the same served checkpoint, the same record
    assert name not in seen and "index.html" in seen


def test_a_record_bound_to_a_checkpoint_no_longer_vouched_for_is_reset(lowered):
    """After a key rotation the checkpoint in --out is the old key's: a record bound to it
    starts again rather than lend its old times to the first new checkpoint."""
    t0 = NOW - 60
    other_sec, _ = nostr.keygen()
    old = cpt.build_checkpoint(other_sec, lowered.man, 1, lowered.ids, t0)
    (lowered.out / "checkpoint.json").write_text(json.dumps(old))
    em.default_offers_path(lowered.out).write_text(
        json.dumps({"version": 1, "checkpoint": old["id"], "offers": {lowered.ids[1]: t0 - WAIT}}))
    result, text = _served_run(lowered, t0 + 60, 2)
    assert result["checkpoint"] == "published seq 2" and result["offers"] == "1 (reset)"
    assert _row(text, "OpenSSH flaw")[0] == "critical"


def test_a_published_checkpoint_dated_ahead_is_no_evidence(lowered):
    """Signed by the certified key and bound to the record, but issued past the clock skew
    a checkpoint may have: it lends no time."""
    t0 = NOW - 60
    ahead = cpt.build_checkpoint(CK_SEC, lowered.man, 5, lowered.ids, t0 + 2 * cpt.MAX_AHEAD_S)
    (lowered.out / "checkpoint.json").write_text(json.dumps(ahead))
    em.default_offers_path(lowered.out).write_text(
        json.dumps({"version": 1, "checkpoint": ahead["id"], "offers": {lowered.ids[1]: t0 - WAIT}}))
    lowered.run(lowered.rows, now=t0)  # no candidate in the inbox
    assert _row(page(lowered.env), "OpenSSH flaw")[0] == "critical"


def test_an_entry_the_bound_checkpoint_did_not_list_is_dropped(lowered):
    t0 = NOW - 60
    _served_run(lowered, t0, 1, ids=[lowered.ids[0]])  # the root only
    path = em.default_offers_path(lowered.out)
    path.write_text(json.dumps({"version": 1, "checkpoint": lowered.served().event["id"],
                                "offers": {lowered.ids[1]: t0 - WAIT}}))
    result, text = _served_run(lowered, t0 + 60, 2)
    assert _row(text, "OpenSSH flaw")[0] == "critical"
    assert json.loads(path.read_text())["offers"] == {lowered.ids[1]: t0 + 60}


@pytest.mark.parametrize("doc", [{"version": True}, {"version": 1.0}, {"version": 1, "checkpoint": None}])
def test_a_record_of_another_shape_is_reset(lowered, doc):
    _served_run(lowered, NOW - 60, 1)
    path = em.default_offers_path(lowered.out)
    full = {"version": 1, "checkpoint": lowered.served().event["id"], "offers": {lowered.ids[1]: NOW - 60}}
    path.write_text(json.dumps({**full, **doc}))
    assert em.load_offers(path) == ({}, None, "reset")


def test_a_copy_whose_lowering_no_checkpoint_lists_yet_keeps_the_row_up(lowered):
    post = _adv_post("Skewed", "AITA-TEST-0205", "critical")
    feed, crit = ev(BOT_SEC, post, 1793865601), ev(BOT_SEC, post, 1793865600, ch="critical")
    low_f = ev(BOT_SEC, _bot_patch(level="high"), 1793865650, tags=[("e", feed["id"], "", "root")])
    low_c = ev(BOT_SEC, _bot_patch(level="high"), 1793865640, tags=[("e", crit["id"], "", "root")], ch="critical")
    t0 = NOW - 60
    listed = [feed["id"], crit["id"], low_f["id"]]  # the copy's reply is exported but not yet listed
    _served_run(lowered, t0, 1, listed, [feed, low_f], [crit, low_c])
    _, text = _served_run(lowered, t0 + WAIT, 2, listed, [feed, low_f], [crit, low_c])
    level, li = _row(text, "Skewed")
    assert level == "critical" and "lowering to high published, not yet applied" in li


def test_a_level_that_stood_stays_on_the_page_while_a_lower_one_waits(lowered):
    """z3bp: the page keeps a time for every reply a level rests on, across runs."""
    t0 = NOW - 60
    _served_run(lowered, t0, 1)
    root, low = lowered.rows
    lowest = ev(BOT_SEC, _bot_patch(level="notice"), 1793865700, tags=[("e", root["id"], "", "root")])
    rows, ids = [root, low, lowest], [root["id"], low["id"], lowest["id"]]
    _, text = _served_run(lowered, t0 + WAIT, 2, ids, rows)
    level, li = _row(text, "OpenSSH flaw")
    assert level == "high" and "lowering to notice published, not yet applied" in li
    record = json.loads(em.default_offers_path(lowered.out).read_text())
    assert record["offers"] == {low["id"]: t0, lowest["id"]: t0 + WAIT}
    _, text = _served_run(lowered, t0 + 2 * WAIT - 1, 3, ids, rows)
    assert _row(text, "OpenSSH flaw")[0] == "high"
    _, text = _served_run(lowered, t0 + 2 * WAIT, 4, ids, rows)
    level, li = _row(text, "OpenSSH flaw")
    assert level == "notice" and "not yet applied" not in li


def test_a_copy_with_no_lowering_at_all_keeps_the_row_at_its_level(lowered):
    """z3bp: one copy stands at a level that stood, the other was never lowered: the higher."""
    post = _adv_post("Skewed", "AITA-TEST-0206", "critical")
    feed, crit = ev(BOT_SEC, post, 1793865601), ev(BOT_SEC, post, 1793865600, ch="critical")
    low_f = ev(BOT_SEC, _bot_patch(level="high"), 1793865650, tags=[("e", feed["id"], "", "root")])
    t0 = NOW - 60
    listed = [feed["id"], crit["id"], low_f["id"]]
    _served_run(lowered, t0, 1, listed, [feed, low_f], [crit])
    _, text = _served_run(lowered, t0 + WAIT, 2, listed, [feed, low_f], [crit])
    assert _row(text, "Skewed")[0] == "critical"


def test_an_input_at_the_record_s_place_is_refused(lowered, tmp_path):
    channels, manifest, out = lowered.env
    state = em.default_offers_path(out)
    state.write_bytes(manifest.read_bytes())  # the manifest kept where the record belongs
    lowered.put(lowered.ids, 1, now=NOW - 60)
    with pytest.raises(em.ExportError, match="is the record of lowerings or its lock"):
        em.export(channels, state, out, rows_reader(lowered.rows), now=NOW, checkpoint_key=lowered.cert,
                  inbox=lowered.inbox)
    assert state.read_bytes() == manifest.read_bytes()
    assert em.main(["--channels", str(channels), "--manifest", str(manifest), "--out", str(out),
                    "--rows-from", str(state)]) == 1


def test_an_entry_whose_root_the_bound_checkpoint_did_not_list_is_dropped(lowered):
    t0 = NOW - 60
    _served_run(lowered, t0, 1, ids=[lowered.ids[1]])  # the reply only
    em.default_offers_path(lowered.out).write_text(json.dumps(
        {"version": 1, "checkpoint": lowered.served().event["id"], "offers": {lowered.ids[1]: t0 - WAIT}}))
    _, text = _served_run(lowered, t0 + 60, 2)  # both listed for the first time
    assert _row(text, "OpenSSH flaw")[0] == "critical"


def test_the_record_carries_across_a_manifest_update(lowered):
    """A new manifest (and its certificate for the same checkpoint key) does not restart the
    wait: the lowering applies at its first 72 hours, as a reader's record does."""
    channels, manifest, out = lowered.env
    t0 = NOW - 60
    _served_run(lowered, t0, 1)
    doc = json.loads(manifest.read_text())
    content = json.loads(doc["content"])
    content.update(version=2, issued_at="2026-11-05T08:01:00Z")
    man2 = nostr.sign_event(ROOT_SEC, {"created_at": doc["created_at"] + 60, "kind": doc["kind"],
                                       "tags": doc["tags"], "content": json.dumps(content)})
    manifest.write_text(json.dumps(man2))
    new = manifest_mod.load(manifest)
    lowered.cert.write_text(json.dumps(cpt.build_cert(ROOT_SEC, new, CK_PUB, 1793865660, 1793865660 + 120 * 86400)))
    lowered.man = new
    result, text = _served_run(lowered, t0 + 3600, 2)
    assert result["checkpoint"] == "published seq 2"
    assert "reset" not in result["offers"] and _row(text, "OpenSSH flaw")[0] == "critical"
    _, text = _served_run(lowered, t0 + WAIT, 3)
    assert _row(text, "OpenSSH flaw")[0] == "high"

