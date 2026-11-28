"""Thread ids both sides can read (ai-tools-alerts#xm9j).

Fourteen threads posted from 2026-11-07 to 11-11 carry the collector's key of that
time, ``<CVE or GHSA id>:<owner>/<repository>``. No parser read it: the poster judged
none of them, withheld every update to them, and a member's check left them out. The
tests hold three things: such a thread is judged, read and updated; the one rule on a
root's id (``recompute.publishable``) is applied wherever a root is signed; and the
rule is no wider than its parts, the poster's lookup and the member's check, this
release's and the released ones'."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from aitools_alerts import schema, verify
from aitools_alerts.poster import candidates, catalog, compose, main, recompute
from aitools_alerts.poster.ledger import Ledger

from advisories import ghsa_json
from test_advisory_recompute import G, post, requests, run, thread  # noqa: F401  (requests is a fixture)
import test_main
from test_main import T0, FakeRelay, env, finding  # noqa: F401  (env is a fixture)
from test_recompute import levels
from thread_id_corpus import IDS, LIVE

KEY = G + ":anthropics/claude-code"
SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "audit-thread-ids.py"


# ---------------------------------------------------------------- the fourteen

@pytest.mark.parametrize("key", LIVE)
def test_each_id_on_the_feed_that_nothing_read_is_read_now(key):
    bare = key.split(":")[0]
    assert recompute.lookup_id(key) == bare and verify.norm_id(key) == bare
    assert verify.released_id(key) is None  # a member who has not upgraded still cannot
    assert recompute.publishable(key, known=True)  # its copy and its catalog root may state it again
    assert not recompute.publishable(key)  # and no new thread may be named like it
    assert candidates.THREAD_ID.fullmatch(key) and not candidates.BOT_ID.fullmatch(key)


def test_a_thread_under_a_repository_path_key_has_a_source_to_judge_it_by():
    e = thread(ids=(KEY, G))
    assert recompute.bare_ids(e) == {G} and recompute.judged(e) and recompute.unread(e) == []


# ---------------------------------------------------------------- through main.run

def rekey(env, key=KEY):
    """The ledger's one thread as the fourteen stand: the key is its id, the bare id an
    alias, and its root carries no claim (they were posted before a root had one)."""
    with Ledger(env.config.ledger) as led:
        e = led._state()["entries"][0]
        bare = e["advisory"]["id"]
        e["advisory"].update(id=key, aliases=[bare], title=e["advisory"]["title"].replace(bare, key))
        e["aliases"] = [key, bare]
        del e["root_ids"], e["claim"]
        led._save()


def test_the_thread_is_read_in_a_thread_lane_and_raised_with_its_copy(env, requests):  # noqa: F811
    """Acceptance: its advisory is asked for in a thread lane; when the advisory comes to
    state malware the thread is raised, and the copy in the critical channel is its own
    block, key and all."""
    post(env)
    rekey(env)
    since = len(requests)
    assert levels(run(env, 1)) == [] and ("rest", G) in requests[since:]
    env.api.put(G, ghsa_json(G, type="malware"))
    code, summary, relay = env.run(now=T0 + 2 * 3600)
    assert code == 0 and "copies=1" in summary and main.UNREADABLE not in summary, summary
    assert levels(relay) == [{"level": "critical"}]
    (copy,) = [text for ch, reply, text in relay.calls if ch == "critical" and reply is None]
    (e,) = env.ledger()[0]
    assert schema.parse_post(copy).id == KEY and schema.parse_post(copy) == schema.validate(e["advisory"])


def test_a_new_sighting_updates_the_thread(env):
    """Withheld since h340: ``compose.root_post`` refused the thread's own id, so no fix
    and no corrected range reached it."""
    post(env)
    rekey(env)
    env.collector([finding(severity="moderate", affected="<2.1.0")])  # its page now states the range
    code, summary, relay = env.run(now=T0 + 3600)
    assert code == 0 and "replies=1" in summary and "withheld=0" in summary, summary
    (e,) = env.ledger()[0]
    assert e["advisory"]["id"] == KEY and e["advisory"]["products"][0]["affected"] == "<2.1.0"


def test_the_run_names_a_thread_it_cannot_judge_once(env, capsys):
    post(env)
    with Ledger(env.config.ledger) as led:
        led._state()["entries"][0]["aliases"].append("LEAD-0123456789ab:docker")
        led._save()
    capsys.readouterr()
    run(env, 1)
    err = capsys.readouterr().err
    line = f"1 thread(s) not judged, an id of theirs has a shape no lookup reads: {G}"
    assert err.count("not judged") == 1 and line in err


# ---------------------------------------------------------------- the rule and its parts

def test_the_rule_is_no_wider_than_the_three_readers():
    """Whatever the rule passes as new, the lookup, this release's check and the released
    check all read, and as the same id; as known, the first two. Nothing else decides."""
    new = [i for i in IDS if recompute.publishable(i)]
    known = [i for i in IDS if recompute.publishable(i, known=True)]
    assert len(new) > 20 and set(new) < set(known) and set(known) < set(IDS)
    for i in known:
        if schema.is_synthetic(i):
            continue  # a check thread: the member's check leaves it out by design
        base = recompute.lookup_id(i)
        assert base is not None and verify.norm_id(i) == base, i
        assert (verify.released_id(i) == base) == (i in new), i
    for i in set(IDS) - set(known):
        assert recompute.lookup_id(i) is None or verify.norm_id(i) != recompute.lookup_id(i), i


def test_what_admission_takes_the_rule_takes():
    """``BOT_ID`` is admission's check. An id it takes must be one a root may carry, or a
    candidate would be admitted, planned and then refused every run. One exception, which
    the rule refuses on purpose: a reserved check id under a slug."""
    took = [i for i in IDS if candidates.BOT_ID.fullmatch(i)]
    assert len(took) > 20
    for i in took:
        scoped_check = schema.is_synthetic(i.split(":")[0]) and ":" in i
        assert recompute.publishable(i) == (not scoped_check), i
    assert not any(candidates.BOT_ID.fullmatch(i) for i in IDS if not candidates.THREAD_ID.fullmatch(i))


@pytest.mark.parametrize("i", ["CVE-2026-" + "1" * 20, "CVE-2026-\u0661\u0662\u0663\u0664", "GHSA-\u017fbcd-efgh-ijkl",
                               "GHSA-abcd-efgh-ij\u212al"])
def test_admission_no_longer_takes_what_it_took_at_v0_6_0_outside_the_members_pattern(i):
    """``BOT_ID`` matched each of these at v0.6.0: a CVE number past 19 digits, a digit
    and two letters outside ASCII. No root may carry one, and admission refuses it."""
    assert not recompute.publishable(i) and not candidates.BOT_ID.fullmatch(i)


@pytest.mark.parametrize("i", [KEY, "CVE-2099-0001:openssh", "LEAD-0123456789ab:docker", "", None, 7])
def test_ids_no_new_root_may_carry(i):
    assert not recompute.publishable(i)


def test_a_reserved_check_id_under_a_slug_is_refused_at_admission(env, capsys):
    """It matches ``BOT_ID``, and no member's check reads it: refused by name at admission,
    not planned and then withheld every run."""
    env.collector([finding(fid="CVE-2099-0001:claude-code")])
    code, summary, relay = env.run()
    assert code == 0 and not relay.calls and "withheld=0" in summary, summary
    assert "skipped: id shape=1" in capsys.readouterr().err


# ---------------------------------------------------------------- where a root is signed

def block(adv_id):
    return {"id": adv_id, "aliases": [], "level": "high", "advisory_severity": None,
            "title": f"Claude Code: security advisory ({adv_id})",
            "products": [{"name": "Claude Code", "ecosystem": "claude-code", "affected": None, "fixed": "2.1.0"}],
            "actions": [{"verb": "upgrade", "target": "Claude Code", "value": "2.1.0"}],
            "sources": [{"url": "https://github.com/anthropics/claude-code/security/advisories/" + G,
                         "published_at": None}],
            "posted_by": "relay-bot", "posted_at": 1, "expires_at": None}


def text_of(adv_id):
    return schema.render_post(schema.validate(block(adv_id)), "HIGH: Claude Code: security advisory")


def a_run(env):
    return main.Run(T0, env.config, None, {"outbox": []}, {}, None, None)


@pytest.mark.parametrize("kind, adv_id, ok", [
    ("root", G, True), ("root", G + ":claude-code", True), ("root", "CVE-2099-0001", True),
    ("root", KEY, False), ("root", "CVE-2026-" + "1" * 20, False), ("root", "LEAD-0123456789ab:docker", False),
    ("copy", KEY, True), ("copy", G, True), ("copy", "CVE-2026-" + "1" * 20, False),
    ("copy", "LEAD-0123456789ab:docker", False),
])
def test_no_root_is_journaled_under_an_id_that_cannot_be_read(env, kind, adv_id, ok):
    """Fails on v0.6.0, where ``_item`` took every one: a root names a new thread and must
    be read by every release's check; a copy states again the id of a thread that exists."""
    r = a_run(env)
    make = lambda: r._item(kind, "Claude Code", [adv_id], "feed", text_of(adv_id), key_id=adv_id)  # noqa: E731
    if ok:
        assert make()["kind"] == kind and not r.skipped
    else:
        with pytest.raises(compose.UnreadableId):
            make()
        assert r.skipped == {main.UNREADABLE: 1}


def test_a_reply_and_a_digest_carry_no_id_to_check(env):
    r = a_run(env)
    assert r._item("reply", "Claude Code", [KEY], "feed", "Level is now high.", key_id=KEY, root="a" * 64)
    assert r._item("digest", None, ["digest:2026-11-29"], "feed", "Daily digest", key_id="2026-11-29") and not r.skipped


def test_a_root_an_earlier_release_journaled_is_dropped_not_sent(env, capsys):
    """The journal outlives an upgrade. A root v0.6.0 journaled under a twenty-digit CVE
    number, its send failed, is still there when this code runs: it is dropped with the
    copy that waits on it, counted, and nothing is sent."""
    bad = "CVE-2026-" + "1" * 20
    post(env)  # a run, so the state file exists as a run writes it
    st = json.loads(env.config.state.read_text())
    item = {"key": f"root:Claude Code:{bad}:feed", "kind": "root", "scope": "Claude Code", "ids": [bad],
            "channel": "feed", "text": text_of(bad), "adv": block(bad), "exploited": False, "date": None, "sent": None,
            "root": None}
    st["outbox"] = [item, {**item, "key": f"copy:Claude Code:{bad}:critical", "kind": "copy", "channel": "critical",
                                 "adv": None}]
    env.config.state.write_text(json.dumps(st))
    code, summary, relay = env.run(now=T0 + 3600)
    assert code == 0 and "withheld=1" in summary, summary
    assert f"skipped: {main.UNREADABLE}=1" in capsys.readouterr().err  # the root, with its copy
    assert not [c for c in relay.calls if bad in c[2]] and not json.loads(env.config.state.read_text())["outbox"]


# ---------------------------------------------------------------- the catalog

def test_the_catalog_composes_no_root_under_an_id_that_cannot_be_read():
    """Fails on v0.6.0, where ``catalog_post`` asked the block schema alone: it published
    the fourteen keys again on 2026-11-24, and would publish a lead's."""
    assert schema.parse_post(compose.catalog_post(block(KEY))).id == KEY  # on the feed already: stated again
    assert schema.parse_post(compose.catalog_post(block(G))).id == G
    for bad in ("LEAD-0123456789ab:docker", "CVE-2026-" + "1" * 20, G + ":a/b/c"):
        with pytest.raises(compose.UnreadableId):
            compose.catalog_post(block(bad))


def test_a_catalog_pass_counts_what_it_refuses_and_sends_the_rest(env, capsys, monkeypatch):
    bad = "LEAD-0123456789ab:docker"
    snap = {catalog.key("Claude Code", i): block(i) for i in (bad, KEY)}
    relay, channel = FakeRelay(), "0c5d7a9e-3b1f-4c2a-9d8e-6f4a2b1c0e9d"
    monkeypatch.setitem(test_main.NAME, channel, "catalog")
    assert catalog.send_pass(env.config, channel, relay, snap, at=1) == "1/0"
    assert [schema.parse_post(c[2]).id for c in relay.calls] == [KEY]
    assert "1 advisory(ies) not posted: the id is one" in capsys.readouterr().err
    assert catalog.send_pass(env.config, channel, relay, snap, at=2) == "0/0" and len(relay.calls) == 1  # not tried again


# ---------------------------------------------------------------- the audit script

def audit(tmp_path, *ids, files=("feed.json", "critical.json"), by="relay-bot"):
    events = [{"id": f"{n:064x}", "created_at": n, "tags": [],
               "content": schema.render_post(schema.validate({**block(i), "posted_by": by}), "HIGH: an advisory")}
              for n, i in enumerate(ids, 1)]
    for name in files:
        (tmp_path / name).write_text(json.dumps({"events": events}))
    return subprocess.run([sys.executable, str(SCRIPT), str(tmp_path)], capture_output=True, text=True, timeout=60)


def test_the_audit_lists_what_cannot_be_read_and_never_passes_on_nothing(tmp_path):
    """``scripts/audit-thread-ids.py`` over the mirror's files: clean only when the poster
    and this release read every id; a key only the releases cannot read is listed and
    passes; a missing or empty file is an error, not a clean audit."""
    got = audit(tmp_path, G, KEY)
    assert got.returncode == 0 and f"{KEY}: not read by v0.1.8 to v0.6.0" in got.stdout, got
    assert "feed.json: 2 threads; 0 with an id the poster or this release cannot read; 1 with" in got.stdout
    got = audit(tmp_path, G, "LEAD-0123456789ab:docker")
    assert got.returncode == 1 and "read by neither or by one: LEAD-0123456789ab:docker" in got.stdout, got
    assert audit(tmp_path, G, "CVE-2099-0001").returncode == 0  # a check thread is unread by design
    assert audit(tmp_path, "CVE-2099-0001").returncode == 2  # and is no thread to audit
    assert audit(tmp_path, "AITA-2026-0001", by="curator").returncode == 2  # nor is a curator's
    assert audit(tmp_path).returncode == 2  # no root at all
    (tmp_path / "critical.json").unlink()
    assert audit(tmp_path, G, files=("feed.json",)).returncode == 2  # a required file is missing
