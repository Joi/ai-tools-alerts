"""The catalog reader (ai-tools-alerts#8nb4): what `catalog.json` may make a reader
believe, what is stored, what an alert thread governs, that catalog work never touches
the alert state, and that a catalog-only match is told to the member and never
interrupts."""

import fcntl
import json
import os
import shutil
import threading

import pytest

from aitools_alerts import catalog, check, cli, config, inventory, manifest, nostr, notify, pull, schema
from aitools_alerts.inventory import Installed, Inventory
from aitools_alerts.notify import SendResult
from aitools_alerts.schema import Action, Product, Source
from aitools_alerts.state import State
from mirror_helpers import CATALOG, CHANNELS, T0, Mirror, advisory

BASE = "https://mirror.example.invalid/alerts"
NOW = T0 + 1000
ALERT_FILES = ("events.json", "checkpoint.json", "seen.json", "last_pull.json")


@pytest.fixture(autouse=True)
def _home(home):
    return home


def notice(**over):
    base = dict(id="GHSA-aaaa-bbbb-cccc", level="notice", title="Cursor: a flaw fixed in 3.32.25",
                products=[Product("Cursor", "cursor", "<3.32.25", "3.32.25")],
                actions=[Action("upgrade", "Cursor", "3.32.25")],
                sources=[Source("https://github.com/cursor/cursor/security/advisories/GHSA-aaaa-bbbb-cccc", None)],
                posted_by="relay-bot")
    base.update(over)
    return advisory(**base)


def alerts(m: Mirror):
    st = State.load()
    return pull.fetch(BASE, st, fetch=m.fetch, root_pubkey=m.root, now=NOW), st


def do_pull(m: Mirror, get=None):
    """The alert pull, then the catalog fetch, as the CLI runs them."""
    res, st = alerts(m)
    assert res.error is None
    return catalog.fetch(BASE, st, get or m.fetch, m.root, NOW), st


def titles(m: Mirror):
    return [e.adv.title for e in catalog.current(State.load(), m.root)]


# ------------------------------------------------------------------ the spec file

@pytest.fixture
def spec_dir(tmp_path, monkeypatch):
    d = tmp_path / "spec"
    d.mkdir()
    shutil.copy(schema.SPEC_DIR / "channels.json", d / "channels.json")
    monkeypatch.setattr(schema, "SPEC_DIR", d)
    yield d
    check.scope_products.cache_clear()  # read from this directory, which has no scope file
    check._scope_packages.cache_clear()


def test_channel_id_is_the_packaged_one_and_none_without_the_file(spec_dir):
    assert catalog.channel_id() is None
    (spec_dir / catalog.SPEC).write_text(json.dumps({"catalog": CATALOG}))
    assert catalog.channel_id() == CATALOG


@pytest.mark.parametrize("text", [
    "{", "[]", "", json.dumps({"catalog": CATALOG, "feed": CATALOG}), json.dumps({"catalog": CATALOG.upper()}),
    json.dumps({"catalog": 7}), json.dumps({"catalog": CHANNELS["feed"]}),
    json.dumps({"catalog": CHANNELS["critical"]}), " " * 5000])
def test_a_bad_catalog_spec_is_refused(spec_dir, text):
    (spec_dir / catalog.SPEC).write_text(text)
    with pytest.raises(catalog.SpecError):
        catalog.channel_id()


def test_a_fifo_at_the_spec_path_does_not_block(spec_dir):
    os.mkfifo(spec_dir / catalog.SPEC)
    with pytest.raises(catalog.SpecError):
        catalog.channel_id()


def test_a_removed_or_damaged_spec_file_fetches_and_shows_nothing(spec_dir, mirror):
    (spec_dir / catalog.SPEC).write_text(json.dumps({"catalog": CATALOG}))
    mirror.catalog_post(mirror.bot_sec, notice())
    assert do_pull(mirror)[0]["result"] == "ok" and len(titles(mirror)) == 1
    asked = []
    for text, result in ((None, "off"), ("{", "bad spec"), (json.dumps({"catalog": "0" * 8 + CATALOG[8:]}), "ok")):
        (spec_dir / catalog.SPEC).unlink(missing_ok=True)
        if text is not None:
            (spec_dir / catalog.SPEC).write_text(text)
        cat, _ = do_pull(mirror, lambda u: asked.append(u) or mirror.fetch(u))
        assert cat["result"] == result and titles(mirror) == []  # the last: the store is bound to another channel
        assert (asked == []) == (result != "ok")


# ----------------------------------------------------------------------- the fetch

def test_a_signed_catalog_root_is_stored_and_shown_and_is_no_alert(mirror):
    ev = mirror.catalog_post(mirror.bot_sec, notice())
    cat, st = do_pull(mirror)
    assert cat == {"result": "ok", "entries": 1, "dropped": {}}
    (e,) = catalog.current(st, mirror.root)
    assert (e.event_id, e.adv.id, e.adv.posted_by) == (ev["id"], "GHSA-aaaa-bbbb-cccc", "relay-bot")
    assert ev["id"] not in st.events and pull.advisories(st) == []
    assert ev["id"] not in st.checkpoint_for(mirror.root).events


def test_catalog_work_changes_no_alert_state_file(mirror):
    mirror.root_post(mirror.cur_sec)
    res, st = alerts(mirror)
    before = {n: (st.dir / n).read_bytes() for n in ALERT_FILES if (st.dir / n).exists()}
    assert set(before) >= {"events.json", "checkpoint.json", "last_pull.json"}
    mirror.catalog_post(mirror.bot_sec, notice())
    assert catalog.fetch(BASE, st, mirror.fetch, mirror.root, NOW)["result"] == "ok"
    ids = [e.event_id for e in catalog.current(st, mirror.root)]
    assert catalog.unseen(st, mirror.root, ids) == ids and len(ids) == 1
    assert catalog.mark_told(st, mirror.root, ids) is True and catalog.unseen(st, mirror.root, ids) == []
    assert {n: (st.dir / n).read_bytes() for n in before} == before
    assert sorted(p.name for p in st.dir.iterdir() if p.name not in before) == [".catalog.lock", ".lock", "catalog.json"]


def test_no_catalog_file_is_not_an_error(mirror):
    cat, st = do_pull(mirror)
    assert cat["result"] == "absent" and pull.unverified(st, NOW) is None


def test_a_file_mirror_without_a_catalog_is_absent(mirror, tmp_path):
    st = alerts(mirror)[1]
    assert catalog.fetch(mirror.write(tmp_path), st, pull.default_fetch, mirror.root, NOW)["result"] == "absent"


@pytest.mark.parametrize("body,result", [(b"{", "bad event file"), (b'{"events": []}', "bad event file"),
                                         (b" " * (pull.MAX_FETCH_BYTES + 1), "too large")])
def test_an_unreadable_catalog_keeps_the_stored_one(mirror, body, result):
    mirror.catalog_post(mirror.bot_sec, notice())
    do_pull(mirror)
    mirror.raw["catalog.json"] = body
    cat, st = do_pull(mirror)
    assert (cat["result"], cat["entries"]) == (result, 1) and len(titles(mirror)) == 1


@pytest.mark.parametrize("exc,result", [(TimeoutError(), "timeout"), (OSError("x"), "unreachable"),
                                        (pull.FetchError("http 500"), "http 500"), (pull.FetchError("http 404"), "absent"),
                                        (pull.FetchError("server text"), "unreachable"), (RuntimeError("boom"), "unreachable")])
def test_a_failed_catalog_fetch_is_named_in_fixed_text(mirror, exc, result):
    def get(url):
        raise exc
    assert do_pull(mirror, get)[0]["result"] == result


def test_a_stalled_catalog_fetch_is_cut_off_by_the_wall_clock(mirror, monkeypatch):
    monkeypatch.setattr(catalog, "TIMEOUT", 0.2)
    release = threading.Event()
    cat, _ = do_pull(mirror, lambda url: release.wait(30) and b"")
    release.set()
    assert cat["result"] == "timeout"


def test_the_catalog_lock_is_never_waited_for_and_is_not_the_state_lock(mirror):
    mirror.catalog_post(mirror.bot_sec, notice())
    st = alerts(mirror)[1]
    fd = os.open(st.dir / catalog.LOCK, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        assert catalog.fetch(BASE, st, mirror.fetch, mirror.root, NOW)["result"] == "busy"
        assert catalog.mark_told(st, mirror.root, ["x"]) is False
        assert alerts(mirror)[0].error is None  # an alert pull does not wait on it
    finally:
        os.close(fd)
    with st.locked():  # and a catalog fetch does not wait on the state lock
        assert catalog.fetch(BASE, st, mirror.fetch, mirror.root, NOW)["result"] == "ok"


def test_verification_stops_at_its_budget_and_the_next_fetch_goes_on(mirror, monkeypatch):
    mirror.catalog_post(mirror.bot_sec, notice())
    monkeypatch.setattr(catalog, "VERIFY_BUDGET", 0)
    cat, _ = do_pull(mirror)
    assert cat == {"result": "ok", "entries": 0, "dropped": {"deferred": 1}}
    monkeypatch.setattr(catalog, "VERIFY_BUDGET", 5)
    assert do_pull(mirror)[0]["entries"] == 1


def test_each_refusal_is_counted_and_nothing_refused_is_shown(mirror):
    _, stranger = nostr.keygen()
    stranger_sec = nostr.keygen()[0]
    good = mirror.catalog_post(mirror.bot_sec, notice(id="GHSA-good-good-good"))
    forged = mirror.catalog_post(mirror.bot_sec, notice(id="GHSA-forg-forg-forg"), store=False)
    mirror.events["catalog.json"].append({**forged, "content": forged["content"].replace("3.32.25", "9.99.99"),
                                          "unsigned": "extra"})
    mirror.catalog_post(stranger_sec, notice(id="GHSA-strg-strg-strg"))
    mirror.catalog_post(mirror.bot_sec, notice(id="GHSA-feed-feed-feed"), h=CHANNELS["feed"])
    mirror.catalog_post(mirror.bot_sec, notice(id="GHSA-twoh-twoh-twoh"), tags=[["h", CHANNELS["feed"]]])
    mirror.catalog_post(mirror.bot_sec, notice(id="GHSA-repl-repl-repl"), tags=[["e", good["id"], "", "root"]])
    mirror.catalog_post(mirror.bot_sec, notice(id="GHSA-late-late-late"), created_at=NOW + pull.MAX_AHEAD_S + 1)
    mirror.catalog_post(mirror.bot_sec, content="No block here.")
    mirror.catalog_post(mirror.bot_sec, notice(id="GHSA-twop-twop-twop", products=[
        Product("Cursor", "cursor", "<3.32.25", "3.32.25"), Product("Hermes", "hermes", "<1.0.0", "1.0.0")]))
    mirror.events["catalog.json"] += [7, {"id": 3}]
    cat, st = do_pull(mirror)
    assert cat["entries"] == 1
    assert cat["dropped"] == {"bad-signature": 1, "unknown-poster": 1, "not-catalog-post": 2, "not-a-root": 1,
                              "future-dated": 1, "no-block": 2, "malformed": 2}
    assert [e.adv.id for e in catalog.current(st, mirror.root)] == ["GHSA-good-good-good"]


def test_unsigned_extra_fields_are_not_stored(mirror):
    ev = mirror.catalog_post(mirror.bot_sec, notice(), store=False)
    mirror.events["catalog.json"] = [{**ev, "unsigned": "extra"}]
    _, st = do_pull(mirror)
    (stored,) = json.loads((st.dir / catalog.FILE).read_text())["roots"][mirror.root]["events"]
    assert stored == ev


def test_a_catalog_root_served_in_feed_json_is_no_alert(mirror):
    mirror.events["feed.json"].append(mirror.catalog_post(mirror.bot_sec, notice(), store=False))
    res, st = alerts(mirror)
    assert res.error is None and res.dropped["not-channel-post"] == 1 and pull.advisories(st) == []


# ----------------------------------------------------------------------- the store

def test_the_newest_root_of_a_key_wins_and_a_replayed_file_rolls_nothing_back(mirror):
    old = mirror.catalog_post(mirror.bot_sec, notice(title="old"), created_at=T0 + 100)
    do_pull(mirror)
    mirror.catalog_post(mirror.bot_sec, notice(title="new"), created_at=T0 + 200)
    do_pull(mirror)
    assert titles(mirror) == ["new"]
    mirror.events["catalog.json"] = [old]  # the mirror serves the older file again
    assert do_pull(mirror)[0]["result"] == "ok" and titles(mirror) == ["new"]
    mirror.events["catalog.json"] = []  # or withholds everything
    assert do_pull(mirror)[0]["entries"] == 1 and titles(mirror) == ["new"]


def test_a_fetch_that_brings_nothing_new_verifies_no_event(mirror, monkeypatch):
    mirror.catalog_post(mirror.bot_sec, notice(title="old"), created_at=T0 + 100)
    mirror.catalog_post(mirror.bot_sec, notice(title="new"), created_at=T0 + 200)
    _, st = do_pull(mirror)
    real = nostr.verify_event  # the state is read again from its directory, which checks the manifest event
    monkeypatch.setattr(nostr, "verify_event", lambda ev: pytest.fail("verified again") if ev["kind"] == 9 else real(ev))
    assert catalog.fetch(BASE, st, mirror.fetch, mirror.root, NOW) == {"result": "ok", "entries": 1, "dropped": {}}


def test_the_store_is_bounded_and_an_evicted_entry_does_not_come_back(mirror, monkeypatch):
    posted = [mirror.catalog_post(mirror.bot_sec, notice(id=f"GHSA-aaaa-bbbb-000{i}"), created_at=T0 + 100 + i)
              for i in range(5)]
    _, st = do_pull(mirror)
    doc = json.loads((st.dir / catalog.FILE).read_text())
    doc["roots"]["f" * 64] = {"at": 1, "events": []}
    (st.dir / catalog.FILE).write_text(json.dumps(doc))
    monkeypatch.setattr(catalog, "MAX_ENTRIES", 3)
    assert do_pull(mirror)[0]["entries"] == 3
    assert [e.adv.id[-1] for e in catalog.current(st, mirror.root)] == ["4", "3", "2"]  # the newest are kept
    doc = json.loads((st.dir / catalog.FILE).read_text())
    assert "f" * 64 in doc["roots"] and doc["roots"][mirror.root]["floor"] == T0 + 101
    # room again, and the mirror serves only what was evicted: nothing at or before the floor returns
    monkeypatch.setattr(catalog, "MAX_ENTRIES", 4000)
    mirror.events["catalog.json"] = posted[:2]
    cat, _ = do_pull(mirror)
    assert cat["entries"] == 3 and cat["dropped"] == {"evicted": 2}
    assert "f" * 64 in json.loads((st.dir / catalog.FILE).read_text())["roots"]
    # the size cap is on the whole store: another root's record goes before an entry of this one
    monkeypatch.setattr(catalog, "MAX_BYTES", 2500)
    assert 0 < do_pull(mirror)[0]["entries"] < 3
    assert list(json.loads((st.dir / catalog.FILE).read_text())["roots"]) == [mirror.root]
    assert (st.dir / catalog.FILE).stat().st_size <= 2500 + 200  # as written, indentation aside


def test_the_size_cap_drops_another_roots_record_first(mirror, monkeypatch):
    mirror.catalog_post(mirror.bot_sec, notice())
    _, st = do_pull(mirror)
    doc = json.loads((st.dir / catalog.FILE).read_text())
    size = catalog._size(doc)
    doc["roots"]["f" * 64] = {"at": 1, "events": [], "pad": "x" * 500}
    (st.dir / catalog.FILE).write_text(json.dumps(doc))
    monkeypatch.setattr(catalog, "MAX_BYTES", size + 100)
    assert do_pull(mirror)[0] == {"result": "ok", "entries": 1, "dropped": {}}
    assert list(json.loads((st.dir / catalog.FILE).read_text())["roots"]) == [mirror.root]


def test_bad_signatures_are_not_verified_twice_so_a_good_entry_is_reached(mirror, monkeypatch):
    """Three served events whose signatures fail, all newer than a good one, and a budget
    of two checks a fetch: the second fetch reaches the good one."""
    mirror.catalog_post(mirror.bot_sec, notice(id="GHSA-good-good-good"), created_at=T0 + 100)
    for i in range(3):
        ev = mirror.catalog_post(mirror.bot_sec, notice(id=f"GHSA-badd-badd-000{i}"), created_at=T0 + 200 + i, store=False)
        mirror.events["catalog.json"].append({**ev, "sig": ev["sig"][:-2] + ("00" if ev["sig"][-2:] != "00" else "11")})
    ticks = iter(range(10 ** 6))
    monkeypatch.setattr(catalog, "_clock", lambda: next(ticks))
    monkeypatch.setattr(catalog, "VERIFY_BUDGET", 2.5)
    st = alerts(mirror)[1]
    checked = []
    real = nostr.verify_event
    monkeypatch.setattr(nostr, "verify_event", lambda ev: (ev["kind"] == 9 and checked.append(ev["id"])) or real(ev))
    cat = catalog.fetch(BASE, st, mirror.fetch, mirror.root, NOW)
    assert cat == {"result": "ok", "entries": 0, "dropped": {"bad-signature": 2, "deferred": 2}} and len(checked) == 2
    cat = catalog.fetch(BASE, st, mirror.fetch, mirror.root, NOW)
    assert cat == {"result": "ok", "entries": 1, "dropped": {"bad-signature": 3}} and len(checked) == 4
    assert len(set(checked)) == 4  # no event twice
    # a digest is kept only while the mirror serves the event
    mirror.events["catalog.json"] = mirror.events["catalog.json"][:1]
    catalog.fetch(BASE, st, mirror.fetch, mirror.root, NOW)
    assert json.loads((st.dir / catalog.FILE).read_text())["roots"][mirror.root]["refused"] == []


def test_a_damaged_store_is_an_empty_catalog_and_the_next_fetch_refills_it(mirror):
    mirror.catalog_post(mirror.bot_sec, notice())
    _, st = do_pull(mirror)
    for text in ("{", "[]", json.dumps({"v": 1, "roots": {mirror.root: {"events": [{"id": "x"}, 3], "told": 7}}})):
        (st.dir / catalog.FILE).write_text(text)
        assert titles(mirror) == [] and catalog.unseen(st, mirror.root, ["x"]) == []
        assert catalog.mark_told(st, mirror.root, ["x"]) is True
        do_pull(mirror)
        assert len(titles(mirror)) == 1


def test_a_fifo_at_the_store_path_holds_no_command(mirror):
    mirror.catalog_post(mirror.bot_sec, notice())
    _, st = do_pull(mirror)
    (st.dir / catalog.FILE).unlink()
    os.mkfifo(st.dir / catalog.FILE)
    assert titles(mirror) == [] and catalog.unseen(st, mirror.root, ["x"]) == []  # returns: nothing waits for a writer
    assert do_pull(mirror)[0]["entries"] == 1 and len(titles(mirror)) == 1  # and the next fetch replaces it


def test_marking_an_entry_told_cannot_pass_the_size_cap(mirror, monkeypatch):
    mirror.catalog_post(mirror.bot_sec, notice())
    _, st = do_pull(mirror)
    size = catalog._size(json.loads((st.dir / catalog.FILE).read_text()))
    monkeypatch.setattr(catalog, "MAX_BYTES", size + 20)  # room for the entry, not for its id in ``told`` too
    assert do_pull(mirror)[0]["entries"] == 0
    monkeypatch.setattr(catalog, "MAX_BYTES", size + 200)
    (st.dir / catalog.FILE).unlink()
    assert do_pull(mirror)[0]["entries"] == 1
    ids = [e.event_id for e in catalog.current(st, mirror.root)]
    assert catalog.mark_told(st, mirror.root, ids) is True
    assert catalog._size(json.loads((st.dir / catalog.FILE).read_text())) <= size + 200


# ------------------------------------------------------------------ the read policy

def test_a_pull_that_another_process_finishes_during_the_fetch_governs(mirror):
    """This command loaded its state, then waits on the catalog GET; meanwhile another
    process pulls a manifest that drops the signer. Neither the merge nor the display
    may use the older manifest this command still holds."""
    mirror.catalog_post(mirror.bot_sec, notice())
    st = alerts(mirror)[1]

    def get(url):
        mirror.publish_manifest(posters=[{"pubkey": mirror.cur, "role": "curator", "name": "cur"}])
        assert alerts(mirror)[0].error is None  # the other process
        return mirror.fetch(url)
    assert manifest.role_of(pull.effective_manifest(st), mirror.bot) == "relay-bot"  # what this command holds
    cat = catalog.fetch(BASE, st, get, mirror.root, NOW)
    assert cat == {"result": "ok", "entries": 0, "dropped": {"unknown-poster": 1}}
    assert catalog.current(st, mirror.root) == []


def test_an_alert_another_process_pulled_does_not_hide_the_entry_from_this_command(mirror):
    """This command built its alert matches before the catalog request. A thread another
    process pulls meanwhile is not in them, so it must not hide the catalog entry either:
    the advisory would be in neither list. The next command has both sides."""
    mirror.catalog_post(mirror.bot_sec, notice())
    _, st = do_pull(mirror)
    mirror.root_post(mirror.bot_sec, notice(level="high"), files=("feed.json",))
    assert alerts(mirror)[0].error is None  # the other process
    assert len(catalog.current(st, mirror.root)) == 1 and pull.advisories(st) == []
    assert catalog.current(State.load(), mirror.root) == []


def test_marking_told_drops_another_roots_record_when_the_cap_is_met(mirror, monkeypatch):
    mirror.catalog_post(mirror.bot_sec, notice())
    _, st = do_pull(mirror)
    doc = json.loads((st.dir / catalog.FILE).read_text())
    doc["roots"]["f" * 64] = {"at": 1, "events": []}
    (st.dir / catalog.FILE).write_text(json.dumps(doc))
    monkeypatch.setattr(catalog, "MAX_BYTES", catalog._size(doc) + 10)  # no room for one more id
    ids = [e.event_id for e in catalog.current(st, mirror.root)]
    assert catalog.mark_told(st, mirror.root, ids) is True and catalog.unseen(st, mirror.root, ids) == []
    assert list(json.loads((st.dir / catalog.FILE).read_text())["roots"]) == [mirror.root]


def test_a_retraction_another_process_pulled_hides_the_entry_at_once(mirror):
    mirror.catalog_post(mirror.bot_sec, notice())
    _, st = do_pull(mirror)
    assert len(catalog.current(st, mirror.root)) == 1
    mirror.publish_manifest(retracted=["GHSA-aaaa-bbbb-cccc"])
    assert alerts(mirror)[0].error is None  # another State object, as another process
    assert catalog.current(st, mirror.root) == []  # read with the state this command loaded before


def test_a_dropped_key_is_a_rollback_boundary(mirror):
    """The newest root of an advisory is by a key the manifest then drops: its entry does
    not count, its date included, and the older root by a key that remains shows again
    while the mirror serves it."""
    mirror.catalog_post(mirror.cur_sec, notice(title="the curator's, older"), created_at=T0 + 100)
    mirror.catalog_post(mirror.bot_sec, notice(title="the bot's, newer"), created_at=T0 + 200)
    do_pull(mirror)
    assert titles(mirror) == ["the bot's, newer"]
    mirror.publish_manifest(posters=[{"pubkey": mirror.cur, "role": "curator", "name": "cur"}])
    do_pull(mirror)
    assert titles(mirror) == ["the curator's, older"]

def test_a_revoked_key_loses_its_entries_on_the_next_read_whatever_the_pull_did(mirror):
    mirror.catalog_post(mirror.bot_sec, notice())
    do_pull(mirror)
    assert len(titles(mirror)) == 1
    mirror.publish_manifest(posters=[{"pubkey": mirror.cur, "role": "curator", "name": "cur"}])
    mirror.raw["checkpoint.json"] = b"{"  # the pull that brings the revocation then fails
    assert alerts(mirror)[0].error == "bad checkpoint"
    assert titles(mirror) == []


def test_a_newer_bundled_manifest_governs_the_stored_catalog(mirror, monkeypatch):
    mirror.catalog_post(mirror.bot_sec, notice())
    do_pull(mirror)
    v2 = mirror.publish_manifest(posters=[{"pubkey": mirror.cur, "role": "curator", "name": "cur"}])
    monkeypatch.setattr(pull, "TRUST_ROOT_PUBKEY", mirror.root)
    monkeypatch.setattr(pull, "bundled_manifest", lambda: manifest.load(json.dumps(v2).encode()))
    assert titles(mirror) == []


def test_state_under_another_trust_root_shows_and_fetches_nothing(mirror):
    mirror.catalog_post(mirror.bot_sec, notice())
    _, st = do_pull(mirror)
    other = nostr.keygen()[1]
    assert catalog.current(st, other) == [] and catalog.fetch(BASE, st, mirror.fetch, other, NOW)["result"] == "error"
    assert len(titles(mirror)) == 1


# --------------------------------------------------------- what an alert thread governs

def _three(mirror):
    mirror.catalog_post(mirror.bot_sec, notice())
    mirror.catalog_post(mirror.bot_sec, notice(id="GHSA-othr-othr-othr", aliases=["CVE-2098-0001"]))
    mirror.catalog_post(mirror.bot_sec, notice(id="GHSA-zzzz-zzzz-zzzz", title="stays"))


def test_an_alert_thread_for_the_same_product_and_id_governs(mirror):
    _three(mirror)
    do_pull(mirror)
    assert len(titles(mirror)) == 3
    root = mirror.root_post(mirror.cur_sec, notice(id="ghsa-AAAA-bbbb-cccc", level="high", posted_by="curator"),
                            files=("feed.json",))
    mirror.root_post(mirror.bot_sec, notice(id="CVE-2098-0001", level="high"), files=("feed.json",), created_at=T0 + 110)
    # the same id for another product governs nothing
    mirror.root_post(mirror.bot_sec, notice(id="GHSA-zzzz-zzzz-zzzz", level="high", actions=[Action("upgrade", "Hermes", "1.0.0")],
                                            products=[Product("Hermes", "hermes", "<1.0.0", "1.0.0")]),
                     files=("feed.json",), created_at=T0 + 120)
    do_pull(mirror)
    assert titles(mirror) == ["stays"]
    mirror.reply(mirror.cur_sec, root, "retract\n\nWrong product.")  # a retracted thread still governs
    _, st = do_pull(mirror)
    assert titles(mirror) == ["stays"]
    assert sorted(t.adv.id for t in pull.active(pull.advisories(st))) == ["CVE-2098-0001", "GHSA-zzzz-zzzz-zzzz"]


def test_a_curator_patch_that_drops_an_alias_or_a_product_releases_nothing(mirror):
    mirror.catalog_post(mirror.bot_sec, notice(id="GHSA-alia-alia-alia", title="by the dropped alias"))
    mirror.catalog_post(mirror.bot_sec, notice(title="by the dropped product"))
    root = mirror.root_post(mirror.cur_sec, notice(level="high", posted_by="curator", aliases=["GHSA-alia-alia-alia"]),
                            files=("feed.json",))
    mirror.reply(mirror.cur_sec, root, mirror.patch_text(
        aliases=[], products=[{"name": "Hermes", "ecosystem": "hermes", "affected": "<1.0.0", "fixed": "1.0.0"}],
        actions=[{"verb": "upgrade", "target": "Hermes", "value": "1.0.0"}]))
    _, st = do_pull(mirror)
    (t,) = pull.advisories(st)
    assert t.adv.aliases == [] and [p.name for p in t.adv.products] == ["Hermes"]  # the thread's state forgot both
    assert titles(mirror) == []
    mirror.reply(mirror.cur_sec, root, "retract\n\nWithdrawn.", created_at=T0 + 300)
    do_pull(mirror)
    assert titles(mirror) == []


def test_a_package_name_and_its_scope_name_are_one_product(mirror):
    git = dict(affected="<2026.1.1", fixed="2026.1.1")
    mirror.catalog_post(mirror.bot_sec, notice(products=[Product("pypi:mcp-server-git", "mcp", **git)],
                                               actions=[Action("upgrade", "pypi:mcp-server-git", "2026.1.1")]))
    do_pull(mirror)
    assert len(titles(mirror)) == 1
    mirror.root_post(mirror.bot_sec, notice(level="high", products=[Product("mcp-server-git", "mcp", **git)],
                                            actions=[Action("upgrade", "mcp-server-git", "2026.1.1")]), files=("feed.json",))
    do_pull(mirror)
    assert titles(mirror) == []


def test_the_manifests_retracted_list_hides_an_entry_by_id_or_alias(mirror):
    _three(mirror)
    do_pull(mirror)
    mirror.publish_manifest(retracted=["ghsa-aaaa-BBBB-cccc", "CVE-2098-0001"])
    do_pull(mirror)
    assert titles(mirror) == ["stays"]


def test_entries_for_one_product_that_share_an_id_are_one_advisory(mirror):
    mirror.catalog_post(mirror.bot_sec, notice(title="the notice"), created_at=T0 + 100)
    mirror.catalog_post(mirror.bot_sec, notice(id="GHSA-grup-grup-grup", aliases=["GHSA-aaaa-bbbb-cccc"],
                                               title="the group"), created_at=T0 + 200)
    do_pull(mirror)
    assert titles(mirror) == ["the group"]  # of two visible ones the newer shows
    mirror.publish_manifest(retracted=["GHSA-grup-grup-grup"])
    do_pull(mirror)
    assert titles(mirror) == []  # and retracting the newer does not bring the older back


@pytest.mark.parametrize("gone", ["GHSA-newa-newa-newa", "GHSA-oldc-oldc-oldc", None])
def test_entries_linked_through_another_are_one_advisory(mirror, gone):
    """A (newest), B, and C (oldest), which lists A's id and B's id as aliases: A and B
    share no id and are still one advisory. Retracting A must not show B."""
    mirror.catalog_post(mirror.bot_sec, notice(id="GHSA-newa-newa-newa", title="A"), created_at=T0 + 300)
    mirror.catalog_post(mirror.bot_sec, notice(id="GHSA-midb-midb-midb", title="B"), created_at=T0 + 200)
    mirror.catalog_post(mirror.bot_sec, notice(id="GHSA-oldc-oldc-oldc", title="C",
                                               aliases=["GHSA-newa-newa-newa", "GHSA-midb-midb-midb"]), created_at=T0 + 100)
    mirror.catalog_post(mirror.bot_sec, notice(id="GHSA-zzzz-zzzz-zzzz", title="apart"), created_at=T0 + 50)
    if gone:
        mirror.publish_manifest(retracted=[gone])
    do_pull(mirror)
    assert titles(mirror) == (["apart"] if gone else ["A", "apart"])


def test_an_orphan_reply_or_a_mention_is_no_thread_and_governs_nothing(mirror):
    """Only an alert root this reader recognises, and the replies to it, speak for an
    advisory: an event that names the id and the product and is neither hides nothing."""
    mirror.catalog_post(mirror.bot_sec, notice())
    block = schema.render_post(notice(level="high"), "Body line.")
    mirror.post(mirror.bot_sec, block, tags=[["e", "0" * 64, "", "root"]])  # a reply to no stored root
    other = mirror.root_post(mirror.bot_sec, notice(id="GHSA-othr-othr-othr", level="high"), files=("feed.json",))
    mirror.post(mirror.bot_sec, block, tags=[["e", other["id"]]])  # an unmarked mention
    mirror.post(mirror.bot_sec, "No block, a root all the same.")
    _, st = do_pull(mirror)
    assert [t.adv.id for t in pull.advisories(st)] == ["GHSA-othr-othr-othr"]
    assert len(titles(mirror)) == 1
    # the same events, were they all applied (a state with no checkpoint record), still hide nothing
    st.applied_for = lambda root: None
    m = catalog._manifest(st, mirror.root)
    assert catalog._spoken(st, m) == {("cursor", "cursor"): {"ghsa-othr-othr-othr"}}


def test_a_reply_the_alert_reader_ignores_governs_nothing(mirror):
    """A relay-bot's reply on a curator's thread is discussion to the alert reader, and a
    patch that names ``id`` is refused by every thread: neither may hide a catalog entry
    for a product or an id the thread never covered."""
    hermes = dict(products=[{"name": "Hermes", "ecosystem": "hermes", "affected": "<1.0.0", "fixed": "1.0.0"}],
                  actions=[{"verb": "upgrade", "target": "Hermes", "value": "1.0.0"}])
    mirror.catalog_post(mirror.bot_sec, notice(id="GHSA-herm-herm-herm", title="Hermes entry",
                                               products=[Product("Hermes", "hermes", "<1.0.0", "1.0.0")],
                                               actions=[Action("upgrade", "Hermes", "1.0.0")]))
    mirror.catalog_post(mirror.bot_sec, notice(id="GHSA-othr-othr-othr", title="Cursor entry"))
    cur_root = mirror.root_post(mirror.cur_sec, notice(id="GHSA-herm-herm-herm", level="high", posted_by="curator"),
                                files=("feed.json",))  # a curator's thread, for Cursor
    mirror.reply(mirror.bot_sec, cur_root, mirror.patch_text(**hermes))  # the bot adds Hermes: discussion
    bot_root = mirror.root_post(mirror.bot_sec, notice(id="GHSA-botr-botr-botr", level="high"), files=("feed.json",),
                                created_at=T0 + 110)
    mirror.reply(mirror.bot_sec, bot_root, mirror.patch_text(id="GHSA-othr-othr-othr"), created_at=T0 + 210)
    # a curator's translation that carries a block is a translation, never a change
    mirror.reply(mirror.cur_sec, cur_root, "lang: ja\n\n題\n本文\n\n" + mirror.patch_text(**hermes), created_at=T0 + 215)
    do_pull(mirror)
    assert sorted(titles(mirror)) == ["Cursor entry", "Hermes entry"]
    # the controls: what the reader can take governs. A bot's patch on its own thread that
    # names an id too still adds its products (the id alone is ignored) ...
    mirror.reply(mirror.bot_sec, bot_root, mirror.patch_text(id="GHSA-zzzz-zzzz-zzzz", aliases=["GHSA-herm-herm-herm"], **hermes),
                 created_at=T0 + 218)
    do_pull(mirror)
    assert titles(mirror) == ["Cursor entry"]
    # ... and a bot's widening of its own thread
    mirror.reply(mirror.bot_sec, bot_root, mirror.patch_text(aliases=["GHSA-othr-othr-othr"]), created_at=T0 + 220)
    do_pull(mirror)
    assert titles(mirror) == []


def test_a_catalog_event_changes_no_checkpoint(mirror):
    before = mirror.checkpoint(store=False, seq=7)
    mirror.catalog_post(mirror.bot_sec, notice(), created_at=mirror.clock - 1)
    after = mirror.checkpoint(store=False, seq=7)
    assert (after["content"], after["created_at"], after["tags"]) == (before["content"], before["created_at"], before["tags"])


@pytest.mark.parametrize("tag", ("v0.1.4", "v0.1.7", "v0.8.5", "v0.8.6"))
def test_a_released_reader_is_untouched_by_the_served_catalog_and_by_the_store(tmp_path, tag):
    """A released reader pulls a mirror that serves catalog.json, with the catalog's
    store and lock file in its state directory (what a downgrade leaves), and shows
    what it shows without them."""
    from mirror_helpers import mirror_now, released_reader
    m, now = mirror_now()
    m.root_post(m.cur_sec, created_at=now - 3600)
    m.checkpoint(now=now - 60)
    for name in ("plain", "with", "a", "b"):
        (tmp_path / name).mkdir()
    plain_url = m.write(tmp_path / "plain")
    m.catalog_post(m.bot_sec, notice(), created_at=now - 3600)
    url = m.write(tmp_path / "with")
    assert (tmp_path / "with" / "checkpoint.json").read_bytes() == (tmp_path / "plain" / "checkpoint.json").read_bytes()

    def shown(run, mirror_url):
        got = run("pull", "--mirror-url", mirror_url, root=m.root)
        assert got.returncode == 0 and "Traceback" not in got.stderr, (got.stdout, got.stderr)
        out = run("check", root=m.root)
        assert "Traceback" not in out.stderr, out.stderr
        return got.stdout, out.returncode, out.stdout
    want = shown(released_reader(tmp_path / "a", tag=tag), plain_url)
    # the store, written by this reader
    st = State.load(tmp_path / "new")
    assert pull.fetch(url, st, fetch=m.fetch, root_pubkey=m.root, now=now).error is None
    assert catalog.fetch(url, st, m.fetch, m.root, now) == {"result": "ok", "entries": 1, "dropped": {}}
    home = tmp_path / "b" / "released-home"
    sd = home / ".local" / "state" / "aitools-alerts"
    sd.mkdir(parents=True)
    for name in (catalog.FILE, catalog.LOCK):
        shutil.copy(st.dir / name, sd / name)
    assert shown(released_reader(tmp_path / "b", home=home, tag=tag), url) == want
    assert (sd / catalog.FILE).read_bytes() == (st.dir / catalog.FILE).read_bytes()  # and it leaves the store alone


# ------------------------------------------------------------------------- the CLI

@pytest.fixture
def member(home, monkeypatch, tmp_path):
    """A member's machine that runs Cursor 3.30.0 and reads a mirror in a directory."""
    m = Mirror()
    monkeypatch.setenv(cli.TRUST_ROOT_ENV, m.root)
    d = tmp_path / "mirror"
    d.mkdir()
    config.write_default(force=True)
    config.config_path().write_text(f'trust_root_override = true\nmirror_url = "{d.as_uri()}/"\nverify = "off"\n')
    inv = Inventory(products={"cursor": [Installed("Cursor", "3.30.0", "/invented/Cursor.app")],
                              "claude-code": [Installed("Claude Code", "2.0.0", "/invented/bin/claude")]})
    monkeypatch.setattr(inventory, "collect", lambda *a, **k: inv)
    sent = []
    monkeypatch.setattr(notify, "send", lambda *a, **k: sent.append(a) or SendResult(True, "fake"))
    return m, d, sent, inv


LINE = "CATALOG CRITICAL: Cursor: a flaw fixed in 3.32.25 [Cursor 3.30.0: affected] (id GHSA-aaaa-bbbb-cccc, catalog {})"


def test_a_catalog_only_match_is_told_and_never_interrupts(member, capsys, monkeypatch):
    m, d, sent, inv = member
    monkeypatch.setenv(cli.CATALOG_TOLD_ENV, "1")  # as the session-start hook runs it
    ev = m.catalog_post(m.bot_sec, notice(level="critical"))
    m.write(d)
    assert cli.main(["pull"]) == 0
    assert "catalog: 1 entries" in capsys.readouterr().out
    assert cli.main(["check"]) == 0
    out = capsys.readouterr().out
    assert cli.CATALOG_HEADING in out and LINE.format(ev["id"][:12]) in out
    assert "upgrade Cursor to 3.32.25 or later" in out
    assert "https://github.com/cursor/cursor/security/advisories/GHSA-aaaa-bbbb-cccc" in out
    assert "0 advisories, 0 matches on this machine" in out
    assert cli.main(["run"]) == 0 and cli.main(["notify"]) == 0 and sent == []
    assert capsys.readouterr().out.count("CATALOG CRITICAL") == 1  # once in a run
    assert cli.main(["run", "--quiet"]) == 0 and capsys.readouterr().out == ""
    assert cli.main(["check", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == []
    assert cli.main(["plan", "GHSA-aaaa-bbbb-cccc"]) == 1  # no plan, so nothing can auto-apply
    capsys.readouterr()
    # the hourly job's text runs above told nothing: the first run --json reports it as unseen, once
    assert cli.main(["run", "--json"]) == 0 and sent == []
    data = json.loads(capsys.readouterr().out)
    assert data["matches"] == [] and data["unseen_critical"] == [] and data["held_critical"] == []
    assert data["catalog_unseen"] == 1
    (c,) = data["catalog"]
    assert (c["event"], c["id"], c["level"], c["reason"]) == (ev["id"], "GHSA-aaaa-bbbb-cccc", "critical", "affected")
    assert c["installed"]["version"] == "3.30.0" and c["actions"][0]["value"] == "3.32.25"
    assert c["source"].endswith("GHSA-aaaa-bbbb-cccc") and c["posted_by"] == "relay-bot"
    assert cli.main(["run", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["catalog_unseen"] == 0 and len(data["catalog"]) == 1
    m.catalog_post(m.bot_sec, notice(level="critical", title="changed"), created_at=T0 + 300)  # a new root is told once more
    m.write(d)
    assert cli.main(["run", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["catalog_unseen"] == 1 and sent == []
    assert State.load().seen == set()


def test_only_a_caller_that_says_it_tells_the_member_uses_up_the_note(member, capsys, monkeypatch):
    """A hook copied before the catalog, a skill and a person run ``run --json`` and say
    no catalog line: the count stays for the hook that does."""
    m, d, sent, inv = member
    m.catalog_post(m.bot_sec, notice())
    m.write(d)

    def count():
        assert cli.main(["run", "--json"]) == 0
        return json.loads(capsys.readouterr().out)["catalog_unseen"]
    assert (count(), count()) == (1, 1)
    monkeypatch.setenv(cli.CATALOG_TOLD_ENV, "yes")  # only the value 1 counts
    assert count() == 1
    monkeypatch.setenv(cli.CATALOG_TOLD_ENV, "1")
    order = []
    real_print, real_mark = print, catalog.mark_told
    monkeypatch.setattr("builtins.print", lambda *a, **k: order.append("print") or real_print(*a, **k))
    monkeypatch.setattr(catalog, "mark_told", lambda *a, **k: order.append("told") or real_mark(*a, **k))
    assert count() == 1 and order[-2:] == ["print", "told"]  # recorded after the count was printed
    assert count() == 0


def test_the_catalog_is_fetched_after_every_notification_and_correction_of_a_run(member, capsys, monkeypatch):
    m, d, sent, inv = member
    m.catalog_post(m.bot_sec, notice(id="GHSA-othr-othr-othr"))
    m.root_post(m.cur_sec, notice(level="high", posted_by="curator", title="the alert"), files=("feed.json",))
    m.write(d)
    order = []
    for name in ("_notify", "_correct", "_catalog_pull", "_source_check"):
        real = getattr(cli, name)
        monkeypatch.setattr(cli, name, lambda *a, _n=name, _r=real, **k: order.append(_n) or _r(*a, **k))
    assert cli.main(["run"]) == 0
    assert order.count("_catalog_pull") == 1 and order[-1] == "_catalog_pull"
    assert {"_notify", "_correct", "_source_check"} <= set(order)
    out = capsys.readouterr().out
    assert out.index("CATALOG NOTICE") > out.index("advisories, ")  # printed last
    for argv in (["run", "--json"], ["run", "--quiet"]):
        del order[:]
        assert cli.main(argv) == 0
        assert order.count("_catalog_pull") == 1 and order[-1] == "_catalog_pull"


@pytest.mark.parametrize("broken", ["_catalog_lines", "_catalog_json", "_catalog", "print"])
def test_a_failure_in_showing_the_catalog_costs_the_alert_output_nothing(member, capsys, monkeypatch, broken):
    """Matching, rendering or writing a catalog entry fails (a damaged data file, a title
    the stream cannot encode): the alert lines, the JSON object and the exit status stand."""
    m, d, sent, inv = member
    m.catalog_post(m.bot_sec, notice(id="GHSA-othr-othr-othr"))
    m.root_post(m.cur_sec, notice(level="high", posted_by="curator", title="the alert"), files=("feed.json",))
    m.write(d)
    assert cli.main(["pull"]) == 0
    capsys.readouterr()

    def boom(*a, **k):
        raise UnicodeEncodeError("ascii", "é", 0, 1, "ordinal not in range")
    if broken == "print":  # the write of a catalog line itself fails, as on a stream that cannot encode it
        real_print = print
        monkeypatch.setattr("builtins.print", lambda *a, **k: boom() if a and str(a[0]).startswith("CATALOG ") else real_print(*a, **k))
    else:
        monkeypatch.setattr(cli, broken, boom)
    assert cli.main(["check"]) == 0
    got = capsys.readouterr()
    assert "HIGH: the alert" in got.out and "1 advisories, 1 matches on this machine" in got.out
    assert cli.CATALOG_FAILED in got.err or broken == "_catalog_json"
    assert cli.main(["run"]) == 0
    assert "HIGH: the alert" in capsys.readouterr().out
    assert cli.main(["run", "--json"]) == 0
    got = capsys.readouterr()
    data = json.loads(got.out)
    assert len(data["matches"]) == 1
    if broken in ("_catalog_lines", "print"):  # the JSON form prints no catalog line
        assert len(data["catalog"]) == 1 and cli.CATALOG_FAILED not in got.err
    else:
        assert data["catalog"] == [] and data["catalog_unseen"] == 0 and cli.CATALOG_FAILED in got.err


def test_stale_or_unverified_alerts_fetch_no_catalog_and_show_the_stored_one(member, capsys, monkeypatch):
    """The hook's stale line is printed once ``run --json`` has ended, so a run that will
    say it makes no catalog request first."""
    m, d, sent, inv = member
    m.catalog_post(m.bot_sec, notice())
    m.write(d)
    assert cli.main(["pull"]) == 0
    fetched = []
    real = catalog.fetch
    monkeypatch.setattr(catalog, "fetch", lambda *a, **k: fetched.append(1) or real(*a, **k))
    for name, value in (("_stale_since", "2099-01-01T00:00:00Z"), ("_unverified", "no fresh signed checkpoint")):
        with monkeypatch.context() as mp:
            mp.setattr(cli, name, lambda a, st, _v=value: _v)
            capsys.readouterr()
            assert cli.main(["run", "--json"]) == 0
            assert len(json.loads(capsys.readouterr().out)["catalog"]) == 1 and fetched == []
    assert cli.main(["run", "--json"]) == 0 and fetched == [1]


def test_auto_apply_never_reaches_a_catalog_entry(member, capsys):
    m, d, sent, inv = member
    m.catalog_post(m.cur_sec, notice())  # even a curator's
    m.write(d)
    p = config.config_path()
    p.write_text(p.read_text() + 'auto_apply = ["upgrade"]\n')
    assert cli.main(["run"]) == 0
    out = capsys.readouterr().out
    assert "CATALOG NOTICE:" in out and "auto-apply" not in out and "command:" not in out


def test_an_alert_thread_governs_in_the_cli_and_a_fixed_install_matches_nothing(member, capsys):
    m, d, sent, inv = member
    m.catalog_post(m.bot_sec, notice())
    m.root_post(m.cur_sec, notice(level="high", posted_by="curator", title="the alert"), files=("feed.json",))
    m.catalog_post(m.bot_sec, notice(id="GHSA-othr-othr-othr", title="another"))
    m.write(d)
    assert cli.main(["run"]) == 0
    out = capsys.readouterr().out
    assert "HIGH: the alert" in out and out.count("CATALOG NOTICE") == 1 and "CATALOG NOTICE: another" in out
    inv.products["cursor"] = [Installed("Cursor", "3.32.25", "/invented/Cursor.app")]
    assert cli.main(["check"]) == 0
    assert "Cursor" not in capsys.readouterr().out


def test_a_name_only_catalog_match_may_apply_and_is_told_like_any_other(member, capsys):
    m, d, sent, inv = member
    m.catalog_post(m.bot_sec, notice(products=[Product("Cursor", "cursor", None, None)], actions=[]))
    m.write(d)
    assert cli.main(["run"]) == 0
    assert "[Cursor 3.30.0: may apply]" in capsys.readouterr().out
    assert cli.main(["run", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["catalog_unseen"] == 1 and data["catalog"][0]["reason"] == "may apply"


def test_no_catalog_file_and_a_bad_one_say_so_and_fail_nothing(member, capsys):
    m, d, sent, inv = member
    m.write(d)
    assert cli.main(["pull"]) == 0
    assert "catalog: absent" in capsys.readouterr().out
    assert cli.main(["check"]) == 0
    assert "CATALOG" not in capsys.readouterr().out
    (d / "catalog.json").write_text("{")
    assert cli.main(["run"]) == 0
    assert "catalog: bad event file" in capsys.readouterr().err
    assert cli.main(["pull"]) == 0
    assert "catalog: bad event file" in capsys.readouterr().out


def test_a_run_with_an_unseen_critical_alert_reads_no_catalog_and_interrupts(member, capsys, monkeypatch):
    m, d, sent, inv = member
    m.catalog_post(m.bot_sec, notice())
    m.root_post(m.cur_sec)  # the critical for Claude Code
    m.write(d)
    assert cli.main(["pull"]) == 0  # the store holds a matching entry before the interrupting run
    order = []
    for name in ("fetch", "current", "unseen", "mark_told", "_load"):
        real = getattr(catalog, name)
        monkeypatch.setattr(catalog, name, lambda *a, _n=name, _r=real, **k: order.append(_n) or _r(*a, **k))
    monkeypatch.setattr(notify, "send", lambda *a, **k: order.append("notify") or SendResult(True, "fake"))
    monkeypatch.setenv(cli.CATALOG_TOLD_ENV, "1")
    capsys.readouterr()
    assert cli.main(["run", "--json"]) == 2
    data = json.loads(capsys.readouterr().out)
    assert order == ["notify"] and data["catalog"] == [] and data["catalog_unseen"] == 0  # not even a read of the store
    del order[:]
    capsys.readouterr()
    assert cli.main(["run", "--json"]) == 0  # seen now: the catalog is read, after the alerts
    assert order[0] == "fetch" and "notify" not in order
    data = json.loads(capsys.readouterr().out)
    assert len(data["catalog"]) == 1 and data["catalog_unseen"] == 1 and len(data["matches"]) == 1


def test_state_under_another_trust_root_shows_no_catalog(member, capsys, monkeypatch):
    m, d, sent, inv = member
    m.catalog_post(m.bot_sec, notice())
    m.write(d)
    assert cli.main(["pull"]) == 0
    monkeypatch.setenv(cli.TRUST_ROOT_ENV, nostr.keygen()[1])
    capsys.readouterr()
    assert cli.main(["check"]) == 0
    assert "CATALOG" not in capsys.readouterr().out
