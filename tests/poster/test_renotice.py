"""A notice a digest has listed is rated again (ai-tools-alerts#ark8): the catalog
inventory is the only record of it, its first id is read again in a lane of its own,
and fields that support more post a root. ``main.run`` with the fake relay, pages and
advisory API, the catalog lane on."""

import json

import pytest

import test_main
from aitools_alerts import schema
from aitools_alerts.poster import catalog, inputs, main, sources
from aitools_alerts.poster.ledger import Ledger
from advisories import GH, ghsa_json, plain
from pages import advisory_page
from test_advisory_recompute import member
from test_catalog import CATALOG, blocks, catalog_name  # noqa: F401 - the fixture names the channel
from test_main import REPO, T0, FakeRelay, finding

env = test_main.env

HOUR, DAY = 3600, 86400
G = "GHSA-abcd-efgh-ijkl"
KEY = f"Claude Code|{G.lower()}"
LATER = T0 + 7 * HOUR  # past the six hours a new high waits for its fix (0dvh), the same day in Tokyo
WHEN = "2026-11-04T00:00:00Z"  # the day before T0


def note(fid=G, published=WHEN, **kw):
    """A finding the page and the API rate a notice, with its source's publication date."""
    f = finding(fid=fid, severity="moderate", **kw)
    f["sources"][0]["published_at"] = published
    return f


def run(env, now=T0, **kw):
    code, summary, relay = env.run(now=now, catalog_channel=CATALOG, **kw)
    assert code == 0, summary
    return relay


def forget(env, digested=True):
    """The state as it is once a digest has listed every held notice and a week has
    passed: no held notice, no deferred candidate, no first sight; the inventory is
    the only record. No digest is due on T0's day."""
    st = env.state()
    keys = [k for h in st["held"] for k in main.Run._notice_keys(h["scope"], h["adv"])]
    st.update(held=[], deferred=[], waiting={}, digested=keys if digested else [], digest_date="2026-11-05")
    env.config.state.write_text(json.dumps(st))
    return same(env)


def same(env):
    """The state file but for the KEV watermark, which every run moves to its own day."""
    return {k: v for k, v in env.state().items() if k != "kev_since"}


def listed(env, *findings, at=T0, digested=True):
    """Each finding posted as a notice and then listed and forgotten (``forget``)."""
    env.collector(list(findings) or [note()])
    relay = run(env, at)
    assert all(b.level == "notice" for b in blocks(relay)) and not [c for c in relay.calls if c[0] == "feed"]
    return forget(env, digested)


def feed(relay):
    """The alert roots a run posted in the feed (a digest carries no block)."""
    return [b for c in relay.calls if c[0] == "feed" and c[1] is None and (b := schema.parse_post(c[2])) is not None]


def inventory(env):
    return json.loads(env.config.catalog_known.read_text())


# ---------------------------------------------------------------- the raise


def test_a_listed_notice_whose_fields_come_to_support_more_posts_a_root(env):
    """Acceptance: only the inventory holds the notice. The database comes to state a
    weakness the rules rate high: a root at high in the channel with a claim, which a
    member's check confirms, and the catalog entry under the same key at high."""
    listed(env)
    env.api.put(G, ghsa_json(G))
    relay = run(env, LATER)
    (root,) = feed(relay)
    assert (root.id, root.level, root.products[0].fixed) == (G, "high", "2.1.0")
    (e,) = env.ledger()[0]
    assert e["level"] == "high" and e["floor"] == "notice" and e["claim"]
    assert member(env, e)["claude-code\nClaude Code"]["result"] == "confirmed"
    assert [(b.id, b.level) for b in blocks(relay)] == [(G, "high")]
    assert inventory(env)["known"][KEY]["level"] == "high"
    st = env.state()
    assert (st["held"], st["deferred"], st["waiting"], st["outbox"]) == ([], [], {}, [])
    assert run(env, LATER + HOUR).calls == []  # a thread carries it now: never a second root


def test_the_vendors_own_entry_raises_a_listed_notice_the_database_lacks(env):
    listed(env)
    env.api.put(G, 404)
    env.api.put_repo("anthropics/claude-code", G, __import__("advisories").repo_json(G))
    (root,) = feed(run(env, LATER))
    assert root.level == "high"


# ---------------------------------------------------------------- nothing changes


def quiet(env, before, now=LATER):
    relay = run(env, now)
    assert relay.calls == [] and env.ledger()[0] == [] and same(env) == before
    return relay


def test_prose_on_the_page_raises_nothing_without_the_fields(env):
    """The page comes to say remote code execution with a fix, which rates a new
    candidate high (``fix-rce-tier1``). The pass reads fields: unreadable, or stating
    no more, they raise nothing, and the state file is what it was."""
    before = listed(env)
    env.pages.put(REPO + G, advisory_page(G, title="Remote code execution", severity="Critical"))
    for answer in (500, 404, OSError("timed out"), b"{", plain(G)):
        env.api.put(G, answer)
        quiet(env, before)


def test_a_notice_old_at_first_sight_is_never_raised(env):
    before = listed(env, note(published="2026-10-20T00:00:00Z"))  # 16 days before first sight
    env.api.put(G, ghsa_json(G))
    quiet(env, before)
    assert env.api.calls.count(GH + G) == 1  # admission's, at T0: the pass asked for nothing


def test_a_notice_no_digest_marker_names_is_left_alone(env):
    before = listed(env, digested=False)
    env.api.put(G, ghsa_json(G))
    quiet(env, before)


def test_a_notice_still_held_waits_for_its_digest(env):
    env.collector([note()])
    run(env)
    st = env.state()
    keys = [k for h in st["held"] for k in main.Run._notice_keys(h["scope"], h["adv"])]
    st.update(deferred=[], waiting={}, digested=keys, digest_date="2026-11-05")  # a marker too: held decides
    env.config.state.write_text(json.dumps(st))
    env.api.put(G, ghsa_json(G))
    reads = len(env.api.calls)
    assert run(env, LATER).calls == [] and len(env.state()["held"]) == 1 and len(env.api.calls) == reads


def test_a_notice_a_thread_carries_under_another_id_is_left_alone(env):
    before = listed(env)
    adv = schema.validate({**inventory(env)["known"][KEY], "id": "CVE-2026-0001", "aliases": [G], "level": "high"})
    with Ledger(env.config.ledger) as led:
        led.record_root(adv, "f" * 64, {"feed": "f" * 64}, scope="Claude Code", exploited=False, now=T0)
    env.api.put(G, ghsa_json(G))
    relay = run(env, LATER)  # the catalog lane posts the thread's block; the pass plans nothing
    assert feed(relay) == [] and len(env.ledger()[0]) == 1 and same(env) == before


def test_a_page_that_no_longer_confirms_the_id_raises_nothing(env):
    before = listed(env)
    env.api.put(G, ghsa_json(G))
    for status, text in ((500, ""), (200, "<html>not an advisory</html>"),
                         (200, advisory_page("GHSA-mnop-qrst-uvwx"))):
        env.pages.put(REPO + G, text, status)
        quiet(env, before)


def test_a_retracted_id_is_never_raised(env, monkeypatch):
    before = listed(env)
    env.api.put(G, ghsa_json(G))
    real = main.Run.retire

    def retire(self, root=None):
        real(self, root)
        self.gone = frozenset({G.casefold()})
    monkeypatch.setattr(main.Run, "retire", retire)
    quiet(env, before)


def test_a_candidate_of_the_run_keeps_the_pass_off_its_notice(env, monkeypatch):
    """The collector sends the finding again and the ordinary path plans nothing for it
    (here it is made to): the pass still leaves the notice to that path."""
    listed(env)
    env.api.put(G, ghsa_json(G))
    env.collector([note()])
    monkeypatch.setattr(main.Run, "one", lambda self, c, scope: None)
    assert feed(run(env, LATER)) == []
    env.collector([])  # the control: with no candidate of the run, the same state posts the root
    assert [b.level for b in feed(run(env, LATER + HOUR))] == ["high"]


# ---------------------------------------------------------------- first sight


def test_first_sight_is_kept_in_the_inventory_and_decides_the_age(env):
    """Published six days before T0; its page fails at T0 and answers two days later,
    when the notice is composed, eight days after publication. First sight is T0."""
    f = note(published="2026-10-30T07:00:00Z")
    env.pages.put(REPO + G, "", 500)
    env.collector([f])
    run(env)
    del env.pages.fixed[REPO + G]
    env.collector([f])
    run(env, T0 + 2 * DAY)
    assert inventory(env)["seen"] == {KEY: T0} and inventory(env)["known"][KEY]["posted_at"] == T0 + 2 * DAY
    forget(env)
    env.api.put(G, ghsa_json(G))
    doc = inventory(env)
    env.config.catalog_known.write_text(json.dumps({k: v for k, v in doc.items() if k != "seen"}))
    st = env.state()
    st["digest_date"] = "2026-11-07"
    env.config.state.write_text(json.dumps(st))
    assert feed(run(env, T0 + 2 * DAY + 7 * HOUR)) == []  # by its posted_at it is old news: the limit
    env.config.catalog_known.write_text(json.dumps(doc))
    assert [b.level for b in feed(run(env, T0 + 2 * DAY + 8 * HOUR))] == ["high"]


def test_first_sights_are_the_held_notices_own_and_the_earliest_is_kept(tmp_path):
    adv = {"id": G, "aliases": ["CVE-2026-0001"], "level": "notice", "advisory_severity": None, "title": "t",
           "products": [{"name": "Claude Code", "ecosystem": "claude-code", "affected": None, "fixed": None}],
           "actions": [], "sources": [{"url": REPO + G, "published_at": None}],
           "posted_by": "relay-bot", "posted_at": 50, "expires_at": None}
    held = [{"scope": "Claude Code", "adv": adv}]
    assert catalog.first_sights(held, {KEY: 40, "Claude Code|cve-2026-0001": 30, "Cursor|" + G.lower(): 10}) == {KEY: 30}
    assert catalog.first_sights(held, {KEY: 40}) == {KEY: 40}  # under an alias or its own id: the earliest
    assert catalog.first_sights(held, {}) == {} and catalog.first_sights(held, {KEY: "40"}) == {}
    path = tmp_path / "known.json"
    catalog.remember(path, {KEY: adv}, 1, {KEY: 40, "Cursor|x": 5})
    catalog.remember(path, {KEY: adv}, 2, {KEY: 45})
    catalog.remember(path, {KEY: adv}, 3)
    assert catalog.inventory(path) == ({KEY: adv}, {KEY: 40}, {})
    catalog.remember(path, {KEY: None}, 4)  # its thread withdrawn: the key leaves, and its first sight
    assert catalog.inventory(path) == ({}, {}, {}) and "seen" not in json.loads(path.read_text())


# ---------------------------------------------------------------- scheduling and failure


IDS = [f"GHSA-aaaa-bbbb-{c * 4}" for c in "cdefg"]
FIVE = [note(i, fixed=f"2.{n}.0") for n, i in enumerate(IDS, 1)]  # a fix each: five notices, not one fix group


def asked(env, now):
    """The ids one run's advisory requests named."""
    n = len(env.api.calls)
    run(env, now)
    return [u.rsplit("/", 1)[1] for u in env.api.calls[n:]]


def test_two_notices_are_read_a_run_and_the_two_change_each_hour(env):
    listed(env, *FIVE)
    hour = LATER // HOUR
    got = [asked(env, (hour + h) * HOUR + 60) for h in range(5)]
    assert all(len(g) == 2 for g in got)
    want = [[IDS[(hour + h + j) % 5] for j in (0, 1)] for h in range(5)]
    assert got == want  # in five runs each is read twice, once first and once second


def test_the_pass_reads_nothing_before_six_hours_or_after_the_notices_life(env):
    listed(env)
    assert asked(env, T0 + 6 * HOUR - 1) == [] and asked(env, T0 + 6 * HOUR) == [G]
    assert asked(env, T0 + 90 * DAY - 1) == [G] and asked(env, T0 + 90 * DAY) == []


def test_admission_loses_no_read_and_no_page_to_the_pass(env, monkeypatch):
    listed(env)
    env.api.put(G, ghsa_json(G))
    new = [f"GHSA-cccc-dddd-{n:04d}" for n in range(12)]
    env.collector([note(i) for i in new])
    monkeypatch.setattr(main, "MAX_RUN_PAGES", 12)  # every page the run may fetch is admission's
    n, p = len(env.api.calls), len(env.pages.calls)
    relay = run(env, LATER)
    reads = [u.rsplit("/", 1)[1] for u in env.api.calls[n:]]
    assert reads == sorted(new)[:sources.LANE_READS] + [G]  # the lane's ten, then the pass's own
    assert env.pages.calls[p:] == [REPO + i for i in new] + [REPO + G]
    assert [b.id for b in feed(relay)] == [G]


def test_an_unreadable_inventory_costs_the_pass_and_nothing_else(env, capsys):
    listed(env)
    env.api.put(G, ghsa_json(G))
    env.config.catalog_known.write_text("{")
    env.collector([finding(fid="GHSA-mnop-qrst-uvwx")])
    relay = run(env, LATER)
    assert [b.id for b in feed(relay)] == ["GHSA-mnop-qrst-uvwx"] and GH + G not in env.api.calls[1:]
    assert "known.json unreadable" in capsys.readouterr().err.replace(env.config.catalog_known.name, "known.json")


def test_the_inventory_is_read_with_the_ledger_lock_free(env, monkeypatch):
    listed(env)
    seen = []
    real = catalog.inventory

    def inventory(path):
        with Ledger(env.config.ledger):  # free: the run has not taken it yet
            seen.append(path.name)
        return real(path)
    monkeypatch.setattr(catalog, "inventory", inventory)
    run(env, LATER)
    assert seen == [env.config.catalog_known.name]


def test_a_root_that_fails_to_send_is_the_journals_and_is_planned_once(env):
    listed(env)
    env.api.put(G, ghsa_json(G))
    code, _, relay = env.run(now=LATER, catalog_channel=CATALOG, relay=FakeRelay("fail"))
    assert code == 1 and len(env.state()["outbox"]) == 1
    relay = run(env, LATER + HOUR)
    assert [b.level for b in feed(relay)] == ["high"] and len(env.ledger()[0]) == 1


def test_at_most_two_roots_a_run(env):
    listed(env, *FIVE)
    env.api.default = lambda i: ghsa_json(i)
    assert len(feed(run(env, LATER))) == 2


def test_a_refused_root_is_withheld_and_nothing_is_planned_while_it_waits(env):
    listed(env)
    env.api.put(G, ghsa_json(G))
    code, _, relay = env.run(now=LATER, catalog_channel=CATALOG, relay=FakeRelay("refuse"))
    assert code == 0 and len(env.state()["withheld"]) == 1 and env.ledger()[0] == []
    assert run(env, LATER + HOUR).calls == [] and len(env.state()["withheld"]) == 1
    relay = run(env, LATER + 3 * DAY + HOUR)  # jsje: dropped after three days, and planned anew by the pass alone
    assert [b.level for b in feed(relay)] == ["high"] and env.state()["withheld"] == []


# ---------------------------------------------------------------- what else a source says


def test_a_cve_only_the_reading_names_finds_its_thread(env):
    """GitHub assigned a CVE since the notice was listed, and a thread carries that CVE.
    Neither the block nor the page states it; the reading does."""
    before = listed(env)
    adv = schema.validate({**inventory(env)["known"][KEY], "id": "CVE-2026-0777", "aliases": [], "level": "high"})
    with Ledger(env.config.ledger) as led:
        led.record_root(adv, "f" * 64, {"feed": "f" * 64}, scope="Claude Code", exploited=False, now=T0)
    env.api.put(G, ghsa_json(G, cve="CVE-2026-0777"))
    relay = run(env, LATER)
    assert feed(relay) == [] and len(env.ledger()[0]) == 1 and same(env) == before


def test_a_notice_that_holds_a_second_advisory_is_not_raised(env):
    """Two advisories one release fixes are one notice (faxq). A root for the first
    would take the notice's inventory key and leave the second with no entry."""
    G2 = "GHSA-mnop-qrst-uvwx"
    before = listed(env, note(), note(G2))
    (block,) = inventory(env)["known"].values()
    assert {block["id"], *block["aliases"]} == {G, G2}
    env.api.default = lambda i: ghsa_json(i)
    quiet(env, before)


def test_a_later_block_with_a_later_date_never_makes_an_old_notice_young(tmp_path):
    def block(when, posted):
        return {"id": G, "aliases": [], "level": "notice", "advisory_severity": None, "title": "t",
                "products": [{"name": "Claude Code", "ecosystem": "claude-code", "affected": None, "fixed": None}],
                "actions": [], "sources": [{"url": REPO + G, "published_at": when}],
                "posted_by": "relay-bot", "posted_at": posted, "expires_at": None}
    path = tmp_path / "known.json"
    old = block("2026-10-01T00:00:00Z", T0)
    catalog.remember(path, {KEY: old}, 1, {KEY: T0})
    born = catalog.published(old)
    assert catalog.inventory(path)[1:] == ({KEY: T0}, {KEY: born})
    for at, later in ((2, block("2026-11-04T00:00:00Z", T0 + DAY)), (3, block(None, T0 + 2 * DAY))):
        catalog.remember(path, {KEY: later}, at, {KEY: T0 + DAY})
        assert catalog.inventory(path) == ({KEY: later}, {KEY: T0}, {KEY: born})
    # a source under another URL dates the advisory too: a vendor's page confirms it by its text
    assert catalog.published({**old, "sources": [{"url": REPO + G, "published_at": "2026-11-04"},
                                                 {"url": REPO + "GHSA-mnop-qrst-uvwx", "published_at": "2026-10-01T00:00:00Z"}]}) == born


def test_two_notices_whose_readings_name_one_cve_post_one_root(env):
    """Neither page states the CVE; both reviewed entries name it. The first root keeps
    it among its thread's ids, so the second notice finds a thread."""
    G2 = "GHSA-mnop-qrst-uvwx"
    listed(env, note(), note(G2, fixed="2.2.0"))
    env.api.default = lambda i: ghsa_json(i, cve="CVE-2026-0777")
    assert len(feed(run(env, LATER))) == 1
    assert feed(run(env, LATER + HOUR)) == [] and len(env.ledger()[0]) == 1


def test_a_notice_with_an_end_is_never_rated_again(env):
    before = listed(env)
    doc = inventory(env)
    doc["known"][KEY]["expires_at"] = LATER + DAY
    env.config.catalog_known.write_text(json.dumps(doc))
    env.api.put(G, ghsa_json(G))
    n = len(env.api.calls)
    relay = run(env, LATER)  # the catalog posts the edited block; the pass asks for nothing
    assert feed(relay) == [] and env.api.calls[n:] == [] and same(env) == before


def test_a_file_from_before_the_maps_keeps_its_blocks_date(tmp_path):
    def block(when):
        return {"id": G, "aliases": [], "level": "notice", "advisory_severity": None, "title": "t",
                "products": [{"name": "Claude Code", "ecosystem": "claude-code", "affected": None, "fixed": None}],
                "actions": [], "sources": [{"url": REPO + G + "/", "published_at": when}],
                "posted_by": "relay-bot", "posted_at": T0, "expires_at": None}
    path = tmp_path / "known.json"
    old = block("2026-10-01T00:00:00Z")
    inputs.write_json(path, {"v": 1, "known": {KEY: old}, "at": {KEY: 1}})
    catalog.remember(path, {KEY: block("2026-11-04T00:00:00Z")}, 2)
    assert catalog.inventory(path)[2] == {KEY: catalog.published(old)}


def test_the_date_kept_does_not_depend_on_the_order_two_passes_merge_in(tmp_path):
    def block(when, posted):
        return {"id": G, "aliases": [], "level": "notice", "advisory_severity": None, "title": "t",
                "products": [{"name": "Claude Code", "ecosystem": "claude-code", "affected": None, "fixed": None}],
                "actions": [], "sources": [{"url": REPO + G, "published_at": when}],
                "posted_by": "relay-bot", "posted_at": posted, "expires_at": None}
    old, new = block("2026-10-01T00:00:00Z", T0), block("2026-11-04T00:00:00Z", T0 + DAY)
    got = []
    for n, order in enumerate((((old, 1), (new, 2)), ((new, 2), (old, 1)))):
        path = tmp_path / f"known{n}.json"
        for b, at in order:
            catalog.remember(path, {KEY: b}, at)
        got.append(catalog.inventory(path))
    assert got[0] == got[1] == ({KEY: new}, {}, {KEY: catalog.published(old)})
    path = tmp_path / "gone.json"  # a withdrawal still wins over an older snapshot merged after it
    catalog.remember(path, {KEY: None}, 2)
    catalog.remember(path, {KEY: old}, 1)
    assert catalog.inventory(path) == ({}, {}, {})


def test_the_inventory_is_one_read_of_the_file(tmp_path, monkeypatch):
    path = tmp_path / "known.json"
    inputs.write_json(path, {"v": 1, "known": {}, "at": {}})
    reads, real = [], inputs.read_regular_json
    monkeypatch.setattr(inputs, "read_regular_json", lambda *a: reads.append(a) or real(*a))
    assert catalog.inventory(path) == ({}, {}, {}) and len(reads) == 1


def test_the_advisorys_own_page_is_read_first_of_a_notices_sources(env):
    """Two other sources stand before the advisory's page; two pages are read a notice."""
    listed(env)
    doc = inventory(env)
    others = [{"url": REPO + i, "published_at": None} for i in ("GHSA-mnop-qrst-uvwx", "GHSA-qqqq-rrrr-ssss")]
    doc["known"][KEY]["sources"] = others + doc["known"][KEY]["sources"]
    schema.validate(doc["known"][KEY])
    env.config.catalog_known.write_text(json.dumps(doc))
    for o in others:
        env.pages.put(o["url"], "", 500)
    env.api.put(G, ghsa_json(G))
    assert [b.level for b in feed(run(env, LATER))] == ["high"]


def test_a_reading_too_large_for_a_claim_posts_no_root_from_the_pass(env):
    before = listed(env)
    many = [("npm", "@anthropic-ai/claude-code", "< 2.1.0", "2.1.0"),
            *(("npm", f"some-other-package-number-{n:03d}", "< 1.0.0", "1.0.0") for n in range(40))]
    env.api.put(G, ghsa_json(G, packages=many))
    quiet(env, before)


# ---------------------------------------------------------------- ai-tools-alerts#92pz: a CVE-first notice

CVE, R = "CVE-2026-0001", "anthropics/claude-code"


def listed_cve(env):
    """The live case's shape: a notice whose first id is a CVE and whose page is the
    vendor's GHSA, which the database lacks; listed and forgotten."""
    env.api.put(G, 404)
    return listed(env, note(fid=CVE))


def test_a_listed_cve_first_notice_is_raised_from_the_vendors_entry_that_names_the_cve(env):
    from advisories import repo_json
    from test_advisory_recompute import member_cve
    listed_cve(env)
    env.api.put_repo(R, G, repo_json(G, R, cve=CVE))
    (root,) = feed(run(env, LATER))
    assert (root.id, root.level, list(root.aliases)) == (CVE, "high", [G])
    (e,) = env.ledger()[0]
    assert e["level"] == "high" and e["floor"] == "notice"
    said = __import__("aitools_alerts.wire", fromlist=["wire"]).claim_of({"tags": [["claim", e["claim"]]]})
    assert (said["id"], said["level"], said["fields"]["repository"]) == (G, "high", R)
    assert member_cve(env, e)["result"] == "confirmed"
    assert inventory(env)["known"][f"Claude Code|{CVE.lower()}"]["level"] == "high"
    assert run(env, LATER + HOUR).calls == []


@pytest.mark.parametrize("case", ["another cve", "no cve", "no entry", "the database holds the alias"])
def test_a_listed_cve_first_notice_is_left_without_the_vendors_tie(env, case):
    """An entry that names another CVE or none ties nothing; and a database entry for the
    alias is outside this pass, as it was before."""
    from advisories import repo_json
    before = listed_cve(env)
    if case == "the database holds the alias":
        env.api.put(G, ghsa_json(G, cve=CVE))
    elif case != "no entry":
        env.api.put_repo(R, G, repo_json(G, R, cve="CVE-2026-0002" if case == "another cve" else None))
    quiet(env, before)


def test_a_listed_cve_first_notice_with_two_eligible_aliases_is_left_and_asks_nothing(env):
    """``_listed``: with two GHSA aliases a member's check asks a repository for, the pass
    takes neither: the notice is not selected, so no request is made for it."""
    from types import SimpleNamespace
    from aitools_alerts.poster import catalog, main
    g2 = "GHSA-2222-2222-2222"
    asked = []
    me = SimpleNamespace(_repos=lambda name: asked.append(name) or (R,), now=LATER, _free=lambda scope, ids: True)

    def pick(aliases):
        adv = {"id": CVE, "aliases": aliases, "level": "notice", "products": [{"name": "Claude Code"}],
               "posted_at": T0, "expires_at": None}
        return main.Run._listed(me, catalog.key("Claude Code", CVE), adv, T0, T0, 90 * 86400)
    assert pick([G, g2]) is None and pick([]) is None and asked == ["Claude Code"] * 2
    got = pick([G])
    assert got is not None and got[2] == G  # the control: one alias is taken, and is the id asked for
