"""The recompute judges threads by GitHub's and OSV's advisory responses
(ai-tools-alerts#3qyq): a failed read is unknown, a source that cannot lower lowers
nothing, an alias counts only when the source ties it, and ny5g's rules for a
lowering hold. Unit tests of ``recompute.support`` and ``judge``, then ``main.run``
one run an hour with the fake relay, KEV fetch and advisory API."""

import json

import pytest

from aitools_alerts import ruleset, schema, verify, wire
from aitools_alerts.poster import inputs, recompute, sources
from aitools_alerts.poster.ledger import Entry

from advisories import REPOS, Api, ghsa_json, osv_json, plain, repo_json
from test_main import FakeKEV, T0, env, finding, kev_item  # noqa: F401  (env is a fixture)
from test_recompute import catalog, kc, levels

HOUR, DAY = 3600, 86400
G, G2, CVE, MAL = "GHSA-abcd-efgh-ijkl", "GHSA-mnop-qrst-uvwx", "CVE-2026-0001", "MAL-2026-1"
RS = ruleset.load()
CLAUDE = next(e for e in schema.load_scope() if e.name == "Claude Code")
WEAK = dict(cwes=())  # a reviewed advisory with no weakness the rules name: a notice
NO_FIX = [("npm", "@anthropic-ai/claude-code", "<= 9.9.9", None)]
NPM_FIXED = ("npm", "@anthropic-ai/claude-code", "< 2.1.0", "2.1.0")
WHEN = "2026-11-06T00:00:00Z"


def thread(ids=(G,), level="high", exploited=False, actions=(), **more):
    adv = {"id": ids[0], "aliases": list(ids[1:]), "level": level, "advisory_severity": None, "title": "t",
           "products": [{"name": "Claude Code", "ecosystem": "claude-code", "affected": None, "fixed": "2.1.0"}],
           "actions": list(actions), "sources": [{"url": "https://github.com/advisories/" + G, "published_at": None}],
           "posted_by": "relay-bot", "posted_at": 1, "expires_at": None}
    return Entry(root_event_id="a" * 64, channel_ids={"feed": "a" * 64}, level=level, aliases=list(ids),
                 posted_at=1, last_change=1, scope="Claude Code", exploited=exploited, advisory=adv, replies=[],
                 **{"root_fixed": "2.1.0", "floor": "notice", **more})


def reads(**answers):
    return sources.Reader(Api(**{k.replace("_", "-"): v for k, v in answers.items()})).read


def support(entry, read, cat=None):
    copy = kc(cat, "ok", recompute.new_state(), 0) if cat else None
    return recompute.support(entry, CLAUDE, copy, RS, read)


# ---------------------------------------------------------------- support


def test_an_unread_advisory_id_is_unknown():
    for extra in (G, MAL, "LEAD-162d5e0f15f7"):
        assert support(thread((CVE, extra)), None, catalog("v"))[1] is False
    assert support(thread(), lambda i: None) == (ruleset.NONE, False, set(), set(), False)
    assert support(thread(), reads(**{G: 404})) == (ruleset.NONE, False, set(), set(), False)
    assert recompute.judged(thread()) and recompute.judged(thread((CVE,), exploited=True))
    assert not recompute.judged(thread((CVE,)))  # no source a lowering could rest on


def test_a_first_ghsa_read_is_the_threads_level():
    assert support(thread(), reads(**{G: ghsa_json(G)})) == ("high", True, set(), set(), False)
    assert support(thread(), reads(**{G: ghsa_json(G, **WEAK)}))[:2] == ("notice", True)
    assert support(thread(), reads(**{G: ghsa_json(G, withdrawn_at=WHEN)}))[:2] == (ruleset.NONE, True)
    key = thread(("GHSA-ABCD-efgh-ijkl:claude-code",))  # a thread key: its slug dropped, its id as the API writes it
    assert support(key, reads(**{G: ghsa_json(G)}))[:2] == ("high", True)


def test_a_tied_reviewed_read_counts_and_an_untied_one_does_not():
    e, cat = thread((CVE, G)), catalog("v")
    assert support(e, reads(**{G: ghsa_json(G, cve=CVE)}), cat) == ("high", True, set(), {CVE}, False)
    assert support(e, reads(**{G: ghsa_json(G)}), cat)[:2] == (ruleset.NONE, False)  # it does not name the CVE
    assert support(e, reads(**{G: ghsa_json(G, cve="CVE-2026-0002")}), cat)[:2] == (ruleset.NONE, False)
    unreviewed = ghsa_json(G, cve=CVE, type="unreviewed", repo=None)  # no authority about which ids are one advisory
    assert support(e, reads(**{G: unreviewed}), cat)[:2] == (ruleset.NONE, False)
    assert support(e, reads(**{G: ghsa_json(G, cve=CVE)}), None)[:2] == ("high", False)  # a CVE needs the KEV copy


def test_a_first_ghsa_names_what_else_is_read():
    first = ghsa_json(G, cve=CVE, identifiers=[MAL], **WEAK)
    read = reads(**{G: first, MAL: osv_json(MAL)})
    assert support(thread(), read, catalog("v")) == ("high", True, set(), {CVE}, False)  # OSV's entry gives the high
    assert support(thread(), reads(**{G: first}), catalog("v"))[:2] == ("notice", False)  # the named entry unread
    assert support(thread(), read, catalog("v", CVE)) == ("critical", True, {CVE}, set(), False)  # the named CVE, in KEV
    assert support(thread(), read, None)[:2] == ("high", False)
    four = ghsa_json(G, identifiers=[f"MAL-2026-{n}" for n in range(4)], **WEAK)
    assert support(thread(), reads(**{G: four}))[1] is False  # more than a member reads


def test_an_id_a_member_never_reads_raises_nothing():
    """A member's check reads three ids beside the first. A fourth the response names,
    or a fourth advisory alias of a CVE thread, is not counted: its level could never
    be confirmed. Nor is an id the ledger holds and the thread never published."""
    mals = [f"MAL-2026-{n}" for n in range(4)]
    first = ghsa_json(G, identifiers=mals, **WEAK)
    quiet = {m: osv_json(m, packages=[("npm", "left-pad")]) for m in mals[:3]}
    read = sources.Reader(Api(**{G: first, **quiet, mals[3]: osv_json(mals[3])})).read
    assert read(mals[3]).support["Claude Code"][0] == "high"  # the fourth alone would raise
    assert support(thread(level="notice"), read)[:2] == ("notice", False)
    late = ghsa_json(G, cve=CVE, identifiers=["CVE-2026-0002", "CVE-2026-0003", "CVE-2026-0004"], **WEAK)
    got = support(thread(level="notice"), reads(**{G: late}), catalog("v", "CVE-2026-0004"))
    assert got == ("notice", False, set(), {CVE, "CVE-2026-0002", "CVE-2026-0003"}, False)  # KEV lists the fourth: unread
    ghsas = [f"GHSA-aaaa-bbbb-cc{n:02d}" for n in range(4)]
    answers = {g: ghsa_json(g, cve=CVE, type="malware" if g == ghsas[3] else "reviewed", **WEAK) for g in ghsas}
    e = thread((CVE, *ghsas), level="notice")
    assert support(e, sources.Reader(Api(**answers)).read, catalog("v"))[:2] == (ruleset.NONE, False)
    unpublished = thread((CVE,), level="notice")
    unpublished.aliases.append(ghsas[3])  # the ledger's identity set holds it; no post ever named it
    assert support(unpublished, sources.Reader(Api(**answers)).read, catalog("v"))[:2] == (ruleset.NONE, False)


def test_a_ghsa_first_thread_whose_alias_the_first_read_does_not_name_is_unknown():
    assert support(thread((G, G2)), reads(**{G: ghsa_json(G), G2: ghsa_json(G2, type="malware")}))[:2] == ("high", False)
    # a CVE the bot lists beside it: KEV's listing lends nothing and its absence proves nothing
    lone = reads(**{G: ghsa_json(G)})
    assert support(thread((G, CVE)), lone, catalog("v", CVE)) == ("high", False, set(), set(), False)
    assert support(thread((G, CVE)), lone, catalog("v")) == ("high", False, set(), set(), False)


def test_a_class_that_cannot_lower_makes_the_read_unknown():
    gone = ghsa_json(G, type="unreviewed", repo=None, withdrawn_at=WHEN)
    assert support(thread(), reads(**{G: gone})) == (ruleset.NONE, False, set(), set(), False)
    live = ghsa_json(G, type="unreviewed", repo=None)  # its notice is not counted either
    assert support(thread(), reads(**{G: live})) == (ruleset.NONE, False, set(), set(), False)
    other = ghsa_json(G, type="unreviewed", repo=None, packages=[("npm", "left-pad", "< 1", "1")])
    assert support(thread(), reads(**{G: other}))[1] is False  # silent about the product, and no authority
    silent = ghsa_json(G, packages=[("npm", "left-pad", "< 1", "1")])
    assert support(thread(), reads(**{G: silent}))[:2] == (ruleset.NONE, True)  # a reviewed one that no longer names it
    own = ghsa_json(G, type="unreviewed", withdrawn_at=WHEN)  # the vendor's own repository: the ruleset lets it lower
    assert support(thread(), reads(**{G: own}))[:2] == (ruleset.NONE, True)


def test_stop_using_comes_from_the_read():
    stop = [{"verb": "stop_using", "target": "Claude Code", "value": None}]
    e = thread(level="notice", actions=stop)
    found, known, _, _, says = support(e, reads(**{G: ghsa_json(G, type="malware", packages=NO_FIX)}))
    assert (found, known, says) == ("critical", True, True)
    assert recompute.held(e, CLAUDE, "critical", RS, True) == "critical"
    assert recompute.held(e, CLAUDE, "critical", RS) == "high"  # nothing says so now: the action is not complete
    up = [{"verb": "upgrade", "target": "Claude Code", "value": "2.1.0"}]
    assert recompute.held(thread(level="notice", actions=up), CLAUDE, "critical", RS) == "critical"  # its root's fix
    assert recompute.held(thread(level="notice"), CLAUDE, "critical", RS, True) == "high"  # no action published at all
    patched = support(e, reads(**{G: ghsa_json(G, type="malware")}))
    assert patched[0] == "critical" and patched[4] is False  # a patched version: the upgrade completes it, not stop_using


# ---------------------------------------------------------------- judge


def hourly(entry, read, n, st=None, cat=lambda h: None):
    st = st if st is not None else recompute.new_state()
    out = []
    for h in range(n + 1):
        c = cat(h)
        copy = kc(c, "ok", st, h * HOUR) if c else None
        out.append(recompute.judge(entry, CLAUDE, copy, RS, st, h * HOUR, read))
    return out, st


def test_a_thread_never_marked_exploited_needs_no_kev_sighting():
    read = reads(**{G: ghsa_json(G, cve=CVE, **WEAK)})
    got, st = hourly(thread((G, CVE)), read, 24, cat=lambda h: catalog(f"v{h // 6 + 1}"))
    assert got[:24] == [None] * 24 and got[24] == ("due", "notice")
    # one catalog version throughout: a thread KEV never listed does not wait for another
    assert hourly(thread((G, CVE)), read, 24, cat=lambda h: catalog("v1"))[0][24] == ("due", "notice")
    assert hourly(thread((G, CVE), exploited=True), read, 30, cat=lambda h: catalog(f"v{h // 6 + 1}"))[0] == [None] * 31
    assert hourly(thread(), reads(**{G: ghsa_json(G, **WEAK)}), 24)[0][24] == ("due", "notice")  # no CVE: no KEV copy needed
    assert st["dwell"]["a" * 64]["version"] is not None


def test_a_kev_listing_is_remembered_whether_or_not_a_level_changes():
    read = reads(**{G: ghsa_json(G, cve=CVE, type="malware", packages=NO_FIX)})
    stop = [{"verb": "stop_using", "target": "Claude Code", "value": None}]
    e, st = thread((G, CVE), level="critical", actions=stop), recompute.new_state()
    cut = {**catalog("v1", CVE), "count": 1}  # not complete: it lists the CVE all the same
    assert recompute.judge(e, CLAUDE, kc(cut, "ok", st, 0), RS, st, 0, read) is None
    assert st["exploited"] == {"a" * 64: [CVE]} and st["listed"] == {}  # listed, never by a complete copy
    weak = reads(**{G: ghsa_json(G, cve=CVE, **WEAK)})
    got, _ = hourly(e, weak, 60, st, cat=lambda h: catalog(f"v{h // 6 + 2}"))
    assert got == [None] * 61  # the absence proves nothing: no complete copy ever listed it
    fresh, _ = hourly(e, weak, 24, cat=lambda h: catalog(f"v{h // 6 + 2}"))
    assert fresh[24] == ("due", "notice")  # the same thread had KEV never listed it


def test_a_cve_the_advisory_stops_naming_and_a_kev_outage_lower_nothing():
    """A GHSA thread with no CVE of its own; its response names a CVE that KEV lists.
    Then the response stops naming it. The thread rested on KEV: with the CVE no longer
    judged it is unknown, with or without a catalog, and no run stops on it."""
    e, st = thread(level="critical", actions=[{"verb": "upgrade", "target": "Claude Code", "value": "2.1.0"}]), \
        recompute.new_state()
    named = reads(**{G: ghsa_json(G, cve=CVE, **WEAK)})
    assert recompute.judge(e, CLAUDE, kc(catalog("v1", CVE), "ok", st, 0), RS, st, 0, named) is None
    assert st["exploited"] == {"a" * 64: [CVE]}
    silent = reads(**{G: ghsa_json(G, **WEAK)})
    info = {}
    assert recompute.judge(e, CLAUDE, kc(catalog("v2"), "ok", st, HOUR), RS, st, HOUR, silent, info) is None
    assert info["known"] is False and st["dwell"] == {}
    for h in range(2, 60):  # KEV down, then back with later catalogs: never due, never an exception
        copy = None if h < 30 else kc(catalog(f"v{h}"), "ok", st, h * HOUR)
        assert recompute.judge(e, CLAUDE, copy, RS, st, h * HOUR, silent) is None
    marked = thread(level="critical", exploited=True, actions=e.advisory["actions"])  # the ledger's mark alone,
    fresh = recompute.new_state()  # the recompute file lost: still no CVE to judge, still unknown
    assert hourly(marked, silent, 30, fresh, cat=lambda h: catalog(f"v{h // 6 + 1}"))[0] == [None] * 31


def test_a_patched_version_ends_what_stop_using_completed():
    """Posted at critical with stop_using, no fix. The advisory then states a patched
    version: the ruleset still gives critical, but nothing completes it now (the thread
    has no upgrade to offer), and a member's check of the same response finds high.
    The level falls to high after the day; with the advisory unread it stands."""
    stop = [{"verb": "stop_using", "target": "Claude Code", "value": None}]
    e = thread(level="critical", actions=stop, root_fixed="")
    patched = reads(**{G: ghsa_json(G, type="malware")})
    got, _ = hourly(e, patched, 24)
    assert got[:24] == [None] * 24 and got[24] == ("due", "high")
    assert hourly(e, reads(**{G: ghsa_json(G, type="malware", packages=NO_FIX)}), 30)[0] == [None] * 31
    assert hourly(e, reads(**{G: 503}), 30)[0] == [None] * 31
    rec = verify._record(RS, "ghsa", [patched(G).fields], [], None, 0)
    member = verify.judge("critical", "Claude Code", [rec], True, RS, [("stop_using", "Claude Code", None)], None)
    assert (member["result"], member["source"]) == ("contradicted", "high")


def test_a_raise_needs_no_complete_read_and_ends_a_wait():
    e, st = thread(level="notice"), recompute.new_state()
    assert recompute.judge(e, CLAUDE, None, RS, st, 0, reads(**{G: ghsa_json(G)})) == ("raise", "high")
    info = {}
    recompute.judge(thread(), CLAUDE, None, RS, st, 0, reads(**{G: 429}), info)
    assert info == {"known": False, "listed": set(), "readings": []}  # hh5s: an unread source gives no reading


def test_states_written_before_this_change_still_load(tmp_path):
    old = {k: v for k, v in recompute.new_state().items() if k != "exploited"}
    old["dwell"] = {"a" * 64: {"level": "high", "version": "2026.11.24", "last": 5, "held": 7}}
    inputs.write_json(tmp_path / "s.json", old)
    st, replaced = recompute.load(tmp_path / "s.json")
    assert not replaced and st["exploited"] == {} and st["dwell"] == old["dwell"]
    st["dwell"]["a" * 64]["version"] = None  # a thread with no CVE has no catalog version to wait on
    st["exploited"] = {"a" * 64: [CVE]}
    recompute.save(tmp_path / "s.json", st)
    assert recompute.load(tmp_path / "s.json") == (st, False)
    for bad in ({**st, "exploited": ["a" * 64]}, {**st, "exploited": None}, {**st, "exploited": {"a": []}},
                {**st, "dwell": {"a" * 64: {"level": "high", "version": "x", "last": 5, "held": 7}}},
                {**st, "dwell": {"a" * 64: {"level": "high", "last": 5, "held": 7}}}):
        inputs.write_json(tmp_path / "s.json", bad)
        assert recompute.load(tmp_path / "s.json")[1] is True


# ---------------------------------------------------------------- through main.run


def post(env, fid=G, fixed="2.1.0", at=0, **api):
    """A thread at high from the advisory's fields, its prose a notice (so it can fall)."""
    env.api.put(fid, ghsa_json(fid, **api))
    env.collector([finding(fid=fid, severity="moderate", fixed=fixed)])
    return run(env, at)


def run(env, hour, **kw):
    code, summary, relay = env.run(now=T0 + hour * HOUR, **kw)
    assert code == 0, summary
    return relay


def hours(env, first, last, **kw):
    """Hourly runs from ``first`` to ``last`` inclusive: [(hour, level)] sent in feed."""
    return [(h, b["level"]) for h in range(first, last + 1) for b in levels(run(env, h, **kw))]


def entries(env):
    return env.ledger()[0]


def state(env):
    return recompute.load(env.config.recompute_state)[0]


def test_a_vendor_advisory_posts_at_high_from_its_fields(env):
    relay = post(env)
    (e,) = entries(env)
    assert e["level"] == "high" and e["floor"] == "notice" and [c[0] for c in relay.calls if c[1] is None] == ["feed"]
    assert env.api.calls == ["https://api.github.com/advisories/" + G]  # one request: admission's read serves the recompute


FAILURES = [302, 403, 404, 429, 503, OSError("timed out"), b"{", b'{"ghsa_id": 1, "ghsa_id": "GHSA-abcd-efgh-ijkl"}',
            ghsa_json(G2, **WEAK), b" " * (verify.LIMITS["ghsa"] + 1)]


@pytest.mark.parametrize("answer", FAILURES, ids=lambda a: str(a)[:20])
def test_a_failed_read_lowers_nothing_starts_no_wait_and_adds_no_time(env, answer):
    """A 404 and a 429 from the advisory endpoint each lower nothing (acceptance), like
    every other answer that is not a whole 200 for this id: with no wait running, and
    inside one."""
    post(env)
    env.api.put(G, answer)
    assert hours(env, 1, 3) == [] and state(env)["dwell"] == {}
    env.api.put(G, ghsa_json(G, **WEAK))
    assert hours(env, 4, 6) == []
    root = entries(env)[0]["root_event_id"]
    assert state(env)["dwell"][root]["held"] == 2 * HOUR
    env.api.put(G, answer)
    assert hours(env, 7, 34) == []  # 27 more hours of it: were they counted, it would have fallen at 28
    wait = state(env)["dwell"][root]
    assert wait["held"] == 2 * HOUR and wait["last"] is None and entries(env)[0]["level"] == "high"


def test_a_failed_read_inside_a_wait_costs_its_two_hours(env):
    post(env)
    env.api.put(G, ghsa_json(G, **WEAK))
    assert hours(env, 1, 20) == []
    env.api.put(G, 429)
    assert hours(env, 21, 21) == []
    env.api.put(G, ghsa_json(G, **WEAK))
    assert hours(env, 22, 26) == [] and hours(env, 27, 30) == [(27, "notice")]  # 19 hours held, then five more


def test_a_reviewed_advisory_that_stops_supporting_high_lowers_once(env):
    post(env)
    env.api.put(G, ghsa_json(G, **WEAK))
    assert hours(env, 1, 24) == []
    relay = run(env, 25)
    assert levels(relay) == [{"level": "notice"}] and len([c for c in relay.calls if c[1] is not None]) == 1
    (e,) = entries(env)
    assert e["level"] == "notice" and e["lowered"] is True
    assert hours(env, 26, 60) == []


def test_a_field_that_toggles_hourly_moves_nothing(env):
    """Acceptance: an advisory whose severity toggles hourly produces at most three replies
    in a week. The severity word sets no level (9kgk); neither does a weakness that comes
    and goes every hour: none here."""
    post(env)
    sent = []
    for h in range(1, 7 * 24 + 1):
        env.api.put(G, ghsa_json(G, severity="low" if h % 2 else "critical", cwes=() if h % 2 else ("CWE-78",)))
        sent += hours(env, h, h)
    assert sent == [] and entries(env)[0]["level"] == "high"


def test_a_field_that_toggles_every_two_days_sends_at_most_three_in_any_week(env):
    post(env)
    sent = []
    for h in range(1, 16 * 24 + 1):
        env.api.put(G, ghsa_json(G, cwes=() if (h // 48) % 2 == 0 else ("CWE-78",)))
        sent += hours(env, h, h)
    assert sent[:2] == [(25, "notice"), (48, "high")]  # down after a day, up in the run that reads it
    assert all(sum(a <= h < a + 7 * 24 for h, _ in sent) <= 3 for a in range(16 * 24))
    assert len(sent) <= 5 and [lv for _, lv in sent][2:3] in ([], ["notice"])


def test_a_withdrawn_unreviewed_advisory_lowers_nothing(env):
    """Acceptance. An unreviewed advisory outside the vendor's repository is a source its
    subject's attacker can write: its withdrawal justifies no lowering, however long."""
    post(env)
    env.api.put(G, ghsa_json(G, type="unreviewed", repo=None, withdrawn_at=WHEN))
    assert hours(env, 1, 50) == [] and state(env)["dwell"] == {} and entries(env)[0]["level"] == "high"


def test_a_withdrawn_reviewed_advisory_with_another_reading_lowers_to_notice_and_stays(env):
    """A withdrawn advisory moves its thread to the state ``withdrawn`` (ai-tools-alerts#kk2q,
    tests/poster/test_withdrawn_state.py) only when every reading counted states the
    withdrawal. Beside one that does not, it is a lowering to notice, as before."""
    post(env, identifiers=("MAL-2026-1",))
    env.api.put("MAL-2026-1", osv_json("MAL-2026-1", packages=(("npm", "left-pad"),)))
    env.api.put(G, ghsa_json(G, withdrawn_at=WHEN, identifiers=("MAL-2026-1",)))
    assert hours(env, 1, 60) == [(25, "notice")]
    (e,) = entries(env)
    assert e["level"] == "notice" and e["advisory"]["level"] == "notice" and "withdrawn" not in e


def test_kev_listing_a_critical_thread_is_remembered_and_its_later_absence_lowers_nothing(env):
    env.api.put(G, ghsa_json(G, cve=CVE, type="malware", packages=NO_FIX))
    env.collector([finding(fid=G, severity="moderate", fixed=None, aliases=[CVE])])
    run(env, 0)
    (e,) = entries(env)
    assert e["level"] == "critical" and CVE in e["aliases"] and e["exploited"] is False
    old = {**kev_item(CVE), "dateAdded": "2026-09-01"}  # before the watermark: no candidate, only the recompute
    relay = run(env, 1, kev=FakeKEV(catalog={**catalog("v1", old), "count": 1}))  # a cut copy that lists it
    assert relay.calls == [] and state(env)["exploited"] == {e["root_event_id"]: [CVE]}
    assert entries(env)[0]["exploited"] is True  # the ledger says so from the end of that run
    env.api.put(G, ghsa_json(G, cve=CVE, **WEAK))
    sent = [x for h in range(2, 32) for x in levels(run(env, h, kev=FakeKEV(catalog=catalog(f"v{h // 6 + 2}"))))]
    env.config.recompute_state.unlink()  # the recompute file lost: the ledger's mark still governs
    sent += [x for h in range(32, 62) for x in levels(run(env, h, kev=FakeKEV(catalog=catalog(f"v{h // 6 + 2}"))))]
    assert sent == [] and entries(env)[0]["level"] == "critical"


def test_a_named_mal_id_is_read_from_osv_and_its_support_holds_the_level(env):
    post(env)
    env.api.put(G, ghsa_json(G, identifiers=[MAL], **WEAK))
    env.api.put(MAL, osv_json(MAL))
    assert hours(env, 1, 30) == [] and state(env)["dwell"] == {}  # OSV's entry supports high: nothing to lower
    assert env.api.calls.count("https://api.osv.dev/v1/vulns/" + MAL) == 30
    env.api.put(MAL, 404)
    assert hours(env, 31, 60) == [] and state(env)["dwell"] == {}  # unread: unknown, never "gone"
    env.api.put(MAL, osv_json(MAL, withdrawn="2026-11-07T00:00:00Z"))
    assert hours(env, 61, 90) == [(85, "notice")]


def threads(env, n, **api):
    """n threads at high, each its own advisory and its own release (faxq), over as many
    runs as admission's ten reads a run need. Returns (their ids, the next hour)."""
    ids = [f"GHSA-aaaa-bbbb-cc{k:02d}" for k in range(n)]
    for i in ids:
        env.api.put(i, ghsa_json(i, **api))
    env.collector([finding(fid=i, severity="moderate", fixed=f"2.2.{k}") for k, i in enumerate(ids)])
    h = 0
    while len(entries(env)) < n:
        run(env, h)
        h += 1
        assert h <= n
    assert all(e["level"] == "high" for e in entries(env))
    return ids, h


def test_reads_that_keep_failing_do_not_keep_another_thread_unread(env):
    """Fourteen threads share the ten requests of their lane; thirteen answer 404 for ever.
    A 404 from the database costs a second request, to the vendor's repository (m50q), so
    five threads are asked for a run. The order starts one thread further on each hour, so
    in fourteen hours every thread has been asked for, and the one whose advisory comes to
    support critical is raised whichever place it holds."""
    ids, h = threads(env, 14)
    for i in ids:
        env.api.put(i, 404)
    asked, per_run = set(), []
    for k in range(h, h + 14):
        before = len(env.api.calls)
        assert levels(run(env, k)) == []
        assert len(env.api.calls) - before == sources.LANE_READS
        now = {u.rsplit("/", 1)[1] for u in env.api.calls[before:]}
        per_run.append(len(now))
        asked |= now
    assert per_run == [5] * 14 and asked == set(ids)  # a fixed order would leave nine never asked
    target = ids[-1]
    skipped = [k for k in range(h + 14, h + 28) if target not in _asked_in(env, k)]
    assert len(skipped) == 9  # nine hours in fourteen it is past the fifth place
    env.api.put(target, ghsa_json(target, type="malware"))
    raised = [k for k in range(h + 28, h + 42) if levels(run(env, k)) == [{"level": "critical"}]]
    assert len(raised) == 1 and [e["level"] for e in entries(env)].count("critical") == 1


def _asked_in(env, hour):
    before = len(env.api.calls)
    run(env, hour)
    return {u.rsplit("/", 1)[1] for u in env.api.calls[before:]}


def test_threads_with_a_wait_are_read_in_a_lane_of_their_own(env):
    """Twelve threads. Ten are read in a run and begin a wait; from the next run those
    ten are read in the wait lane and the other two in the rest lane: twelve requests,
    where one shared lane allows ten."""
    ids, h = threads(env, 12)
    for i in ids:
        env.api.put(i, ghsa_json(i, **WEAK))
    assert len(_asked_in(env, h)) == 10 and len(state(env)["dwell"]) == 10
    assert _asked_in(env, h + 1) == set(ids) and len(state(env)["dwell"]) == 12
    assert len(_asked_in(env, h + 2)) == 10  # twelve waits now: the wait lane's ten, in turn


def test_many_candidates_leave_the_threads_their_reads(env):
    post(env)
    extra = [f"GHSA-aaaa-bbbb-dd{k:02d}" for k in range(12)]
    env.collector([finding(fid=i, severity="moderate", fixed=f"2.3.{k}") for k, i in enumerate(extra)])
    env.api.put(G, ghsa_json(G, type="malware"))
    relay = run(env, 1)
    assert levels(relay) == [{"level": "critical"}]  # twelve candidates took admission's ten reads, not this one
    admitted = [u for u in env.api.calls if "-dd" in u]
    assert len(admitted) == sources.LANE_READS


def test_the_breakers_share_is_of_the_threads_read_whole(env):
    """Three of five threads read whole fall due together: more than two and more than a
    fifth, so none is lowered. Threads nobody could read are not in the share (ny5g's
    own test of it, with twenty unread GHSA threads, still passes)."""
    ids, h = threads(env, 5)
    for i in ids[:3]:
        env.api.put(i, ghsa_json(i, **WEAK))
    assert hours(env, h, h + 30) == []
    assert state(env)["tripped"]["due"] == 3
    env.api.put(ids[0], ghsa_json(ids[0]))  # one recovers: two due is within the breaker
    sent = hours(env, h + 31, h + 32)
    assert [lv for _, lv in sent] == ["notice", "notice"]


# ---------------------------------------------------------------- candidates


def test_a_notice_held_while_the_api_failed_posts_when_it_answers(env):
    env.api.put(G, 429)
    env.collector([finding(severity="moderate")])
    relay = run(env, 0)
    assert relay.calls == [] and entries(env) == [] and len(env.state()["held"]) == 1
    assert [d["id"] for d in env.state()["deferred"]] == [G]
    env.api.put(G, ghsa_json(G))
    relay = run(env, 1)  # no new input record
    assert [c[0] for c in relay.calls if c[1] is None] == ["feed"] and entries(env)[0]["level"] == "high"
    assert env.state()["deferred"] == [] and hours(env, 2, 4) == []


def test_the_retry_of_an_unread_advisory_ends_after_seven_days(env):
    env.api.put(G, 503)
    env.collector([finding(severity="moderate")])
    kept = []
    for day in range(10):
        run(env, day * 24)
        kept.append(len(env.state()["deferred"]))
    assert kept == [1] * 7 + [0] * 3 and entries(env) == []


def test_with_no_first_sight_on_record_there_is_no_retry(env):
    run(env, 0)
    st = env.state()
    st["waiting"] = {f"Claude Code|cve-2020-{n:04d}": T0 for n in range(inputs.MAX_WAITING // 2)}  # the map is full
    inputs.save_state(env.config.state, st)
    env.api.put(G, 503)
    env.collector([finding(severity="moderate")])
    run(env, 1)
    assert env.state()["deferred"] == [] and len(env.state()["held"]) == 1


def member(env, entry):
    """The member's own check of a published thread, against the same API answers."""
    adv = schema.validate(entry["advisory"])

    def fetch(url, etag, limit, timeout):
        return (404, None, b"") if url == verify.KEV_URL else env.api(url, etag, limit, timeout)
    cache = verify.run([adv], [adv], env.config.ledger.parent, fetch=fetch, now=T0)
    return verify.result_for(adv, cache)


def test_a_fix_group_posts_under_its_loudest_member_and_at_that_members_level(env):
    """Two advisories one release fixes are one post. Its first id is the member whose
    own evidence supports most, so the level is one a member's check of that id finds."""
    env.api.put(G, ghsa_json(G))
    env.api.put(G2, ghsa_json(G2, type="malware"))
    env.collector([finding(fid=G, severity="moderate"), finding(fid=G2, severity="moderate")])
    run(env, 0)
    (e,) = entries(env)
    assert e["level"] == "critical" and e["advisory"]["id"].upper() == G2.upper()
    assert member(env, e)["claude-code\nClaude Code"]["result"] == "confirmed"


def test_a_kev_listed_member_is_the_fix_groups_first_id(env):
    """A GHSA published later would have been the group's first id, with the level of
    another member's KEV listing: critical under an id whose source says high."""
    env.kev.catalog = {"vulnerabilities": [kev_item(CVE)]}
    later = finding(fid=G2, severity="moderate")
    later["sources"][0]["published_at"] = "2026-11-05T00:00:00Z"
    env.api.put(G2, ghsa_json(G2))
    env.collector([later, finding(fid=CVE, severity="moderate", fixed="2.1.0")])
    run(env, 0)
    (e,) = entries(env)
    assert e["level"] == "critical" and e["advisory"]["id"] == CVE

    def fetch(url, etag, limit, timeout):
        if url == verify.KEV_URL:
            body = json.dumps({"catalogVersion": "1", "count": 1, "vulnerabilities": [kev_item(CVE)]}).encode()
            return 200, None, body
        return env.api(url, etag, limit, timeout)
    adv = schema.validate(e["advisory"])
    got = verify.result_for(adv, verify.run([adv], [adv], env.config.ledger.parent, fetch=fetch, now=T0))
    assert got["claude-code\nClaude Code"]["result"] == "confirmed"


def test_a_fix_group_is_as_new_as_its_newest_member(env):
    """The loudest member comes first even when its advisory is months old. The group is
    still news when another member is: it posts, and is not sent to the digest as old."""
    old, new = finding(fid=G, severity="moderate"), finding(fid=G2, severity="moderate")
    old["sources"][0]["published_at"], new["sources"][0]["published_at"] = "2026-08-01T00:00:00Z", "2026-11-04T00:00:00Z"
    env.api.put(G, ghsa_json(G, type="malware"))
    env.api.put(G2, ghsa_json(G2))
    env.collector([old, new])
    relay = run(env, 0)
    (e,) = entries(env)
    assert e["level"] == "critical" and e["advisory"]["id"].upper() == G.upper() and env.state()["held"] == []
    assert [c[0] for c in relay.calls if c[1] is None] == ["critical", "feed"]


def test_a_reading_the_first_id_does_not_tie_wins_no_place_in_a_fix_group(env):
    """A CVE candidate whose page names the CVE while the advisory API's answer, which
    supports critical, does not. Counted, it would come first and then lose that reading
    to the tie rule, taking the group down to a notice. The other member's high stands."""
    env.api.put(G, ghsa_json(G, type="malware"))  # names no CVE
    env.api.put(G2, ghsa_json(G2))
    env.collector([finding(fid=CVE, severity="moderate"), finding(fid=G2, severity="moderate")])
    run(env, 0)
    (e,) = entries(env)
    assert e["level"] == "high" and e["advisory"]["id"].upper() == G2.upper()


def test_a_kev_listing_first_seen_on_a_thread_this_run_posted_reaches_the_ledger(env):
    env.api.put(G, ghsa_json(G, cve=CVE, type="malware", packages=NO_FIX))
    env.collector([finding(fid=G, severity="moderate", fixed=None, aliases=[CVE])])
    old = {**kev_item(CVE), "dateAdded": "2026-09-01"}  # before the watermark: no candidate brings it
    run(env, 0, kev=FakeKEV(catalog=catalog("v1", old)))
    (e,) = entries(env)
    assert e["level"] == "critical" and e["exploited"] is True
    env.config.recompute_state.unlink()  # and the recompute file lost: the KEV rules still govern it
    env.api.put(G, ghsa_json(G, cve=CVE, **WEAK))
    sent = [x for h in range(1, 40) for x in levels(run(env, h, kev=FakeKEV(catalog=catalog(f"v{h // 6 + 2}"))))]
    assert sent == [] and entries(env)[0]["level"] == "critical"


def test_a_fix_groups_other_member_lends_no_level(env):
    """The post's first id supports high; the other member a notice. When that other
    member comes to support critical and is sighted again alone, under its own id, the
    thread is not raised: its first id's source does not name it, a member's check
    ignores it, and so do the candidate's level and the recompute."""
    env.api.put(G, ghsa_json(G))
    env.api.put(G2, ghsa_json(G2, **WEAK))
    env.collector([finding(fid=G, severity="moderate"), finding(fid=G2, severity="moderate")])
    run(env, 0)
    (e,) = entries(env)
    assert e["level"] == "high" and e["advisory"]["id"].upper() == G.upper() and len(e["aliases"]) == 2
    assert member(env, e)["claude-code\nClaude Code"]["result"] == "confirmed"
    env.api.put(G2, ghsa_json(G2, type="malware"))
    env.collector([finding(fid=G2, severity="moderate", affected="<2.1.0")])  # the second, alone, with something new
    relay = run(env, 1)
    assert levels(relay) == [] and entries(env)[0]["level"] == "high"
    assert hours(env, 2, 30) == [] and member(env, entries(env)[0])["claude-code\nClaude Code"]["result"] == "confirmed"
    alone = Api(default=plain, **{G2: ghsa_json(G2, type="malware")})  # the same advisory as its own thread: critical
    assert sources.Reader(alone).read(G2).support["Claude Code"][0] == "critical"


def test_an_ended_thread_is_raised_only_above_the_level_it_ended_at():
    """65xv: ended at high and stepped to notice. The advisory still states high: no
    raise, and no wait for a lowering either. One that KEV lists is above high."""
    e, st = thread(level="notice", ended="high", claim="x"), recompute.new_state()
    read = reads(**{G: ghsa_json(G)})
    assert recompute.judge(thread(level="notice"), CLAUDE, None, RS, recompute.new_state(), 0, read) == ("raise", "high")
    assert recompute.judge(e, CLAUDE, None, RS, st, 0, read) is None and st["dwell"] == {}
    assert recompute.raised(e, CLAUDE, None, RS, read) is None
    up = [{"verb": "upgrade", "target": "Claude Code", "value": "2.1.0"}]
    e = thread((G, CVE), level="notice", ended="high", claim="x", actions=up)
    read = reads(**{G: ghsa_json(G, cve=CVE)})
    assert recompute.judge(e, CLAUDE, kc(catalog("v1", CVE), "ok", st, 0), RS, st, 0, read) == ("raise", "critical")
    assert recompute.raised(e, CLAUDE, kc(catalog("v1", CVE), "ok", st, 0), RS, read) == "critical"


# ---------------------------------------------------------------- admission's reads take turns (vszx)


@pytest.fixture
def requests(monkeypatch):
    """[(lane, id)] of the advisory requests made, in order, across the runs of a test."""
    made, real = [], sources.Reader.read

    def read(self, lookup_id, lane="rest", repos=()):
        before = self.requests
        got = real(self, lookup_id, lane, repos)
        if self.requests > before:
            made.append((lane, lookup_id))
        return got
    monkeypatch.setattr(sources.Reader, "read", read)
    return made


def _admitted(requests, since):
    return [i for lane, i in requests[since:] if lane == "admit"]


def _record(env, ids):
    """The collector's record for this hour: the same findings in the same order, as the
    collector writes them hour after hour."""
    env.collector([finding(fid=i, severity="moderate", fixed=f"2.4.{k}") for k, i in enumerate(ids)])


def test_admissions_reads_reach_every_candidate_in_as_many_runs_as_could_hold_them(env, requests):
    """Acceptance (ai-tools-alerts#vszx): 34 candidates whose pages confirm them, in one
    record order, ten reads a run. A notice's worth each, so none becomes a thread and
    no other lane reads: in any four consecutive runs every one is asked for. Asked in
    record order, the first ten took every read and 24 were never read. Then the one
    in the last place comes to be a malware entry, and posts at critical within four
    more runs."""
    ids = [f"GHSA-aaaa-bbbb-ee{k:02d}" for k in range(34)]
    for i in ids:
        env.api.put(i, ghsa_json(i, **WEAK))
    per_run = []
    for h in range(5, 12):  # from an hour that begins no round
        _record(env, ids)
        since = len(requests)
        relay = run(env, h)
        per_run.append(_admitted(requests, since))
        assert [c for c in relay.calls if c[1] is None and c[2].startswith(("HIGH", "CRITICAL"))] == []
    assert [len(p) for p in per_run] == [10] * 7 and {lane for lane, _ in requests} == {"admit"}
    for k in range(len(per_run) - 3):
        assert {i for p in per_run[k:k + 4] for i in p} == set(ids), k
    assert entries(env) == []
    env.api.put(ids[-1], ghsa_json(ids[-1], type="malware"))
    posted = []
    for h in range(12, 16):
        _record(env, ids)
        relay = run(env, h)
        posted += [h for c in relay.calls if c[0] == "feed" and c[1] is None and c[2].startswith("CRITICAL")]
    assert len(posted) == 1 and [e["level"] for e in entries(env)] == ["critical"]
    assert entries(env)[0]["advisory"]["id"].startswith(ids[-1])


def test_a_candidate_read_in_one_run_and_not_in_the_next_sends_nothing(env, requests):
    """Fourteen candidates that post at high as their reads arrive. From then on each is
    read by admission in some runs and not in others, and its thread by the thread
    lanes in their own turn: over two rounds nothing is sent, and no level moves."""
    ids = [f"GHSA-aaaa-bbbb-ee{k:02d}" for k in range(14)]
    for i in ids:
        env.api.put(i, ghsa_json(i))
    h = 0
    while len(entries(env)) < 14:
        _record(env, ids)
        run(env, h)
        h += 1
        assert h <= 2  # ten, then the other four
    for k in range(h, h + 6):
        _record(env, ids)
        since = len(requests)
        relay = run(env, k)
        assert len(_admitted(requests, since)) == 10
        assert [c for c in relay.calls if not c[2].startswith(("Daily digest", "lang: ja"))] == [], k
    assert [e["level"] for e in entries(env)] == ["high"] * 14 and state(env)["dwell"] == {}


def test_the_admissions_are_in_the_records_order_whatever_the_turn(env, requests, monkeypatch):
    """The turn orders the advisory requests, nothing else: the pages are fetched and
    the candidates admitted in the record's order, as before."""
    from aitools_alerts.poster import main
    ids = [f"GHSA-aaaa-bbbb-ee{k:02d}" for k in reversed(range(12))]
    for i in ids:
        env.api.put(i, ghsa_json(i, **WEAK))
    admitted, real = [], main.Run.admit

    def admit(self, c, scope, ev=None):
        assert ev is not None  # its evidence was read before any request
        admitted.append((c.id, len(requests)))
        return real(self, c, scope, ev)
    monkeypatch.setattr(main.Run, "admit", admit)
    _record(env, ids)
    run(env, 3)
    assert [i for i, _ in admitted] == ids and {n for _, n in admitted} == {10}
    assert [u.rsplit("/", 1)[1] for u in env.pages.calls] == ids
    assert _admitted(requests, 0) == sorted(ids)[:10]  # the ring from its first id, not the record's first ten
    assert sources.load_turn(env.config.admit_turn) == (None, frozenset(sorted(ids)[:10]))


def test_the_line_about_unread_ids_names_them(env, capsys, monkeypatch):
    from aitools_alerts.poster import main
    assert main.UNREAD_NAMED == 40
    monkeypatch.setattr(main, "UNREAD_NAMED", 15)
    ids = [f"GHSA-aaaa-bbbb-ee{k:02d}" for k in range(30)]
    for i in ids:
        env.api.put(i, ghsa_json(i, **WEAK))
    _record(env, ids)
    run(env, 0)
    line = next(ln for ln in capsys.readouterr().err.splitlines() if "advisory reads:" in ln)
    unread = ids[10:]
    assert len(unread) == 20 and "20 id(s) not read this run (the lane's share was spent)" in line
    assert line.endswith("; of admission's: " + ", ".join(unread[:15]) + " and 5 more")
    monkeypatch.setattr(main, "UNREAD_NAMED", 40)
    _record(env, ids)
    run(env, 1)
    line = next(ln for ln in capsys.readouterr().err.splitlines() if "advisory reads:" in ln)
    assert line.endswith("nothing of theirs moves; of admission's: " + ", ".join(ids[:10] + ids[20:]))  # other ids


def test_an_unread_id_that_a_response_named_is_counted_and_not_printed(env, capsys, monkeypatch):
    """A thread lane also asks for the ids a first id's response names. One of those the
    lane could not afford is unread like any other, and its text is the response's."""
    ids = [f"GHSA-aaaa-bbbb-ee{k:02d}" for k in range(12)]
    for i in ids:
        env.api.put(i, ghsa_json(i, **WEAK))
    real = sources.Reader.read

    def read(self, lookup_id, lane="rest", repos=()):
        self.unread.add("MAL-2026-what-a-response-said")
        return real(self, lookup_id, lane, repos)
    monkeypatch.setattr(sources.Reader, "read", read)
    _record(env, ids)
    run(env, 0)
    line = next(ln for ln in capsys.readouterr().err.splitlines() if "advisory reads:" in ln)
    assert "3 id(s) not read this run" in line and "MAL-" not in line
    assert line.endswith("; of admission's: " + ", ".join(ids[10:]))


def test_a_turn_path_that_is_another_files_is_not_read_or_written(env, requests, capsys):
    ids = [f"GHSA-aaaa-bbbb-ee{k:02d}" for k in range(12)]
    for i in ids:
        env.api.put(i, ghsa_json(i, **WEAK))
    env.config = inputs.Config(**{**{f: getattr(env.config, f) for f in env.config.__dataclass_fields__},
                                  "kev_cache": env.config.admit_turn})
    for h in (0, 1):
        _record(env, ids)
        since = len(requests)
        run(env, h)
        assert _admitted(requests, since) == ids[:10]  # no place kept: the ring's first ten, and the run is whole
        assert "admission's place among the advisory reads not kept" in capsys.readouterr().err
        assert sources.load_turn(env.config.admit_turn) == (None, frozenset())  # what is there is the KEV cache's


def test_a_slow_api_and_a_missed_hour_cost_no_candidate_its_turn(env, requests, monkeypatch):
    """Each request takes six of the lane's twenty seconds, so a run makes four; one hour
    in three has no run. Twelve candidates are still each asked for once in every
    three runs: the next run goes on where the last request was made."""
    ids = [f"GHSA-aaaa-bbbb-ee{k:02d}" for k in range(12)]
    for i in ids:
        env.api.put(i, ghsa_json(i, **WEAK))
    tick = iter(range(0, 10**9, 6))  # the clock is read before a request and after it: six seconds each
    real = sources.Reader.__init__
    monkeypatch.setattr(sources.Reader, "__init__",
                        lambda self, fetch=None, clock=None, rs=None: real(self, fetch, lambda: float(next(tick)), rs))
    asked = []
    for h in (0, 1, 3, 4, 6, 7):
        _record(env, ids)
        since = len(requests)
        run(env, h)
        asked.append(_admitted(requests, since))
    assert [len(a) for a in asked] == [4] * 6
    assert sorted(asked[0] + asked[1] + asked[2]) == ids and sorted(asked[3] + asked[4] + asked[5]) == ids


def test_a_turn_file_that_is_lost_or_cannot_be_written_stops_nothing(env, requests, capsys):
    ids = [f"GHSA-aaaa-bbbb-ee{k:02d}" for k in range(12)]
    for i in ids:
        env.api.put(i, ghsa_json(i, **WEAK))
    _record(env, ids)
    run(env, 0)
    assert sources.load_turn(env.config.admit_turn) == (None, frozenset(ids[:10]))
    env.config.admit_turn.write_text("{not json")
    _record(env, ids)
    since = len(requests)
    run(env, 1)  # the turn starts over: the same ten, where the file would have sent it to the other two
    assert _admitted(requests, since) == ids[:10]
    assert sources.load_turn(env.config.admit_turn) == (None, frozenset(ids[:10]))
    env.config.admit_turn.unlink()
    env.config.admit_turn.mkdir()  # nothing can be written over it
    capsys.readouterr()
    _record(env, ids)
    since = len(requests)
    run(env, 2)  # run() asserts the exit code: the run is whole
    assert _admitted(requests, since) == ids[:10]
    assert "admission's place among the advisory reads not kept" in capsys.readouterr().err


def test_a_new_candidate_is_read_in_its_first_run_wherever_the_turn_stands(env, requests):
    """Thirty-four standing candidates, all asked for before. A new advisory joins the
    record, one in its first place with an id that sorts behind the turn's place, one
    in its last: each is asked for in that run and posts at once, not a round later."""
    ids = [f"GHSA-aaaa-bbbb-ee{k:02d}" for k in range(34)]
    for i in ids:
        env.api.put(i, ghsa_json(i, **WEAK))
    for h in range(5):
        _record(env, ids)
        run(env, h)
    place, seen = sources.load_turn(env.config.admit_turn)
    assert seen == frozenset(ids) and place in ids
    new = ["GHSA-aaaa-bbbb-ed99", "GHSA-zzzz-zzzz-zz00"]  # one sorts behind the place, one ahead of it
    assert new[0] < place < new[1]
    env.api.put(new[0], ghsa_json(new[0], type="malware"))
    env.api.put(new[1], ghsa_json(new[1]))
    env.collector([finding(fid=new[0], severity="moderate", fixed="3.0.0"),
                   *(finding(fid=i, severity="moderate", fixed=f"2.4.{k}") for k, i in enumerate(ids)),
                   finding(fid=new[1], severity="moderate", fixed="3.0.1")])
    since = len(requests)
    relay = run(env, 5)
    asked = _admitted(requests, since)
    assert asked[:2] == new and len(asked) == 10
    assert sorted(c[2].split(":")[0] for c in relay.calls if c[0] == "feed" and c[1] is None) == ["CRITICAL", "HIGH"]
    after, seen = sources.load_turn(env.config.admit_turn)
    assert seen == frozenset(ids + new) and after == sources.in_turn(ids, place, ids)[7]  # the ring moved by eight


def test_candidates_whose_pages_fail_by_turns_do_not_keep_the_rest_unread(env, requests):
    """Thirty-four candidates. The first ten are asked for; from then on the first ten's
    pages and the next ten's fail in alternate runs. An id whose page failed for a run
    is not news when it answers again: forgotten, each group would be first in its
    runs for good and the other fourteen never read."""
    from test_main import REPO
    ids = [f"GHSA-aaaa-bbbb-ee{k:02d}" for k in range(34)]
    for i in ids:
        env.api.put(i, ghsa_json(i, **WEAK))
    _record(env, ids)
    run(env, 0)
    asked = set()
    for h in range(1, 9):
        down = ids[:10] if h % 2 else ids[10:20]
        env.pages.fixed.clear()
        for i in down:
            env.pages.put(REPO + i, "", 503)
        _record(env, ids)
        since = len(requests)
        run(env, h)
        asked |= set(_admitted(requests, since))
    assert set(ids[20:]) <= asked


# ---------------------------------------------------------------- ai-tools-alerts#m50q: the vendor's repository entry

R = "anthropics/claude-code"
GH_G, REPO_G = "https://api.github.com/advisories/" + G, f"{REPOS}{R}/security-advisories/{G}"


def vendor_read(answer, db=404, repos=(R,)):
    """The thread lanes' read of first id G where the database answers ``db`` and the repository ``answer``."""
    api = Api(**{G: db})
    api.put_repo(R, G, answer)
    reader = sources.Reader(api)
    return lambda i: reader.read(i, "rest", repos if i == G else ())


def test_a_thread_the_database_lacks_is_judged_from_the_vendors_entry():
    assert support(thread(), vendor_read(repo_json(G, R))) == ("high", True, set(), set(), False)
    assert support(thread(), vendor_read(repo_json(G, R, **WEAK)))[:2] == ("notice", True)  # a whole read that states less
    assert support(thread(), vendor_read(repo_json(G, R, withdrawn_at=WHEN)))[:2] == (ruleset.NONE, True)
    for failed in (404, 500, 429, OSError("timed out"), b"{", repo_json(G2, R), repo_json(G, R, state="draft")):
        assert support(thread(), vendor_read(failed)) == (ruleset.NONE, False, set(), set(), False)
    assert support(thread(), vendor_read(repo_json(G, R), repos=())) == (ruleset.NONE, False, set(), set(), False)
    # the database's entry wins, and any answer of its but a 404 asks no repository
    assert support(thread(), vendor_read(repo_json(G, R), db=ghsa_json(G, **WEAK)))[:2] == ("notice", True)
    assert support(thread(), vendor_read(repo_json(G, R), db=503))[:2] == (ruleset.NONE, False)


def test_beside_a_vendors_entry_a_published_cve_is_an_id_the_poster_cannot_judge():
    """A member's check reads no alias beside a vendor's entry and can confirm the thread.
    The poster still counts the CVE it published as unread: it raises and never lowers."""
    read = vendor_read(repo_json(G, R, cve=CVE))
    assert support(thread((G, CVE)), read, catalog("v")) == ("high", False, set(), set(), False)
    assert support(thread((G, CVE)), vendor_read(repo_json(G, R, cve=CVE, **WEAK)), catalog("v"))[:2] == ("notice", False)


def test_a_vendors_entry_posts_at_high_where_the_database_has_none(env):
    """Acceptance: the page confirms the id, the database answers 404, the repository's
    fields rate high: a root at high with a claim, and a member's check confirms it."""
    env.api.put(G, 404)
    env.api.put_repo(R, G, repo_json(G, R))
    env.collector([finding(severity="moderate")])
    relay = run(env, 0)
    (e,) = entries(env)
    assert e["level"] == "high" and e["floor"] == "notice" and [c[0] for c in relay.calls if c[1] is None] == ["feed"]
    assert env.api.calls == [GH_G, REPO_G]  # admission's two requests serve the recompute
    assert e["claim"] and member(env, e)["claude-code\nClaude Code"]["result"] == "confirmed"
    assert hours(env, 1, 3) == []


@pytest.mark.parametrize("answer", [404, 500, OSError("timed out"), repo_json(G2, R)], ids=lambda a: str(a)[:12])
def test_a_repository_that_does_not_answer_leaves_admission_as_it_was(env, answer):
    env.api.put(G, 404)
    env.api.put_repo(R, G, answer)
    env.collector([finding(severity="moderate")])
    relay = run(env, 0)
    assert relay.calls == [] and entries(env) == [] and len(env.state()["held"]) == 1
    assert [d["id"] for d in env.state()["deferred"]] == [G]  # admitted again for a week, as for a failed database read
    env.api.put_repo(R, G, repo_json(G, R))
    relay = run(env, 1)
    assert [c[0] for c in relay.calls if c[1] is None] == ["feed"] and entries(env)[0]["level"] == "high"


def test_a_vendors_entry_that_states_less_lowers_only_by_the_waits_rules(env):
    env.api.put(G, 404)
    env.api.put_repo(R, G, repo_json(G, R))
    env.collector([finding(severity="moderate")])
    run(env, 0)
    root = entries(env)[0]["root_event_id"]
    for answer in (404, 500):  # the entry gone or failing: unknown, no wait
        env.api.put_repo(R, G, answer)
        assert hours(env, 1, 3) == [] and state(env)["dwell"] == {}
    env.api.put_repo(R, G, repo_json(G, R, **WEAK))
    assert hours(env, 4, 6) == [] and state(env)["dwell"][root]["held"] == 2 * HOUR
    assert entries(env)[0]["level"] == "high"
    assert hours(env, 7, 27) == [] and hours(env, 28, 30) == [(28, "notice")]  # 24 hours of whole reads, as ny5g rules


def test_a_repository_reading_of_another_id_is_not_tied_to_the_thread():
    """The first id's database entry names G2, which only a repository has. A member's
    check reads G2 from the database and finds nothing: the reading counts for nothing."""
    from aitools_alerts.poster import candidates, main

    def tied(g2_db):
        api = Api(**{G: ghsa_json(G, identifiers=[G2], **WEAK), G2: g2_db})
        api.put_repo(R, G2, repo_json(G2, R))
        r = main.Run.__new__(main.Run)
        r.api = sources.Reader(api)
        got = [r.api.read(G, "admit"), r.api.read(G2, "admit", (R,))]
        c = candidates.Candidate(
            id=G, aliases=(G2,), product_text="Claude Code", advisory_severity=None, local_level_hint=None,
            exploited=False, trojanized=False, injection_exec=False, fixed="2.1.0", affected=None, sources=(),
            observed_at=None, readings=tuple(("ghsa", json.dumps(g.fields)) for g in got))
        return [json.loads(text)["ghsa_id"] for _, text in r._tied(c).readings]
    assert tied(404) == [G] and tied(ghsa_json(G2)) == [G, G2]


def test_an_id_two_products_share_is_read_for_both_in_its_own_turn(env):
    """One advisory id that two vendors' pages confirm, in a lane that twelve failing reads
    keep full. Asked for the first product alone, the second product's repository was
    asked only after every turn was taken, which was never."""
    from pages import advisory_page

    busy = [f"GHSA-aaaa-bbbb-ee{k:02d}" for k in range(12)]
    for i in busy:
        env.api.put(i, 503)
    env.api.put(G, 404)
    env.api.put_repo("cursor/cursor", G, repo_json(G, "cursor/cursor", packages=[("other", "Cursor", "< 3.0.0", "3.0.0")]))
    there = f"https://github.com/cursor/cursor/security/advisories/{G}"
    env.pages.put(there, advisory_page(G, package="Cursor", ecosystem=None, affected="< 3.0.0", patched="3.0.0",
                                       repo="cursor/cursor"))
    record = [finding(fid=i, severity="moderate", fixed=f"2.4.{k}") for k, i in enumerate(busy)]
    record += [finding(severity="moderate"), finding(product="cursor-agent", severity="moderate", fixed=None, sources=(there,))]
    for h in range(5, 9):
        env.collector(record)
        run(env, h)
    assert [(e["scope"], e["level"]) for e in entries(env)] == [("Cursor", "high")]
    asked = [u for u in env.api.calls if "/repos/" in u]
    assert f"{REPOS}cursor/cursor/security-advisories/{G}" in asked and f"{REPOS}{R}/security-advisories/{G}" in asked


def test_a_failed_read_of_the_vendors_entry_costs_a_wait_its_two_hours_and_no_more(env):
    env.api.put(G, 404)
    env.api.put_repo(R, G, repo_json(G, R))
    env.collector([finding(severity="moderate")])
    run(env, 0)
    env.api.put_repo(R, G, repo_json(G, R, **WEAK))
    assert hours(env, 1, 20) == []
    env.api.put_repo(R, G, 500)
    assert hours(env, 21, 21) == []
    env.api.put_repo(R, G, repo_json(G, R, **WEAK))
    assert hours(env, 22, 26) == [] and hours(env, 27, 30) == [(27, "notice")]  # as for the database's entry


def test_a_vendors_entry_never_lowers_below_what_the_page_gave(env):
    """The prose floor holds for a repository reading as for any: a thread at high by its
    page's words stays at high when the vendor's entry states a notice's worth."""
    env.api.put(G, 404)
    env.api.put_repo(R, G, repo_json(G, R, **WEAK))
    env.collector([finding()])  # remote code execution, in the page's own words
    run(env, 0)
    (e,) = entries(env)
    assert (e["level"], e["floor"]) == ("high", "high")
    assert hours(env, 1, 40) == [] and entries(env)[0]["level"] == "high"


def test_a_thread_is_raised_when_the_vendors_entry_comes_to_state_more(env):
    """Acceptance: a thread at high from the vendor's entry; the entry comes to list
    embedded malicious code (CWE-506): the next run raises it, with a claim, and a
    member's check of the raised thread confirms it."""
    env.api.put(G, 404)
    env.api.put_repo(R, G, repo_json(G, R))
    env.collector([finding(severity="moderate")])
    run(env, 0)
    env.api.put_repo(R, G, repo_json(G, R, cwes=("CWE-506",)))
    relay = run(env, 1)
    assert levels(relay) == [{"level": "critical"}]
    (tag,) = [c.claim for c in relay.calls if c[0] == "feed" and c[1] is not None]
    said = wire.claim_of({"tags": [tag]})  # the raise's own claim, not the root's
    assert (said["id"], said["level"], said["source"]) == (G, "critical", "ghsa")
    assert said["fields"]["repository"] == R and said["fields"]["type"] is None and said["fields"]["cwes"] == ["CWE-506"]
    assert ruleset.check_claim(said, "Claude Code") == "ok" and hours(env, 2, 3) == []
    (e,) = entries(env)
    assert e["level"] == "critical" and e["claim"] == tag[1]
    assert member(env, e)["claude-code\nClaude Code"]["result"] == "confirmed"


def test_an_id_cut_off_before_its_repository_keeps_its_turn(env, requests):
    """Twenty candidates in one record order, ten requests a run; one needs two (the
    database's 404, then the repository). Whenever its turn falls on a run's last
    request, the repository is asked first thing in the next run: it is never left
    unread for good, and posts at high."""
    ids = [f"GHSA-aaaa-bbbb-ee{k:02d}" for k in range(20)]
    for i in ids:
        env.api.put(i, ghsa_json(i, **WEAK))
    for target in (ids[9], ids[19]):  # each the tenth request of a run, in every round
        env.api.put(target, 404)
        env.api.put_repo(R, target, repo_json(target, R))
    for h in range(5, 13):
        _record(env, ids)
        run(env, h)
    posted = sorted(e["advisory"]["id"].split(":")[0] for e in entries(env) if e["level"] == "high")
    assert posted == [ids[9], ids[19]]


def test_an_id_cut_off_is_asked_first_though_new_ids_keep_coming(env):
    """Nine new ids and one that needs two requests fill a run; it is cut off after the
    database's 404. Nine more new ids come the next hour, sorted ahead of it: it is
    asked first all the same, and posts."""
    first = [f"GHSA-aaaa-bbbb-ee{k:02d}" for k in range(10)]
    target = first[-1]
    for i in first[:-1]:
        env.api.put(i, ghsa_json(i, **WEAK))
    env.api.put(target, 404)
    env.api.put_repo(R, target, repo_json(target, R))
    _record(env, first)
    run(env, 5)
    assert env.api.calls[-1].endswith("/advisories/" + target) and entries(env) == []
    more = [f"GHSA-aaaa-bbbb-dd{k:02d}" for k in range(9)]
    for i in more:
        env.api.put(i, ghsa_json(i, **WEAK))
    before = len(env.api.calls)
    _record(env, more)
    run(env, 6)
    assert [u.rsplit("/", 1)[1] for u in env.api.calls[before:before + 2]] == [target, target]
    assert [(e["advisory"]["id"].split(":")[0], e["level"]) for e in entries(env)] == [(target, "high")]


# ---------------------------------------------------------------- ai-tools-alerts#92pz: the entry beside a CVE first id

def cve_read(answer, db=404, aliases=(G,), repos=(R,)):
    """(the thread lanes' read for a thread CVE, G; the fake API): the database answers
    ``db`` for G and the repository ``answer``."""
    api = Api(**{G: db})
    api.put_repo(R, G, answer)
    reader = sources.Reader(api)
    asks = verify.repo_asks(CVE, list(aliases), repos)
    return (lambda i: reader.read(i, "rest", repos if i in asks else ())), api


def marked(e, read):
    marks, counted = set(), []
    got = recompute.support(e, CLAUDE, kc(catalog("v"), "ok", recompute.new_state(), 0), RS, read, counted, marks=marks)
    return got, marks, counted


def test_a_vendors_entry_ties_its_advisory_to_a_cve_first_id():
    e = thread((CVE, G))
    read, api = cve_read(repo_json(G, R, cve=CVE))
    got, marks, counted = marked(e, read)
    assert got == ("high", True, set(), {CVE}, False) and marks == {"vendor"} and api.calls == [GH_G, REPO_G]
    assert [(s, f["ghsa_id"], f["repository"], f["type"]) for s, f in counted] == [("ghsa", G, R, None)]
    assert read(G).names == () and read(G).vendor == (CVE,)  # the CVE is no name: nothing is read on from it
    for less, level in ((WEAK, "notice"), (dict(withdrawn_at=WHEN), ruleset.NONE)):
        got, marks, _ = marked(e, cve_read(repo_json(G, R, cve=CVE, **less))[0])
        assert got[:2] == (level, True) and marks == {"vendor"}  # read whole; ``judge`` lowers nothing on it


@pytest.mark.parametrize("answer", [repo_json(G, R), repo_json(G, R, cve="CVE-2026-0002"), 404, 500,
                                    repo_json(G, R, cve=CVE, state="draft"), repo_json(G2, R, cve=CVE)],
                         ids=["no cve", "another cve", "404", "500", "draft", "another advisory"])
def test_an_entry_that_does_not_name_the_cve_is_not_counted(answer):
    got, marks, counted = marked(thread((CVE, G)), cve_read(answer)[0])
    assert got == (ruleset.NONE, False, set(), {CVE}, False) and not marks and not counted


def test_the_database_s_entry_for_the_alias_wins_and_no_repository_is_asked_without_the_rule():
    e = thread((CVE, G))
    read, api = cve_read(repo_json(G, R, cve=CVE, cwes=("CWE-506",)), db=ghsa_json(G, cve=CVE))
    got, marks, _ = marked(e, read)
    assert got[:2] == ("high", True) and not marks and api.calls == [GH_G]
    read, api = cve_read(repo_json(G, R, cve=CVE), repos=())
    assert marked(e, read)[0][:2] == (ruleset.NONE, False) and api.calls == [GH_G]
    four = [G, G2, "GHSA-aaaa-aaaa-aaaa", "GHSA-bbbb-bbbb-bbbb"]  # more aliases than a member reads: none is asked
    read, api = cve_read(repo_json(G, R, cve=CVE), aliases=four)
    assert marked(thread((CVE, *four)), read)[0][:2] == (ruleset.NONE, False) and not [u for u in api.calls if "/repos/" in u]


def test_a_tied_entry_that_states_less_starts_no_wait():
    """Support only. The same fields from the database start the wait for a lower level."""
    e = thread((CVE, G))
    for answer in (repo_json(G, R, cve=CVE, **WEAK), repo_json(G, R, cve=CVE, withdrawn_at=WHEN)):
        got, st = hourly(e, cve_read(answer)[0], 200, cat=lambda h: catalog(f"v{h // 6 + 1}"))
        assert got == [None] * 201 and st["dwell"] == {}
    got, st = hourly(e, cve_read(None, db=ghsa_json(G, cve=CVE, **WEAK))[0], 30, cat=lambda h: catalog(f"v{h // 6 + 1}"))
    assert ("due", "notice") in got


def test_a_patched_version_in_a_tied_entry_ends_what_stop_using_completed_and_is_not_renewed():
    """A critical by stop_using from the vendor's entry, which then states a patched
    version: a member's check of the same entry finds high. The thread is not lowered by
    a wait (support only) and the reading no longer confirms it, so no renewal keeps the
    critical: it steps down as any level nothing confirms."""
    stop = [{"verb": "stop_using", "target": "Claude Code", "value": None}]
    e, st = thread((CVE, G), level="critical", actions=stop, root_fixed=""), recompute.new_state()
    copy = kc(catalog("v"), "ok", st, 0)
    for packages, confirms in ((NO_FIX, True), ((NPM_FIXED,), False)):
        info = {}
        read = cve_read(repo_json(G, R, cve=CVE, cwes=("CWE-506",), packages=packages))[0]
        assert recompute.judge(e, CLAUDE, copy, RS, st, 0, read, info) is None and st["dwell"] == {}
        assert info["known"] and bool(info["readings"]) is confirms


@pytest.mark.parametrize("other, counts", [(404, False), (500, False), ("names", True), ("silent", True)])
def test_the_entry_counts_only_while_every_other_alias_has_a_record(other, counts):
    """Two aliases; the vendor's entry for the first names the CVE. A member's check that
    once tied the second holds its read incomplete while that alias has no record (nx25),
    so the poster raises nothing on the entry then. A record of the second, whether or
    not it names the CVE, is a read."""
    e = thread((CVE, G, G2))
    db = {"names": ghsa_json(G2, cve=CVE, cwes=()), "silent": ghsa_json(G2, cwes=())}.get(other, other)
    api = Api(**{G: 404, G2: db})
    api.put_repo(R, G, repo_json(G, R, cve=CVE))
    api.put_repo(R, G2, 404)
    reader = sources.Reader(api)
    asks = verify.repo_asks(CVE, [G, G2], (R,))
    got, marks, _ = marked(e, lambda i: reader.read(i, "rest", (R,) if i in asks else ()))
    assert (got[0], marks) == (("high", {"vendor"}) if counts else (ruleset.NONE, set()))


def test_no_raise_rests_on_the_entry_while_the_thread_holds_an_unpublished_alias():
    """The thread publishes G and holds G2, learned by a run that posted nothing. A raise
    would list G2, which this rating did not read, so the entry raises nothing. It still
    confirms the level already published, so a renewal is not lost. With G2 published, or
    not held, the thread is raised."""
    from dataclasses import replace
    read = cve_read(repo_json(G, R, cve=CVE))[0]
    plain_e, holding = thread((CVE, G), level="notice"), replace(thread((CVE, G), level="notice"), aliases=[CVE, G, G2])
    assert recompute.unpublished(plain_e) == [] and recompute.unpublished(holding) == [G2]
    assert recompute.unpublished(plain_e, [CVE, G, G2, "LEAD-162d5e0f15f7"]) == [G2]
    for e, want in ((plain_e, ("raise", "high")), (holding, None)):
        st, info = recompute.new_state(), {}
        copy = kc(catalog("v"), "ok", st, 0)
        assert recompute.judge(e, CLAUDE, copy, RS, st, 0, read, info) == want and st["dwell"] == {}
        assert recompute.raised(e, CLAUDE, copy, RS, read) == (want[1] if want else None)
        assert info["readings"]  # counted either way: what is published is confirmed
    at_high = replace(thread((CVE, G)), aliases=[CVE, G, G2])
    st, info = recompute.new_state(), {}
    assert recompute.judge(at_high, CLAUDE, kc(catalog("v"), "ok", st, 0), RS, st, 0, read, info) is None
    assert info["readings"] and st["dwell"] == {}  # held and renewed at its level


def test_a_candidate_that_brings_a_new_alias_rates_nothing_on_the_entry():
    """``Run._tied``: the thread publishes G; a candidate carries G and G2. Its post would
    list G2, so G's entry counts for nothing in this rating. Without G2 it counts."""
    from dataclasses import make_dataclass
    from types import SimpleNamespace
    from aitools_alerts.poster import main
    api = Api(**{G: 404})
    api.put_repo(R, G, repo_json(G, R, cve=CVE))
    reader = sources.Reader(api)
    got = reader.read(G, "rest", (R,))
    me = SimpleNamespace(_repos=lambda name: (R,), api=reader,
                         _admit_read=lambda i, repos=(): reader.read(i, "rest", repos))
    reading = ("ghsa", json.dumps(got.fields, sort_keys=True))
    Cand = make_dataclass("Cand", ["id", "aliases", "readings"])
    for aliases, kept in (((G,), 1), ((G, G2), 0)):
        c = Cand(CVE, aliases, (reading,))
        out = main.Run._tied(me, c, thread((CVE, G)), CLAUDE)
        assert len(out.readings) == kept


def test_a_patched_entry_ends_stop_using_though_another_alias_ties_nothing():
    """The same with a second published alias whose database record does not name the CVE:
    the thread is not known, and nothing is inferred from the published stop_using beside
    an entry that was read. Patched, the entry gives high, and the critical is not renewed."""
    stop = [{"verb": "stop_using", "target": "Claude Code", "value": None}]
    e, st = thread((CVE, G, G2), level="critical", actions=stop, root_fixed=""), recompute.new_state()
    copy = kc(catalog("v"), "ok", st, 0)
    for packages, confirms in ((NO_FIX, True), ((NPM_FIXED,), False)):
        api = Api(**{G: 404, G2: ghsa_json(G2, cwes=())})
        api.put_repo(R, G, repo_json(G, R, cve=CVE, cwes=("CWE-506",), packages=packages))
        reader, info = sources.Reader(api), {}
        asks = verify.repo_asks(CVE, [G, G2], (R,))
        read = lambda i: reader.read(i, "rest", (R,) if i in asks else ())  # noqa: E731
        assert recompute.judge(e, CLAUDE, copy, RS, st, 0, read, info) is None and st["dwell"] == {}
        assert not info["known"] and bool(info["readings"]) is confirms
        assert recompute.raised(e, CLAUDE, copy, RS, read) is None


def test_admission_asks_a_repository_for_the_one_id_the_page_confirmed():
    """``_first_repos``: beside a CVE candidate the page's GHSA id is asked of the product's
    repositories, by the shared rule's bounds for one id. The candidate's other aliases are
    the collector's word, dropped before a post, and decide nothing here."""
    from types import SimpleNamespace
    from aitools_alerts.poster import main
    scope = SimpleNamespace(name="Docker")
    two = ("docker/cli", "moby/moby")
    g = [f"GHSA-{c * 4}-{c * 4}-{c * 4}" for c in "2345"]

    def asked(aliases, i, repos=two):
        me = SimpleNamespace(_repos=lambda name: repos)
        return main.Run._first_repos(me, SimpleNamespace(id=CVE, aliases=tuple(aliases)), scope, i)
    assert asked([g[0]], g[0]) == two and asked([], g[0]) == two and asked([g[0]], CVE) == two
    assert asked(g, g[0]) == two  # three aliases it did not confirm take no place
    assert asked([g[0]], "CVE-2026-0002") == () and asked([g[0]], "MAL-2026-1") == ()
    assert asked([g[0]], g[0], ()) == ()


def member_cve(env, entry):
    """The member's own check of a published CVE-first thread: the same API, and a catalog
    that does not list the CVE."""
    adv = schema.validate(entry["advisory"])

    def fetch(url, etag, limit, timeout):
        if url == verify.KEV_URL:
            return 200, None, json.dumps(catalog("v")).encode()
        return env.api(url, etag, limit, timeout)
    cache = verify.run([adv], [adv], env.config.ledger.parent, fetch=fetch, now=T0)
    return verify.result_for(adv, cache)["claude-code\nClaude Code"]


def test_a_cve_first_candidate_posts_at_high_from_the_vendors_entry(env):
    """Acceptance: the candidate's own id is a CVE, its page the vendor's GHSA, which the
    database lacks; the vendor's entry names the CVE and its fields rate high. A root at
    high, a claim about the alias, and a member's check of the root confirms it."""
    env.api.put(G, 404)
    env.api.put_repo(R, G, repo_json(G, R, cve=CVE))
    env.collector([finding(fid=CVE, severity="moderate")])
    relay = run(env, 0)
    (e,) = entries(env)
    assert e["level"] == "high" and e["floor"] == "notice" and [c[0] for c in relay.calls if c[1] is None] == ["feed"]
    assert e["advisory"]["id"].startswith(CVE) and env.api.calls == [GH_G, REPO_G]
    said = wire.claim_of({"tags": [["claim", e["claim"]]]})
    assert (said["id"], said["level"], said["fields"]["repository"]) == (G, "high", R)
    assert member_cve(env, e)["result"] == "confirmed"
    assert hours(env, 1, 3) == []


@pytest.mark.parametrize("answer", [repo_json(G, R), repo_json(G, R, cve="CVE-2026-0002"), 404, 500],
                         ids=["no cve", "another cve", "404", "500"])
def test_an_entry_that_ties_nothing_sets_no_level_and_keeps_the_retry(env, answer):
    """The reading could not count, so it does not stand in for the database's: the
    candidate is admitted again until the database answers."""
    env.api.put(G, 404)
    env.api.put_repo(R, G, answer)
    env.collector([finding(fid=CVE, severity="moderate")])
    run(env, 0)
    assert entries(env) == [] and [d["id"] for d in env.state()["deferred"]] == [CVE]
    env.api.put(G, ghsa_json(G, cve=CVE))
    run(env, 1)
    assert [e["level"] for e in entries(env)] == ["high"]


def test_a_cve_first_thread_is_raised_when_the_vendors_entry_states_more_and_never_lowered_by_it(env):
    env.api.put(G, 404)
    env.api.put_repo(R, G, repo_json(G, R, cve=CVE))
    env.collector([finding(fid=CVE, severity="moderate")])
    run(env, 0)
    env.api.put_repo(R, G, repo_json(G, R, cve=CVE, cwes=("CWE-506",)))
    relay = run(env, 1)
    assert levels(relay) == [{"level": "critical"}]
    (e,) = entries(env)
    assert e["level"] == "critical" and member_cve(env, e)["result"] == "confirmed"
    env.api.put_repo(R, G, repo_json(G, R, cve=CVE, **WEAK))
    assert hours(env, 2, 60) == [] and entries(env)[0]["level"] == "critical" and state(env)["dwell"] == {}


def test_a_weak_tied_entry_keeps_the_retry_and_the_database_s_entry_then_raises(env):
    """The vendor's entry names the CVE and its fields give a notice. That ends no retry:
    when the database comes to hold the advisory and rates high, the candidate posts."""
    env.api.put(G, 404)
    env.api.put_repo(R, G, repo_json(G, R, cve=CVE, **WEAK))
    env.collector([finding(fid=CVE, severity="moderate")])
    run(env, 0)
    assert entries(env) == []
    env.api.put(G, ghsa_json(G, cve=CVE))
    run(env, 1)
    (e,) = entries(env)
    assert e["level"] == "high" and member_cve(env, e)["result"] == "confirmed"


def test_an_alias_whose_entry_names_the_cve_is_no_loose_member_while_another_alias_fails():
    """G's entry names the CVE; G2 answers 500 for a run, so the entry is not counted in
    it. G is still this thread's advisory, and is not handed to the release of members."""
    e = thread((CVE, G, G2))
    api = Api(**{G: 404, G2: 500})
    api.put_repo(R, G, repo_json(G, R, cve=CVE))
    reader = sources.Reader(api)
    asks = verify.repo_asks(CVE, [G, G2], (R,))
    members, _ = recompute.loose(e, lambda i: reader.read(i, "rest", (R,) if i in asks else ()))
    assert G not in members
