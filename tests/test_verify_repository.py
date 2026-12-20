"""The member's check reads a vendor's own repository advisory (ai-tools-alerts#19tb).

For a GHSA first id that GitHub's advisory database answers 404 for, a second pass asks
``api.github.com/repos/<owner>/<repo>/security-advisories/<id>`` of the repositories the
scope file lists for the thread's products. Every response here is invented, except the
fixture of ``test_the_live_threads``, which is twelve real ones cut to the fields read."""

import json
from pathlib import Path

import pytest

from aitools_alerts import ruleset, schema, verify
from aitools_alerts.schema import Product, Source
from mirror_helpers import advisory
from test_verify import (CC, CVE, G1, G2, KEV_CC, NOW, REAL_FETCH, SENTINEL, FakeResponse, K, Net, adv, fake_connection,
                         ghsa, go, gurl, kev, net, one, res)

CC_REPO = "anthropics/claude-code"
AV_N = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def rurl(repo, i):
    return f"https://api.github.com/repos/{repo}/security-advisories/{i}"


def repo_adv(i=G1, repo=CC_REPO, pkgs=(CC,), cwes=("CWE-78",), patched="9.9.9", cve=None, **over):
    """An api.github.com/repos/<repo>/security-advisories response. The default is one
    the ruleset reads as high for Claude Code."""
    obj = {"ghsa_id": i, "cve_id": cve, "url": rurl(repo, i), "html_url": f"https://{SENTINEL}-r1/",
           "summary": f"{SENTINEL}-r2", "description": f"{SENTINEL}-r3", "severity": "high", "state": "published",
           "author": {"login": f"{SENTINEL}-r4"}, "published_at": "2026-11-01T00:00:00Z", "withdrawn_at": None,
           "identifiers": [{"type": "GHSA", "value": i}] + ([{"type": "CVE", "value": cve}] if cve else []),
           "cvss_severities": {"cvss_v3": {"vector_string": AV_N, "score": 9.8}, "cvss_v4": {"vector_string": None, "score": None}},
           "cvss": {"vector_string": AV_N, "score": 9.8},
           "cwes": [{"cwe_id": c, "name": f"{SENTINEL}-r5"} for c in cwes], "cwe_ids": list(cwes),
           "vulnerabilities": [{"package": {"ecosystem": e, "name": n}, "vulnerable_version_range": "< 9.9.9",
                                "patched_versions": patched, "vulnerable_functions": [f"{SENTINEL}-r6"]} for e, n in pkgs]}
    obj.update(over)
    return obj


def repo_calls(n):
    return [u for u in n.urls if "/repos/" in u]


# ------------------------------------------------------------------ the address and the repository

def test_repo_url_builds_the_one_shape():
    assert verify.repo_url(G1, CC_REPO) == "https://api.github.com/repos/anthropics/claude-code/security-advisories/" + G1


@pytest.mark.parametrize("i, repo", [
    (CVE, CC_REPO), ("MAL-2026-1", CC_REPO), (G1.upper(), CC_REPO), (G1 + ":claude-code", CC_REPO), (None, CC_REPO),
    (G1, "Anthropics/claude-code"), (G1, "anthropics/.."), (G1, "anthropics/."), (G1, "a/b/c"), (G1, "anthropics"),
    (G1, "anthropics/claude%2fcode"), (G1, "anthropics/x?y"), (G1, "anthropics/x#y"), (G1, "anthropics/x y"),
    (G1, "../advisories"), (G1, "-a/b"), (G1, None), (G1, 7), (G1, "anthropics/claude-code\n"),
])
def test_repo_url_refuses_any_other_id_or_repository(i, repo):
    with pytest.raises(ValueError):
        verify.repo_url(i, repo)


def test_the_repositories_are_the_scope_file_s():
    rs = ruleset.load()
    assert rs.repositories("Claude Code") == (CC_REPO,)  # not anthropic.com/, which is no repository
    assert rs.repositories("Docker") == ("docker/cli", "moby/moby")
    assert rs.repositories("containerd") == ("containerd/containerd",)  # a component's own, not its entry's
    assert rs.repositories("Cursor") == ("cursor/cursor",)  # 36r3: not cursor.com/, which is no repository
    assert rs.repositories("Mcp-remote") == () and rs.repositories("mcp-remote") == ()  # authority: none
    assert rs.repositories("MCP servers and clients") == ("modelcontextprotocol/servers",)  # a former name
    assert rs.repositories("no such product") == () and rs.repositories(None) == ()
    for name in rs.products():  # every one is a repository the ruleset would call the vendor's own
        entry = next(e for e in rs._index.values() if e.name == name)
        assert all(f"github.com/{r}/" in entry.authority and verify.repo_url(G1, r) for r in rs.repositories(name))


def test_default_fetch_takes_the_repository_address(monkeypatch):
    log = fake_connection(monkeypatch, FakeResponse(headers={"Content-Length": "2"}))
    assert REAL_FETCH(rurl(CC_REPO, G1), None, 1000, 1)[2] == b"{}"
    assert log[1][:2] == ("GET", f"/repos/{CC_REPO}/security-advisories/{G1}") and "If-None-Match" not in log[1][2]


# ------------------------------------------------------------------ when it is asked

def test_a_thread_the_database_lacks_is_confirmed_from_the_vendor_s_repository(tmp_path):
    a = adv()
    n = net((rurl(CC_REPO, G1), repo_adv()))
    go(tmp_path, [a], n)
    assert one(tmp_path, a) == ("confirmed", "match")
    assert n.urls == [gurl(G1), rurl(CC_REPO, G1)]
    assert all(c[1] is None and c[2] == verify.LIMITS["ghsa"] for c in n.calls)


def test_the_database_s_entry_wins(tmp_path):
    a = adv()
    n = net((gurl(G1), ghsa()), (rurl(CC_REPO, G1), repo_adv(withdrawn_at="2026-11-02T00:00:00Z")))
    go(tmp_path, [a], n)
    assert one(tmp_path, a) == ("confirmed", "match") and n.urls == [gurl(G1)]


@pytest.mark.parametrize("answer", [403, 429, 500, 301, TimeoutError(), b"{", ghsa(G2)])
def test_only_a_404_from_the_database_asks_the_repository(tmp_path, answer):
    a = adv()
    n = net((gurl(G1), answer), (rurl(CC_REPO, G1), repo_adv()))
    go(tmp_path, [a], n)
    assert one(tmp_path, a) == ("unknown", "unread") and n.urls == [gurl(G1)]


def test_an_id_a_first_response_names_asks_no_repository(tmp_path):
    a = adv()
    n = net((gurl(G1), ghsa(cve=None, identifiers=[{"type": "GHSA", "value": G2}])), (rurl(CC_REPO, G2), repo_adv(G2)))
    go(tmp_path, [a], n)
    assert repo_calls(n) == [] and n.urls == [gurl(G1), gurl(G2)]


def test_a_product_with_no_repository_asks_none(tmp_path):
    a = adv(products=("mcp-remote",))
    n = Net()
    go(tmp_path, [a], n)
    assert n.urls == [gurl(G1)] and one(tmp_path, a, "mcp-remote") == ("unknown", "unread")


def test_two_repositories_are_asked_in_order_and_the_first_record_ends_the_read(tmp_path):
    a = adv(products=("Docker",))
    n = net((rurl("moby/moby", G1), repo_adv(repo="moby/moby", pkgs=(("go", "github.com/moby/moby"),))))
    go(tmp_path, [a], n)
    assert n.urls == [gurl(G1), rurl("docker/cli", G1), rurl("moby/moby", G1)]
    assert one(tmp_path, a, "Docker") == ("unknown", "reading")  # the vendor names it, at notice: an out product
    b = adv(id=G2, products=("Docker",))
    n = Net()
    go(tmp_path, [b], n)
    assert n.urls == [gurl(G2), rurl("docker/cli", G2), rurl("moby/moby", G2)]
    assert one(tmp_path, b, "Docker") == ("unknown", "unread")


def test_with_more_repositories_than_are_read_none_is_asked(tmp_path):
    a = adv(products=("Docker", "Rust"))  # four repositories
    n = Net()
    go(tmp_path, [a], n)
    assert n.urls == [gurl(G1)]


def test_no_url_of_an_event_is_requested(tmp_path):
    evil = "https://github.com/attacker/claude-code/security/advisories/" + G1
    a = adv(sources=[Source(evil, None), Source("https://github.com/anthropics/../attacker/x/security/advisories/" + G1, None),
                     Source(f"https://api.github.com/repos/attacker/x/security-advisories/{G1}", None)],
            title=f"see {evil}", aliases=[evil, "attacker/x"])
    n = net((rurl(CC_REPO, G1), repo_adv()))
    go(tmp_path, [a], n)
    assert n.urls == [gurl(G1), rurl(CC_REPO, G1)]
    assert rurl(CC_REPO, G1) == verify.repo_url(G1, ruleset.load().repositories("Claude Code")[0])


# ------------------------------------------------------------------ a failed read is unknown

BAD = {
    "404": 404, "403": 403, "429": 429, "500": 500, "301": 301, "timeout": TimeoutError(SENTINEL),
    "oversize": b" " * ((256 << 10) + 1), "bad json": b'{"ghsa_id": ', "duplicate key": b'{"ghsa_id": 1, "ghsa_id": 2}',
    "a list": [], "another id": repo_adv(G2), "another repository": repo_adv(repo="attacker/claude-code"),
    "another id in the url": repo_adv(url=rurl(CC_REPO, G2)), "no url": repo_adv(url=None),
    "a page url": repo_adv(url=f"https://github.com/{CC_REPO}/security/advisories/{G1}"),
    "draft": repo_adv(state="draft"), "closed": repo_adv(state="closed"), "no state": repo_adv(state=None),
    "a sentence for a patch": repo_adv(patched="upgrade soon"), "a range for a patch": repo_adv(patched=">= 2.0"),
    "two patches": repo_adv(patched="1.0, 2.0"), "a number for a patch": repo_adv(patched=2),
    "a cwe that is none": repo_adv(cwe_ids=["CWE-78", "x"]), "a withdrawal that is no time": repo_adv(withdrawn_at="yes"),
    "a severity of another kind": repo_adv(severity="extreme"), "a vector cut short": repo_adv(
        cvss_severities={"cvss_v3": {"vector_string": "CVSS:3.1/AV:N"}}),
}


@pytest.mark.parametrize("name", BAD)
def test_every_failure_of_the_repository_read_is_unknown_and_is_asked_again(tmp_path, name):
    a = adv()
    n = net((rurl(CC_REPO, G1), BAD[name]))
    go(tmp_path, [a], n)
    assert one(tmp_path, a) == ("unknown", "unread")
    go(tmp_path, [a], n, now=NOW + 3600)
    assert n.urls == [gurl(G1), rurl(CC_REPO, G1)] * 2
    n.set(rurl(CC_REPO, G1), repo_adv())
    go(tmp_path, [a], n, now=NOW + 7200)
    assert one(tmp_path, a) == ("confirmed", "match")


def test_a_repository_named_in_another_case_is_this_repository(tmp_path):
    a = adv()
    n = net((rurl(CC_REPO, G1), repo_adv(url=rurl("Anthropics/Claude-Code", G1))))
    go(tmp_path, [a], n)
    assert one(tmp_path, a) == ("confirmed", "match")


# ------------------------------------------------------------------ what the vendor's fields give

@pytest.mark.parametrize("patched", [None, "", "  ", "None", "none"])
def test_no_patched_version_is_no_fix(tmp_path, patched):
    a = adv()
    n = net((rurl(CC_REPO, G1), repo_adv(patched=patched)))
    go(tmp_path, [a], n)
    r = res(tmp_path, a)[K()]
    assert (r["result"], r["why"], r["source"]) == ("unknown", "reading", "notice")  # the high row asks for a patch


def test_fields_that_give_less_than_the_level_neither_confirm_nor_contradict(tmp_path):
    a = adv()
    n = net((rurl(CC_REPO, G1), repo_adv(cwes=())))
    go(tmp_path, [a], n)
    r = res(tmp_path, a)[K()]
    assert (r["result"], r["why"], r["source"]) == ("unknown", "reading", "notice")
    b = adv(level="notice")
    go(tmp_path, [b], n)
    assert one(tmp_path, b) == ("confirmed", "match")


def test_fields_that_give_more_than_the_level_contradict(tmp_path):
    a = adv(actions=[schema.Action("stop_using", "Claude Code", None)])
    n = net((rurl(CC_REPO, G1), repo_adv(cwes=("CWE-506",), patched=None)))
    go(tmp_path, [a], n)
    r = res(tmp_path, a)[K()]
    assert (r["result"], r["why"], r["source"]) == ("contradicted", "below-source", "critical")


def test_an_advisory_the_vendor_withdrew(tmp_path):
    n = net((rurl(CC_REPO, G1), repo_adv(withdrawn_at="2026-11-02T00:00:00Z", state="withdrawn")))
    a, b = adv(), adv(level="notice")
    go(tmp_path, [a, b], n)
    assert one(tmp_path, a) == ("contradicted", "unsupported") and one(tmp_path, b) == ("confirmed", "withdrawn")


def test_an_advisory_that_names_none_of_the_thread_s_products_settles_nothing(tmp_path):
    """Never ``unsupported``: a vendor advisory whose packages this reader's scope file
    does not bind must not put a true alert at notice or count against the poster's key."""
    a = adv()
    n = net((rurl(CC_REPO, G1), repo_adv(pkgs=(("npm", "@anthropic-ai/some-other-package"),))))
    go(tmp_path, [a], n)
    assert one(tmp_path, a) == ("unknown", "unauthoritative")
    b = adv(level="notice")
    go(tmp_path, [b], n)
    assert one(tmp_path, b) == ("unknown", "unauthoritative")


def test_another_vendor_s_product_in_the_advisory_is_not_the_vendor_s_own(tmp_path):
    """The repository has the say for the product whose authority lists it, and for no other."""
    a = adv(products=("Claude Code", "OpenClaw"))
    n = net((rurl(CC_REPO, G1), repo_adv(pkgs=(("npm", "openclaw"),))), (rurl("openclaw/openclaw", G1), 404))
    go(tmp_path, [a], n)
    assert one(tmp_path, a, "OpenClaw") == ("unknown", "unauthoritative")
    assert one(tmp_path, a) == ("unknown", "unauthoritative")


def test_the_ids_a_vendor_names_are_not_read_on(tmp_path):
    a = adv()
    n = net((rurl(CC_REPO, G1), repo_adv(cve=CVE)), (verify.KEV_URL, KEV_CC))
    go(tmp_path, [a], n)
    assert n.urls == [gurl(G1), rurl(CC_REPO, G1)] and one(tmp_path, a) == ("confirmed", "match")
    assert CVE not in (tmp_path / verify.FILE).read_text()


def test_a_thread_under_a_former_name(tmp_path):
    a = adv(id=G1 + ":mcp-server", aliases=[G1], products=(("MCP servers and clients", "mcp"),))
    repo = "modelcontextprotocol/servers"
    n = net((rurl(repo, G1), repo_adv(repo=repo, pkgs=(("pip", "mcp-server-git"),))))
    go(tmp_path, [a], n)
    assert n.urls == [gurl(G1), rurl(repo, G1)]
    assert res(tmp_path, a)[K("MCP servers and clients", "mcp")]["result"] == "confirmed"


# ------------------------------------------------------------------ nothing of today's reads changes

def many(count, start=0):
    ids = [f"GHSA-{i:04d}-aaaa-aaaa".replace("0", "g").replace("1", "h") for i in range(start, start + count)]
    return ids, [adv(id=i, title=i) for i in ids]


def test_the_first_pass_s_requests_come_first_and_lose_none(tmp_path):
    """Five threads the database lacks take no request from a sixth it holds."""
    ids, advs = many(6)
    n = net((gurl(ids[5]), ghsa(ids[5])))
    go(tmp_path, advs, n)
    assert sorted(n.urls[:6]) == sorted(gurl(i) for i in ids)  # every database request, before any repository's
    assert sorted(n.urls[6:]) == sorted(rurl(CC_REPO, i) for i in ids[:5])
    assert one(tmp_path, advs[5]) == ("confirmed", "match")


def test_the_second_pass_has_its_own_five_requests(tmp_path):
    ids, advs = many(12)
    n = Net()
    for i in ids:
        n.set(rurl(CC_REPO, i), repo_adv(i))
    go(tmp_path, advs, n)
    assert len(n.urls) == verify.MAX_FETCHES + verify.MAX_REPO_FETCHES == 15
    assert all("/repos/" not in u for u in n.urls[:10]) and len(repo_calls(n)) == 5
    assert [one(tmp_path, a)[0] for a in advs].count("confirmed") == 5
    for hour in (1, 2):
        before = len(n.urls)
        go(tmp_path, advs, n, now=NOW + 3600 * hour)
        assert len(n.urls) - before <= 15
    assert [one(tmp_path, a) for a in advs] == [("confirmed", "match")] * 12


class Clock:
    def __init__(self, step):
        self.t, self.step = 0.0, step

    def __call__(self):
        self.t += self.step
        return self.t - self.step


def test_no_repository_is_asked_once_the_run_s_seconds_are_over(tmp_path):
    a = adv()
    n = net((rurl(CC_REPO, G1), repo_adv()))
    go(tmp_path, [a], n, clock=Clock(verify.RUN_SECONDS / 4))  # the database's request fits, nothing after it
    assert n.urls == [gurl(G1)]
    cache = verify.load(tmp_path)
    assert one(tmp_path, a) == ("unknown", "unread") and cache["results"][verify.state_key(a)]["at"] == NOW
    assert cache["tried"][G1] == [NOW, "absent"]  # the thread had its turn, and the database's answer is kept


def _shared(tmp_path, advs, repo_answer):
    n = net((verify.KEV_URL, KEV_CC), (rurl(CC_REPO, G1), repo_answer))
    go(tmp_path, advs, n)
    cache = verify.load(tmp_path)
    return n, {k: cache[k] for k in ("sources", "tried", "since", "counted")}


def _order(n):
    """Which thread the run read first: the one whose first id is the GHSA id, or the CVE's.
    A run takes waiting threads highest level first, whatever order they are given in."""
    return "ghsa" if n.urls.index(gurl(G1)) < n.urls.index(verify.KEV_URL) else "cve"


@pytest.mark.parametrize("ghsa_level, want", [("critical", "ghsa"), ("notice", "cve")])
def test_a_repository_answer_changes_nothing_for_a_thread_that_lists_the_id_as_an_alias(tmp_path, ghsa_level, want):
    """19tb's criterion 6 and 7, as 92pz leaves them: a thread KEV settles has the result
    it had, whatever a repository answered for an alias the database lacks and whichever of
    the two threads the run reads first, and the cache holds what a run with no repository
    answer holds: nothing a repository said is stored for an alias either."""
    first = adv(title="g", level=ghsa_level)  # G1 as a first id: the repository answers for it
    second = adv(id=CVE, aliases=[G1], level="high", title="c")  # G1 as an alias the database lacks
    (tmp_path / "with").mkdir(), (tmp_path / "without").mkdir()
    n, kept = _shared(tmp_path / "with", [first, second], repo_adv(cve=CVE))
    m, bare = _shared(tmp_path / "without", [first, second], 404)
    assert _order(n) == _order(m) == want
    assert [u for u in n.urls if "/repos/" not in u] == [u for u in m.urls if "/repos/" not in u]
    assert kept == bare and G1 not in kept["sources"] and kept["tried"][G1] == [NOW, "absent"]
    assert res(tmp_path / "with", second) == res(tmp_path / "without", second)
    assert one(tmp_path / "with", first)[1] != "unread" and one(tmp_path / "without", first) == ("unknown", "unread")


@pytest.mark.parametrize("ghsa_level, want", [("critical", "ghsa"), ("notice", "cve")])
def test_a_repository_answer_confirms_no_lowering_whose_alias_the_database_lacks(tmp_path, ghsa_level, want):
    """A published lowering needs every listed alias read whole from the database: a 404
    there stays a failed read, whatever the repository answered for the same id, and
    whichever thread was read first."""
    first = adv(title="g", level=ghsa_level)
    lowered = verify.at_level(adv(id=CVE, aliases=[G1], level="critical", title="c",
                                  actions=[schema.Action("stop_using", "Claude Code", None)]), "high")
    (tmp_path / "with").mkdir(), (tmp_path / "without").mkdir()
    n, kept = _shared(tmp_path / "with", [first, lowered], repo_adv(cve=CVE))
    m, bare = _shared(tmp_path / "without", [first, lowered], 404)
    assert _order(n) == _order(m) == want
    assert kept == bare
    assert res(tmp_path / "with", lowered) == res(tmp_path / "without", lowered)
    assert one(tmp_path / "with", lowered) == ("unknown", "unread")  # KEV gives high here; the alias was not read


def test_nothing_a_repository_says_is_stored_and_no_etag_is_kept(tmp_path):
    a = adv()
    n = net((rurl(CC_REPO, G1), ('"r-1"', repo_adv(cwes=(), cve="CVE-2026-7777"))))
    go(tmp_path, [a], n)
    text = (tmp_path / verify.FILE).read_text()
    assert SENTINEL not in text and "CVSS" not in text and "anthropic" not in text.lower() and "r-1" not in text
    cache = json.loads(text)
    assert cache["sources"] == {} and cache["tried"] == {G1: [NOW, "absent"]}
    assert verify._well_formed(cache, ruleset.load().digest)
    held = cache["results"][verify.state_key(a)]
    assert held["ranges"] == {"Claude Code": [["<9.9.9", "9.9.9"]]} and held["whole"] is True
    go(tmp_path, [a], n, now=NOW + verify.RETRY_S)  # ``reading`` is read again after a day
    assert n.urls == [gurl(G1), rurl(CC_REPO, G1)] * 2 and all(c[1] is None for c in n.calls)


# ------------------------------------------------------------------ the twelve live threads

LIVE = json.loads((Path(__file__).parent / "fixtures" / "verify" / "repository-advisories.json").read_text())
# (thread id, product as posted, fixed version, result, why): the feed of 2026-11-30, every thread at high
THREADS = [
    ("GHSA-4fc4-wcmh-4g86:modelcontextprotocol/inspector", "MCP Inspector", "1.0.3", "unknown", "reading"),
    ("GHSA-6x67-4w4w-9f3w:modelcontextprotocol/inspector", "MCP Inspector", "1.0.3", "unknown", "reading"),
    ("GHSA-q978-78c7-phqw:modelcontextprotocol/inspector", "MCP Inspector", "2.12.0", "confirmed", "match"),
    ("GHSA-vcc9-3xgm-p9v4:modelcontextprotocol/inspector", "MCP Inspector", "2.12.0", "unknown", "reading"),
    ("GHSA-wmjf-2m46-2352:modelcontextprotocol/inspector", "MCP Inspector", "1.0.3", "unknown", "reading"),
    ("GHSA-6hqx-gqrx-c5r2:mcp-server", "MCP servers and clients", "2026.11.11", "confirmed", "match"),
    ("GHSA-87qg-cmw8-jc5m:mcp-server", "MCP servers and clients", "2026.11.18", "confirmed", "match"),
    ("GHSA-8wv7-r664-7594:mcp-server", "MCP servers and clients", "2026.11.18", "unknown", "reading"),
    ("GHSA-9vjp-x34c-xg6v:mcp-server", "MCP servers and clients", "2026.11.18", "confirmed", "match"),
    ("GHSA-h2g3-rwxm-xfm3:mcp-server", "MCP servers and clients", "2026.11.18", "confirmed", "match"),
    ("GHSA-pm7p-vphh-2cg7:mcp-server", "MCP servers and clients", "2026.11.18", "confirmed", "match"),
    ("GHSA-pw3x-g8v8-fvj2:openclaw", "OpenClaw", None, "confirmed", "match"),
]
ECOSYSTEM = {"MCP Inspector": "mcp", "MCP servers and clients": "mcp", "OpenClaw": "openclaw"}


def live_thread(key, name, fixed):
    actions = [schema.Action("upgrade", name, fixed)] if fixed else []
    return advisory(posted_by="relay-bot", id=key, aliases=[key.split(":")[0]], level="high", actions=actions,
                    products=[Product(name, ECOSYSTEM[name], None, fixed)])


def test_the_live_threads(tmp_path):
    """The twelve GHSA-first threads of the feed whose advisory the database lacks: seven
    are confirmed and five rest on a reading. At v0.7.0 all twelve are unread."""
    advs = [live_thread(key, name, fixed) for key, name, fixed, _, _ in THREADS]
    assert len(LIVE) == 12 and {a.id.split(":")[0] for a in advs} == {k.split()[1] for k in LIVE}
    (tmp_path / "bare").mkdir()
    go(tmp_path / "bare", advs, Net())  # no repository answers: what v0.7.0 finds
    go(tmp_path / "bare", advs, Net(), now=NOW + 3600)
    n = Net()
    for key, body in LIVE.items():
        repo, i = key.split()
        n.set(rurl(repo, i), body)
    (tmp_path / "live").mkdir()
    for hour in range(3):  # twelve threads at five repository requests a run
        before = len(n.urls)
        go(tmp_path / "live", advs, n, now=NOW + 3600 * hour)
        asked = n.urls[before:]
        assert len([u for u in asked if "/repos/" not in u]) <= verify.MAX_FETCHES
        assert len([u for u in asked if "/repos/" in u]) <= verify.MAX_REPO_FETCHES
    for a, (_, name, _, result, why) in zip(advs, THREADS):
        key = verify.pkey(a.products[0])
        assert res(tmp_path / "bare", a)[key]["why"] == "unread"
        got = res(tmp_path / "live", a)[key]
        assert (got["result"], got["why"]) == (result, why), a.id
        assert got["source"] == ("high" if result == "confirmed" else "notice")


# ------------------------------------------------------------------ review findings

def test_threads_whose_repository_read_always_fails_keep_no_other_waiting(tmp_path):
    """The second pass takes turns: five threads a signer made unreadable do not take its
    five requests in every run."""
    ids, advs = many(10)
    n = Net()
    order = sorted(advs, key=verify.state_key)  # equal level, never tried: the run's order
    for a in order[:5]:
        n.set(rurl(CC_REPO, a.id), repo_adv(a.id, patched="1.0, 2.0"))  # refused, every time
    for a in order[5:]:
        n.set(rurl(CC_REPO, a.id), repo_adv(a.id))
    for hour in range(3):
        go(tmp_path, advs, n, now=NOW + 3600 * hour)
    assert [one(tmp_path, a) for a in order[5:]] == [("confirmed", "match")] * 5
    assert [one(tmp_path, a) for a in order[:5]] == [("unknown", "unread")] * 5


def test_the_cwe_ids_are_read_from_both_fields(tmp_path):
    for i, over in ((G1, {"cwes": []}), (G2, {"cwe_ids": None})):  # CWE-78 in one field only
        a = adv(id=i, title=i)
        body = repo_adv(i)
        body.update(over)
        go(tmp_path, [a], net((rurl(CC_REPO, i), body)))
        assert one(tmp_path, a) == ("confirmed", "match")


@pytest.mark.parametrize("over", [{"state": "triage"}, {"vulnerabilities": [{"package": None}]},
                                  {"vulnerabilities": [{"package": {"ecosystem": "npm", "name": None}}]}])
def test_a_response_of_another_shape_is_not_read(tmp_path, over):
    a = adv()
    go(tmp_path, [a], net((rurl(CC_REPO, G1), repo_adv(**over))))
    assert one(tmp_path, a) == ("unknown", "unread")


def test_a_repository_request_gets_what_is_left_of_the_run_s_seconds(tmp_path):
    a = adv()
    n = net((rurl(CC_REPO, G1), repo_adv()))
    go(tmp_path, [a], n, clock=Clock(verify.RUN_SECONDS / 5))
    assert n.urls == [gurl(G1), rurl(CC_REPO, G1)]
    assert n.calls[0][3] == verify.TIMEOUT and 0 < n.calls[1][3] < verify.TIMEOUT  # less than a whole timeout was left


def test_a_fixed_version_is_checked_against_the_vendor_s_advisory(tmp_path):
    """What is kept of the read: the ranges and patched versions the vendor states, as of
    any advisory, so 53fy's check of ``fixed`` works for such a thread."""
    a = adv()  # fixed 99.0.0; the vendor says 9.9.9
    cache = go(tmp_path, [a], net((rurl(CC_REPO, G1), repo_adv())))
    assert verify.fixed_stated(a, a.products[0], cache) is False
    b = advisory(posted_by="relay-bot", id=G2, level="high", products=[Product("Claude Code", "claude-code", "<9.9.9", "9.9.9")],
                 actions=[schema.Action("upgrade", "Claude Code", "9.9.9")])
    cache = go(tmp_path, [b], net((rurl(CC_REPO, G2), repo_adv(G2))))
    assert verify.fixed_stated(b, b.products[0], cache) is True


def test_a_state_asked_about_as_a_lowering_is_read_from_the_repository_too(tmp_path):
    a = adv(level="critical", actions=[schema.Action("stop_using", "Claude Code", None)])
    low = verify.at_level(a, "high")
    n = net((rurl(CC_REPO, G1), repo_adv()))
    go(tmp_path, [a, low], n, recheck=[low])
    assert one(tmp_path, low) == ("confirmed", "match")
    assert verify.lowering(a, "high", verify.load(tmp_path), NOW) is True
    n.set(rurl(CC_REPO, G1), repo_adv(cwes=("CWE-506",), patched=None))  # the vendor now says: a malicious release
    go(tmp_path, [a, low], n, recheck=[low], now=NOW + verify.RETRY_S)
    assert one(tmp_path, low) == ("contradicted", "below-source")
    assert verify.lowering(a, "high", verify.load(tmp_path), NOW + verify.RETRY_S) is False


@pytest.mark.parametrize("eco", ["other", ""])  # GitHub's API gives Cursor's advisories both
def test_a_cursor_advisory_is_confirmed_from_cursor_s_own_repository(tmp_path, eco):
    """36r3: Cursor's advisories are repository advisories of cursor/cursor outside every
    GitHub registry, which its global database does not hold; other:cursor is Cursor.
    m50q: the shape of GHSA-9c7f-cw7v-hw39, a signature not verified (CWE-347) with a
    patched version, is high by ruleset 5; with no patched version it is a notice."""
    a = adv(level="high", products=("Cursor",))
    n = net((rurl("cursor/cursor", G1), repo_adv(repo="cursor/cursor", pkgs=((eco, "Cursor"),), cwes=("CWE-347",))))
    go(tmp_path, [a], n)
    assert n.urls == [gurl(G1), rurl("cursor/cursor", G1)] and one(tmp_path, a, "Cursor") == ("confirmed", "match")
    low = adv(level="notice", products=("Cursor",))
    go(tmp_path, [low], n, recheck=[low], now=NOW + verify.RETRY_S)
    assert one(tmp_path, low, "Cursor") == ("contradicted", "below-source")  # the notice of 12-15 would be said to be low


@pytest.mark.parametrize("cwe, level", [("CWE-347", "notice"), ("CWE-352", "notice"), ("CWE-829", "notice")])
def test_an_unpatched_or_undeclared_weakness_stays_a_notice(tmp_path, cwe, level):
    a = adv(level="notice", products=("Cursor",))
    patched = None if cwe == "CWE-347" else "9.9.9"
    n = net((rurl("cursor/cursor", G1), repo_adv(repo="cursor/cursor", pkgs=(("other", "Cursor"),), cwes=(cwe,),
                                                 patched=patched)))
    go(tmp_path, [a], n)
    assert one(tmp_path, a, "Cursor") == ("confirmed", "match")


def test_the_poster_and_the_member_agree_on_the_live_threads():
    """ai-tools-alerts#m50q: the poster reads the same entries, so it publishes no level a
    member's check cannot find. Each side runs its own code: ``verify.run`` on the block,
    ``recompute.support`` on the ledger thread through the poster's reader."""
    from dataclasses import asdict

    from aitools_alerts.poster import main, recompute, rules, sources
    from aitools_alerts.poster.ledger import Entry

    def fetch(url, etag, limit, timeout):
        body = next((b for k, b in LIVE.items() if url == rurl(*k.split())), None)
        return (404, None, b"") if body is None else (200, None, json.dumps(body).encode())
    rs, reader, asked = ruleset.load(), sources.Reader(fetch), []
    for key, name, fixed, result, _ in THREADS:
        a = asdict(live_thread(key, name, fixed))
        e = Entry(root_event_id="a" * 64, channel_ids={"feed": "a" * 64}, level="high", aliases=[key, *a["aliases"]],
                  posted_at=1, last_change=1, scope=name, exploited=False, advisory=a, replies=[],
                  root_fixed=fixed, floor="notice")
        scope = rules.scope_named(name, former=True)
        first, repos = recompute.lookup_id(key), main.Run._repos(name)
        found = recompute.support(e, scope, None, rs, lambda i: reader.read(i, "rest", repos if i == first else ()))[0]
        assert found != ruleset.NONE and not reader.unread, key  # the entry was read, not skipped
        assert (found == "high") == (result == "confirmed"), (key, found)
        assert result == "confirmed" or found == "notice"
        asked.append(found)
        reader = sources.Reader(fetch)  # a run's share of requests is not the subject here
    assert len(asked) == 12 and asked.count("high") == 7 and asked.count("notice") == 5



# ------------------------------------------------------------------ ai-tools-alerts#92pz: an alias beside a CVE first id

def cve_thread(level="high", aliases=(G1,), **kw):
    return adv(id=CVE, aliases=list(aliases), level=level, **kw)


def test_which_ids_a_repository_is_asked_for():
    one_repo, two, three = (CC_REPO,), ("docker/cli", "moby/moby"), ("a/a", "b/b", "c/c")
    g = [f"GHSA-{c * 4}-{c * 4}-{c * 4}" for c in "2345"]
    assert verify.repo_asks(G1, [CVE, G2], one_repo) == (G1,)  # a GHSA first id: itself, as 19tb
    assert verify.repo_asks(CVE, [G1], one_repo) == (G1,)
    assert verify.repo_asks(CVE, g[:3], one_repo) == tuple(g[:3]) and verify.repo_asks(CVE, g, one_repo) == ()
    assert verify.repo_asks(CVE, [G1, "MAL-2026-1", "CVE-2026-2"], one_repo) == (G1,)  # only a GHSA id has an entry
    assert verify.repo_asks(CVE, g[:3] + ["MAL-2026-1"], one_repo) == ()  # four advisory aliases: none
    assert verify.repo_asks(CVE, g[:2], two) == tuple(g[:2]) and verify.repo_asks(CVE, g[:3], two) == ()
    assert verify.repo_asks(CVE, g[:1], three) == tuple(g[:1]) and verify.repo_asks(CVE, g[:2], three) == ()
    assert verify.repo_asks(CVE, [G1], ()) == () and verify.repo_asks("MAL-2026-1", [G1], one_repo) == ()
    assert verify.repo_asks(None, [G1], one_repo) == () and verify.repo_asks(CVE, [G1, G1, CVE], one_repo) == (G1,)


def test_the_vendor_s_entry_ties_its_advisory_to_the_cve(tmp_path):
    """Acceptance: a CVE CISA does not list, an alias the database lacks, and the vendor's
    own entry for that alias, which names the CVE and whose fields give high."""
    a = cve_thread()
    n = net((verify.KEV_URL, kev()), (rurl(CC_REPO, G1), repo_adv(cve=CVE)))
    go(tmp_path, [a], n)
    assert one(tmp_path, a) == ("confirmed", "match")
    assert n.urls == [verify.KEV_URL, gurl(G1), rurl(CC_REPO, G1)]
    cache = verify.load(tmp_path)
    assert G1 not in cache["sources"] and cache["tried"][G1] == [NOW, "absent"]  # nothing of the entry is stored
    assert SENTINEL not in (tmp_path / verify.FILE).read_text()
    go(tmp_path, [a], n, now=NOW + 3600)
    assert len(n.urls) == 3  # confirmed: not read again


def test_the_cve_may_be_named_among_the_identifiers_alone(tmp_path):
    a = cve_thread()
    entry = repo_adv(cve_id=None, identifiers=[{"type": "GHSA", "value": G1}, {"type": "CVE", "value": CVE}])
    go(tmp_path, [a], net((verify.KEV_URL, kev()), (rurl(CC_REPO, G1), entry)))
    assert one(tmp_path, a) == ("confirmed", "match")


@pytest.mark.parametrize("entry", [repo_adv(), repo_adv(cve="CVE-2026-7777"), repo_adv(cve_id=7, identifiers=CVE), 404,
                                   repo_adv(cve=CVE, state="draft"), repo_adv(G2, cve=CVE)],
                         ids=["no cve", "another cve", "cve_id no text", "404", "draft", "another advisory"])
def test_an_entry_that_does_not_name_the_cve_ties_nothing(tmp_path, entry):
    """The repository answered: what the check has is what it has with no repository."""
    a = cve_thread()
    (tmp_path / "with").mkdir(), (tmp_path / "without").mkdir()
    go(tmp_path / "with", [a], net((verify.KEV_URL, kev()), (rurl(CC_REPO, G1), entry)))
    go(tmp_path / "without", [a], net((verify.KEV_URL, kev())))
    assert one(tmp_path / "with", a) == ("unknown", "unauthoritative")
    assert res(tmp_path / "with", a) == res(tmp_path / "without", a)


@pytest.mark.parametrize("over", [dict(cve_id=7), dict(identifiers="x"), dict(identifiers=[7, {"value": 7}])])
def test_a_ghsa_first_thread_reads_the_entry_whatever_it_says_of_a_cve(tmp_path, over):
    """19tb's reading is what it was: the two fields that may name a CVE refuse nothing."""
    a = adv()
    go(tmp_path, [a], net((rurl(CC_REPO, G1), repo_adv(**over))))
    assert one(tmp_path, a) == ("confirmed", "match")


def test_the_entry_adds_nothing_to_the_version_ranges_kept(tmp_path):
    """swfe: what is kept for a narrowing and a fixed version is the first pass's."""
    a = cve_thread()
    (tmp_path / "with").mkdir(), (tmp_path / "without").mkdir()
    go(tmp_path / "with", [a], net((verify.KEV_URL, kev()), (rurl(CC_REPO, G1), repo_adv(cve=CVE))))
    go(tmp_path / "without", [a], net((verify.KEV_URL, kev())))
    kept, bare = (verify.load(tmp_path / d)["results"][verify.state_key(a)] for d in ("with", "without"))
    assert one(tmp_path / "with", a) == ("confirmed", "match")
    assert (kept["ranges"], kept["whole"]) == (bare["ranges"], bare["whole"]) == ({"Claude Code": []}, False)


def test_an_alias_this_machine_does_not_count_for_the_cve_is_not_asked_for(tmp_path):
    """nx25: eight other aliases fill the CVE's places. Another thread's request for the
    same GHSA id, as its first id, makes it no alias of this one."""
    fake = [f"GHSA-{c * 4}-{c * 4}-{c * 4}" for c in "23456789"]
    full = adv(id=CVE, aliases=fake, level="critical", title="full")
    n = net((verify.KEV_URL, kev()), (rurl(CC_REPO, G1), repo_adv(cve=CVE)))
    for hour in range(4):
        go(tmp_path, [full], n, now=NOW + 3600 * hour)
    other, own = cve_thread(title="other"), adv(title="own")
    go(tmp_path, [full, other, own], n, now=NOW + 3600 * 4, wanted=[other, own])
    assert G1 not in verify.load(tmp_path)["counted"][CVE] and repo_calls(n) == [rurl(CC_REPO, G1)]  # asked once, for ``own``
    assert one(tmp_path, own) == ("confirmed", "match") and one(tmp_path, other)[0] == "unknown"


def test_a_tied_entry_that_states_more_contradicts_and_one_that_states_less_confirms_nothing(tmp_path):
    for i, (level, cwes, want) in enumerate([("notice", ("CWE-78",), ("contradicted", "below-source")),
                                             ("high", (), ("unknown", "unauthoritative"))]):
        a = cve_thread(level=level)
        (tmp_path / str(i)).mkdir()
        go(tmp_path / str(i), [a], net((verify.KEV_URL, kev()), (rurl(CC_REPO, G1), repo_adv(cve=CVE, cwes=cwes))))
        assert one(tmp_path / str(i), a) == want


def test_a_thread_kev_confirms_keeps_its_result_whatever_the_repository_does(tmp_path):
    for i, answer in enumerate([repo_adv(cve=CVE), 404, 500, TimeoutError()]):
        a = cve_thread(level="critical")  # KEV lists it
        n = net((verify.KEV_URL, KEV_CC), (rurl(CC_REPO, G1), answer))
        (tmp_path / str(i)).mkdir()
        go(tmp_path / str(i), [a], n)
        assert one(tmp_path / str(i), a) == ("confirmed", "match") and repo_calls(n) == [rurl(CC_REPO, G1)]


@pytest.mark.parametrize("answer", [500, 429, 403, 301, TimeoutError()])
def test_an_entry_that_was_not_answered_leaves_the_thread_unread_and_it_is_asked_again(tmp_path, answer):
    """Not confirmed without the entry, and the entry could tie the alias: the result is
    not final. Unread is read again in the next run, not a day later."""
    a = cve_thread()
    n = net((verify.KEV_URL, kev()), (rurl(CC_REPO, G1), answer))
    go(tmp_path, [a], n)
    assert one(tmp_path, a) == ("unknown", "unread")
    n.set(rurl(CC_REPO, G1), repo_adv(cve=CVE))
    go(tmp_path, [a], n, now=NOW + 3600)
    assert one(tmp_path, a) == ("confirmed", "match")


@pytest.mark.parametrize("part", [4, 5])  # the seconds are over before the pass, and at its first request
def test_an_entry_the_run_s_seconds_did_not_reach_leaves_the_thread_unread(tmp_path, part):
    a = cve_thread()
    n = net((verify.KEV_URL, kev()), (rurl(CC_REPO, G1), repo_adv(cve=CVE)))
    go(tmp_path, [a], n, clock=Clock(verify.RUN_SECONDS / part))  # KEV and the alias fit, nothing after them
    assert repo_calls(n) == [] and one(tmp_path, a) == ("unknown", "unread")


def test_a_thread_with_more_aliases_than_are_read_asks_no_repository(tmp_path):
    g = [f"GHSA-{c * 4}-{c * 4}-{c * 4}" for c in "2345"]
    a = cve_thread(aliases=g)
    n = net((verify.KEV_URL, kev()), *((rurl(CC_REPO, i), repo_adv(i, cve=CVE)) for i in g))
    go(tmp_path, [a], n)
    assert repo_calls(n) == [] and one(tmp_path, a)[0] == "unknown"


@pytest.mark.parametrize("other", [404, 500, TimeoutError()])
def test_every_alias_the_database_lacks_is_asked_and_one_tie_is_enough(tmp_path, other):
    """Support in hand is support, whatever the other alias's repository did: the poster
    raises on it, and a member's check of the same answers confirms."""
    a = cve_thread(aliases=[G1, G2])
    n = net((verify.KEV_URL, kev()), (rurl(CC_REPO, G1), other), (rurl(CC_REPO, G2), repo_adv(G2, cve=CVE)))
    go(tmp_path, [a], n)
    assert sorted(repo_calls(n)) == sorted([rurl(CC_REPO, G1), rurl(CC_REPO, G2)])
    assert one(tmp_path, a) == ("confirmed", "match")


def test_an_alias_the_database_holds_asks_no_repository(tmp_path):
    a = cve_thread()
    n = net((verify.KEV_URL, kev()), (gurl(G1), ghsa(cve=CVE)), (rurl(CC_REPO, G1), repo_adv(cve=CVE, withdrawn_at="2026-11-02T00:00:00Z")))
    go(tmp_path, [a], n)
    assert repo_calls(n) == [] and one(tmp_path, a) == ("confirmed", "match")


def test_every_thread_comes_first_in_the_second_pass(tmp_path):
    """Five CVE-first threads that need two repository requests each. Three get no answer,
    every run, and are read again every run. With a start that moved five places an hour
    the pass would begin with the same thread for good and never reach the last two. The
    order is drawn anew for each run, so within a day of hourly runs each has come first."""
    cves = [f"CVE-2026-{9000 + i}" for i in range(5)]
    ids = [f"GHSA-{c * 4}-{c * 4}-{c * 4}" for c in "23456"]
    advs = [adv(id=c, aliases=[g], level="notice", products=("Docker",), title=c) for c, g in zip(cves, ids)]
    order = sorted(advs, key=verify.state_key)
    n = net((verify.KEV_URL, kev()))
    for a in order[:3]:
        n.set(rurl("docker/cli", a.aliases[0]), TimeoutError()).set(rurl("moby/moby", a.aliases[0]), TimeoutError())
    for a in order[3:]:
        n.set(rurl("moby/moby", a.aliases[0]),
              repo_adv(a.aliases[0], repo="moby/moby", pkgs=(("go", "github.com/moby/moby"),), cve=a.id))
    for hour in range(24):
        before = len(repo_calls(n))
        go(tmp_path, advs, n, now=NOW + 3600 * hour)
        assert len(repo_calls(n)) - before <= verify.MAX_REPO_FETCHES
    assert [one(tmp_path, a, "Docker") for a in order[3:]] == [("confirmed", "match")] * 2
    assert [one(tmp_path, a, "Docker") for a in order[:3]] == [("unknown", "unread")] * 3


def test_a_withdrawn_entry_confirms_no_withdrawal(tmp_path):
    """Support only. CISA lists the CVE under another product, so nothing supports this
    one; the vendor's entry, withdrawn, names it. Judged with the entry the notice would
    be ``confirmed``, why ``withdrawn``. The entry may not say so: the result is what the
    database and the catalog gave."""
    a = cve_thread(level="notice")
    entry = repo_adv(cve=CVE, withdrawn_at="2026-11-02T00:00:00Z")
    (tmp_path / "with").mkdir(), (tmp_path / "without").mkdir()
    n = net((verify.KEV_URL, kev((CVE, "Cisco", "IOS XE"))), (rurl(CC_REPO, G1), entry))
    go(tmp_path / "with", [a], n)
    go(tmp_path / "without", [a], net((verify.KEV_URL, kev((CVE, "Cisco", "IOS XE")))))
    assert repo_calls(n) == [rurl(CC_REPO, G1)]
    assert one(tmp_path / "with", a) == one(tmp_path / "without", a) == ("contradicted", "unsupported")


def test_the_entry_stands_for_an_alias_the_database_tied_and_now_lacks(tmp_path):
    """The cache holds the alias as tied; the database then answers 404 for it. Without
    the entry no read of this run stands for the tied alias and the thread is unread."""
    a = cve_thread()
    n = net((verify.KEV_URL, kev()), (gurl(G1), ghsa(cve=CVE)))
    go(tmp_path, [a], n)
    assert one(tmp_path, a) == ("confirmed", "match")
    b = cve_thread(aliases=[G1, G2])  # another state of the thread: read at once
    n.set(gurl(G1), 404)
    go(tmp_path, [a, b], n, now=NOW + 3600)
    assert one(tmp_path, b) == ("unknown", "unread") and verify._alias_state(verify.load(tmp_path), CVE, G1) == "tied"
    n.set(rurl(CC_REPO, G1), repo_adv(cve=CVE))
    go(tmp_path, [a, b], n, now=NOW + 7200)
    assert one(tmp_path, b) == ("confirmed", "match")


# ------------------------------------------------------------------ pyfd review: what the first review round found

def test_more_cves_than_a_record_may_name_tie_nothing_and_refuse_no_reading(tmp_path):
    """The entry's CVE fields are optional beside a GHSA first id (19tb): 51 of them, or
    one repeated 51 times, leave that reading what it was. Beside a CVE first id 51
    different CVEs tie nothing; one CVE repeated is one CVE."""
    many_cves = [{"type": "CVE", "value": f"CVE-2026-{20000 + i}"} for i in range(51)]
    same = [{"type": "CVE", "value": CVE}] * 51
    for i, ids in enumerate([many_cves, same]):
        (tmp_path / f"g{i}").mkdir()
        a = adv()
        go(tmp_path / f"g{i}", [a], net((rurl(CC_REPO, G1), repo_adv(identifiers=ids))))
        assert one(tmp_path / f"g{i}", a) == ("confirmed", "match")
    for i, (ids, want) in enumerate([(many_cves + [{"type": "CVE", "value": CVE}], ("unknown", "unauthoritative")),
                                     (same, ("confirmed", "match"))]):
        (tmp_path / f"c{i}").mkdir()
        a = cve_thread()
        go(tmp_path / f"c{i}", [a], net((verify.KEV_URL, kev()), (rurl(CC_REPO, G1), repo_adv(identifiers=ids))))
        assert one(tmp_path / f"c{i}", a) == want


@pytest.mark.parametrize("answer", [500, 301, TimeoutError()])
def test_a_contradiction_waits_for_the_entry_that_could_end_it(tmp_path, answer):
    """Decided, and the same as a GHSA first id (19tb): while the repository that could tie
    the alias gives no answer, "nothing supports this" is not known, so it is not said.
    The thread is unread and asked again each run; the repository's answer settles it."""
    a = cve_thread(level="notice")
    n = net((verify.KEV_URL, kev((CVE, "Cisco", "IOS XE"))), (rurl(CC_REPO, G1), answer))
    go(tmp_path, [a], n)
    assert one(tmp_path, a) == ("unknown", "unread")
    n.set(rurl(CC_REPO, G1), 404)
    go(tmp_path, [a], n, now=NOW + 3600)
    assert one(tmp_path, a) == ("contradicted", "unsupported")


def test_an_answer_the_run_already_has_is_used_after_its_seconds_are_over(tmp_path):
    """Two states of one thread share the alias and the repository. The first is answered
    404 as the seconds run out; the second makes no request, and has that answer: its
    result is the database's, not unread."""
    a, b = cve_thread(title="one"), cve_thread(title="two", level="notice")
    found = set()
    for part in (4, 5, 6, 7, 8, 9, 10, 12):
        d = tmp_path / str(part)
        d.mkdir()
        n = net((verify.KEV_URL, kev()), (rurl(CC_REPO, G1), 404))
        go(d, [a, b], n, clock=Clock(verify.RUN_SECONDS / part))
        if len(repo_calls(n)) == 1:
            found.add(part)
            assert "unread" not in (one(d, a)[1], one(d, b)[1])
    assert found


def test_a_thread_comes_first_whichever_threads_wait_beside_it(tmp_path):
    """The threads that wait change from run to run. ``always`` takes four of the five
    requests every hour and is never answered; ``sometimes`` is there on odd hours only and
    needs two, so it is read only in an hour it comes first. A start counted from the
    number waiting can give it the second place every time it waits; a place drawn for
    each hour cannot."""
    g = [f"GHSA-{c * 4}-{c * 4}-{c * 4}" for c in "234"]
    always = adv(id="CVE-2026-9100", aliases=g[:2], level="notice", products=("Docker",), title="always")
    filler = adv(id="CVE-2026-9101", aliases=g[:2], level="notice", products=("Docker",), title="filler")
    sometimes = adv(id="CVE-2026-9102", aliases=g[2:], level="notice", products=("Docker",), title="sometimes")
    n = net((verify.KEV_URL, kev()))
    for i in g[:2]:
        n.set(rurl("docker/cli", i), TimeoutError()).set(rurl("moby/moby", i), TimeoutError())
    n.set(rurl("moby/moby", g[2]), repo_adv(g[2], repo="moby/moby", pkgs=(("go", "github.com/moby/moby"),),
                                             cve="CVE-2026-9102"))
    for hour in range(24):
        go(tmp_path, [always, sometimes] if hour % 2 else [always, filler], n, now=NOW + 3600 * hour)
    assert one(tmp_path, sometimes, "Docker") == ("confirmed", "match")


def test_a_ghsa_first_thread_reads_an_answer_the_run_has_after_its_seconds_are_over(tmp_path):
    """The same for a GHSA first id (19tb): a CVE-first thread's request got the entry;
    the thread that leads with that id reads it though no request may be made now."""
    a, b = adv(), cve_thread(level="notice")
    found = set()
    for part in (4, 5, 6, 7, 8, 9, 10, 12):
        d = tmp_path / str(part)
        d.mkdir()
        n = net((verify.KEV_URL, kev()), (rurl(CC_REPO, G1), repo_adv(cve=CVE)))
        go(d, [a, b], n, clock=Clock(verify.RUN_SECONDS / part))
        if len(repo_calls(n)) == 1:
            found.add(part)
            assert one(d, a) == ("confirmed", "match") and one(d, b) == ("contradicted", "below-source")
    assert found
