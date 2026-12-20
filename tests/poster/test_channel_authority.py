"""Every channel product's authority is where its vendor publishes (ai-tools-alerts#36r3).

Cursor's advisories are repository advisories of cursor/cursor, outside every GitHub
registry: the page's Software block names the bare word "Cursor", and GitHub's global
database holds none of them. With cursor.com/ as its one authority, every one was
skipped as "no authoritative source" for good. ``tests/fixtures/scope/channel-advisories.json``
names, for each channel product, the last advisory its vendor published that names it,
with the package it names, or why there is none; the scope file must hold an authority
at which that advisory is published, and the ruleset must read that package as it."""

import datetime as dt
import json
import re
from pathlib import Path

import pytest

import test_main
from advisories import repo_json
from aitools_alerts import ruleset, schema, verify
from aitools_alerts.poster import rules
from pages import advisory_page
from test_main import DAY, T0, at, finding

FIXTURE = Path(__file__).resolve().parent.parent / "fixtures" / "scope" / "channel-advisories.json"
ROWS = json.loads(FIXTURE.read_text())["products"]
CURSOR = "https://github.com/cursor/cursor/security/advisories/GHSA-9c7f-cw7v-hw39"
CURSOR_ID = "GHSA-9c7f-cw7v-hw39:cursor-agent"  # the collector's id: the GHSA and a thread slug
CATALOG = "0c5d7a9e-3b1f-4c2a-9d8e-6f4a2b1c0e9d"
env = test_main.env


def _channel_products():
    """Every name a channel-class text resolves to: entries with identities, and components."""
    out = {}
    for e in schema.load_scope():
        if e.scope_class != "channel":
            continue
        if e.match or e.package:
            out[e.name] = e
        for c in e.components:
            out[c.name] = rules.scope_named(c.name)
    return out


PRODUCTS = _channel_products()


def _repository_authority(scope) -> bool:
    """An authority prefix that is one GitHub repository, github.com/<owner>/<repo>/."""
    return any(re.fullmatch(r"github\.com/[^/]+/[^/]+/", a) for a in scope.authority)


def test_the_fixture_lists_every_channel_product():
    assert sorted(ROWS) == sorted(PRODUCTS)


@pytest.mark.parametrize("name", sorted(PRODUCTS))
def test_the_vendors_last_advisory_is_under_an_authority_and_names_the_product(name):
    row, scope = ROWS[name], PRODUCTS[name]
    if row["advisory"] is None:
        assert isinstance(row.get("why"), str) and len(row["why"]) > 20, f"{name}: no advisory and no reason"
        return
    assert rules.authoritative(row["advisory"], scope), \
        f"{name}: no authority of it in spec/scope.json covers {row['advisory']}, where its vendor published"
    eco, _, pkg = row["package"].partition(":")  # as GitHub's advisory API states it
    bound = ruleset.load()._bound("ghsa", {"packages": [{"ecosystem": eco, "name": pkg}]})
    assert list(bound) == [scope.name], f"{name}: the ruleset does not read {row['package']} as this product"


@pytest.mark.parametrize("name", sorted(n for n, s in PRODUCTS.items() if not _repository_authority(s)))
def test_a_channel_product_without_a_repository_authority_says_why(name):
    assert ROWS[name]["advisory"] is None and ROWS[name].get("why"), name


def test_the_check_fails_for_cursor_and_gemini_cli_as_they_were():
    """The motivating cases, with the authorities they had before 36r3."""
    cursor = rules.scope_named("Cursor")
    gemini = rules.scope_named("Gemini CLI")
    was = {"Cursor": schema.ScopeEntry(**{**cursor.__dict__, "authority": ("cursor.com/",)}),
           "Gemini CLI": schema.ScopeEntry(**{**gemini.__dict__, "authority": ("github.com/google-gemini/gemini-cli/",)})}
    for name, old in was.items():
        assert not rules.authoritative(ROWS[name]["advisory"], old), name
        assert rules.authoritative(ROWS[name]["advisory"], PRODUCTS[name]), name


# ---------------------------------------------------------------- which block is the product

def _block(name, ecosystem):
    return rules.Block(name=name, ecosystem=ecosystem, affected="< 1.0.0", patched="1.0.0")


@pytest.mark.parametrize("block, product, want", [
    (("Cursor", ""), "Cursor", True),  # Software: the bare word, read as other:cursor
    (("cursor", ""), "Cursor", True),
    (("Cursor", "npm"), "Cursor", False),  # npm:cursor is another package
    (("Cursor", "pip"), "Cursor", False),
    (("Cursor", ""), "Claude Code", False),  # it is Cursor, never another product
    (("Cursor IDE", ""), "Cursor", True),  # an identity by its name, as before
    (("openclaw/clawhub", ""), "ClawHub", True),
    (("@google/gemini-cli", "npm"), "Gemini CLI", True),
    (("Codex IDE Extension", "vs code"), "Codex", False),
])
def test_is_product(block, product, want):
    assert rules._is_product(_block(*block), rules.scope_named(product)) is want


@pytest.mark.parametrize("eco", ["", "other"])
def test_the_ruleset_reads_both_api_spellings_of_a_software_block_as_the_poster_does(eco):
    rs = ruleset.load()
    assert list(rs._bound("ghsa", {"packages": [{"ecosystem": eco, "name": "Cursor"}]})) == ["Cursor"]
    assert list(rs._bound("ghsa", {"packages": [{"ecosystem": eco, "name": "openclaw/clawhub"}]})) == ["ClawHub"]
    assert rs._bound("ghsa", {"packages": [{"ecosystem": "npm", "name": "Cursor"}]}) == {}


def test_a_software_name_spelled_as_a_registry_key_names_nothing():
    """A package of GitHub's "other" ecosystem cannot pose as a registry package: the
    ruleset never reads a name holding ':' alone (version 3 refused one with no
    ecosystem; the poster reads only pages under the product's own authority)."""
    rs = ruleset.load()
    assert rs._bound("ghsa", {"packages": [{"ecosystem": "other", "name": "npm:@anthropic-ai/claude-code"}]}) == {}
    fields = {"ghsa_id": "GHSA-aaaa-bbbb-cccc", "type": "reviewed", "severity": "high", "withdrawn_at": None,
              "repository": None, "cvss_vector": None, "cwes": ["CWE-78"],
              "packages": [{"ecosystem": "other", "name": "npm:@anthropic-ai/claude-code", "range": "< 2", "first_patched": "2"}]}
    assert rs.read("ghsa", fields) == {}


def test_another_repository_naming_cursor_is_not_cursors_source():
    """An owner on the primary list publishing a Software block named Cursor is not Cursor's vendor."""
    other = "https://github.com/anthropics/claude-code/security/advisories/GHSA-9c7f-cw7v-hw39"
    assert schema.is_primary(other) and not rules.authoritative(other, rules.scope_named("Cursor"))


# ---------------------------------------------------------------- through a run

def _cursor(env, published):
    page = advisory_page("GHSA-9c7f-cw7v-hw39", package="Cursor", ecosystem=None, affected="< 3.32.25",
                         patched="3.32.25", severity="High", repo="cursor/cursor",
                         title="Cursor Desktop extension signature verification bypass",
                         description="A malicious extension installed from outside the official marketplace "
                                     "could execute code with the user's privileges.")
    env.pages.put(CURSOR, page)
    env.api.put("GHSA-9c7f-cw7v-hw39", 404)  # not in GitHub's global database
    f = finding(fid=CURSOR_ID, product="cursor-agent", severity="high", fixed=None, sources=(CURSOR,))
    f["sources"][0]["published_at"] = published
    env.collector([f])


def _iso(t):
    return dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_a_cursor_repository_advisory_is_confirmed_and_posts_as_a_notice(env, capsys):
    """The vendor's page confirms it. GitHub's database has no entry for it, so no
    structured reading sets a level, and the page's severity word sets none (9kgk): it is
    a notice, held, counted in the daily digest and the weekly summary, never a root."""
    _cursor(env, _iso(T0 - DAY))
    _, summary, relay = env.run()
    err = capsys.readouterr().err
    assert "no authoritative source" not in err and "names another package" not in err, err
    assert "roots=0" in summary and "held=1" in summary and relay.calls == [], summary
    assert [h["adv"]["id"] for h in env.state()["held"]] == [CURSOR_ID]
    _, _, relay = env.run(now=at(5, 9))
    assert [c[2] for c in relay.calls] == ["Daily digest for 2026-11-05: no new alerts. 1 notice added to the "
                                           "catalog this week: https://buzz.ai-tools.md/alerts/"]
    _, _, relay = env.run(now=at(9, 9))  # Monday: the weekly summary on the feed counts it
    assert len(relay.calls) == 1 and "- Cursor: 1" in relay.calls[0][2]


def test_the_cursor_notice_reaches_the_catalog_channel(env, monkeypatch):
    monkeypatch.setitem(test_main.NAME, CATALOG, "catalog")
    _cursor(env, _iso(T0 - DAY))
    code, summary, relay = env.run(catalog_channel=CATALOG)
    assert code == 0 and "held=1" in summary and [c[0] for c in relay.calls] == ["catalog"], summary
    b = schema.parse_post(relay.calls[0][2])
    assert (b.id, b.level) == (CURSOR_ID, "notice")
    assert [(p.name, p.ecosystem, p.affected, p.fixed) for p in b.products] == [("Cursor", "cursor", "<3.32.25", "3.32.25")]


# ---------------------------------------------------------------- ai-tools-alerts#m50q

CURSOR_GHSA = "GHSA-9c7f-cw7v-hw39"
AV_L = "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"


def _cursor_entry(env, patched="3.32.25", cwes=("CWE-347",)):
    """cursor/cursor's own entry, with the fields GitHub's API gave for it on 2026-12-20."""
    env.api.put_repo("cursor/cursor", CURSOR_GHSA, repo_json(
        CURSOR_GHSA, "cursor/cursor", cwes=cwes, packages=[("other", "Cursor", "< 3.32.25", patched)], vector=AV_L))


def _member(env, entry):
    adv = schema.validate(entry["advisory"])

    def fetch(url, etag, limit, timeout):
        return (404, None, b"") if url == verify.KEV_URL else env.api(url, etag, limit, timeout)
    cache = verify.run([adv], [adv], env.config.ledger.parent, fetch=fetch, now=T0)
    return verify.result_for(adv, cache)


def test_the_cursor_advisory_posts_at_high_from_cursors_own_entry(env):
    """Acceptance: GHSA-9c7f-cw7v-hw39's shape. The database has no entry; cursor/cursor's
    own states CWE-347 and a patched version, which ruleset 5 rates high for a channel
    product: a root at high, which a member's check confirms from the same entry."""
    _cursor(env, _iso(T0 - DAY))
    _cursor_entry(env)
    _, summary, relay = env.run()
    assert "roots=1" in summary and "held=0" in summary and [c[0] for c in relay.calls if c[1] is None] == ["feed"]
    (e,) = env.ledger()[0]
    assert (e["advisory"]["id"], e["level"], e["scope"]) == (CURSOR_ID, "high", "Cursor") and e["claim"]
    assert [u for u in env.api.calls if "/repos/" in u] == [
        "https://api.github.com/repos/cursor/cursor/security-advisories/" + CURSOR_GHSA]
    (got,) = _member(env, e).values()
    assert (got["result"], got["why"]) == ("confirmed", "match")


@pytest.mark.parametrize("patched, cwes", [(None, ("CWE-347",)), ("3.32.25", ("CWE-352",)), ("3.32.25", ())])
def test_the_cursor_entry_without_a_fix_or_a_listed_weakness_stays_a_notice(env, patched, cwes):
    _cursor(env, _iso(T0 - DAY))
    _cursor_entry(env, patched, cwes)
    _, summary, relay = env.run()
    assert "roots=0" in summary and "held=1" in summary and relay.calls == [], summary


def test_the_cursor_advisory_eleven_days_old_at_first_sight_stays_a_notice(env):
    """0dvh is unchanged: the notice of 2026-12-15, whose source was of 12-04, posts no
    root under ruleset 5 either. It is in the catalog, as it was."""
    _cursor(env, _iso(T0 - 11 * DAY))
    _cursor_entry(env)
    _, summary, relay = env.run()
    assert "roots=0" in summary and "held=1" in summary and "aged=1" in summary and relay.calls == [], summary
