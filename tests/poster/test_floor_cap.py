"""A thread's floor is held to what its product's scope class can carry
(ai-tools-alerts#aqcf, point a). The MCP SDKs became catalog products (wa6n), whose
class cap is notice, while their threads posted before stood at high on a floor no
reading could reach any more; the recompute never went below it. Unit tests of
``Ruleset.ceiling`` and ``recompute.floor``, then ``main.run`` one run an hour with the
fake relay, KEV fetch and advisory API, as test_former_names does."""

import json
from dataclasses import replace

import pytest

from aitools_alerts import ruleset
from aitools_alerts.poster import main, recompute, rules
from aitools_alerts.poster.ledger import Ledger

from advisories import ghsa_json
from test_advisory_recompute import thread as entry_at
from test_main import T0, env, finding  # noqa: F401  (env is a fixture)
from test_recompute import _kev_with_its_fix, levels  # noqa: F401  (an autouse fixture)
from test_recompute_names import entries, run, sent, state

RS = ruleset.load()
G = "GHSA-abcd-efgh-ijkl"
TS, PY, GIT = "MCP TypeScript SDK", "MCP Python SDK", "git"
REPO = "modelcontextprotocol/typescript-sdk"
SDK = dict(packages=[("npm", "@modelcontextprotocol/sdk", "< 1.24.0", "1.24.0")], repo=REPO)
V2 = dict(packages=[("npm", "@modelcontextprotocol/server", ">= 2.0.0, < 2.3.0", "2.3.0")], repo=REPO)
GIT_ADV = dict(packages=[], repo="git/git")


def test_the_ceiling_is_the_highest_level_the_products_class_can_carry():
    assert RS.ceiling(TS) == RS.ceiling("@modelcontextprotocol/sdk") == "notice"  # catalog
    assert RS.ceiling(PY) == RS.ceiling("mcp") == "notice"
    assert RS.ceiling(GIT) == "high"  # out, with channel_if: its own rows reach channel_if_cap
    assert RS.ceiling("MCP Inspector") == "high"  # catalog, with channel_if
    assert RS.ceiling("OpenSSH") == "notice"  # out
    assert RS.ceiling("Claude Code") == RS.ceiling("MCP servers and clients") == "critical"  # channel
    assert RS.ceiling("MCP things") is None and RS.ceiling(None) is None


def test_the_floor_is_held_to_the_ceiling_of_the_scope_it_is_judged_under():
    ts, git = rules.scope_named(TS, former=True), rules.scope_named(GIT)
    for floor in (None, "high", "critical"):
        e = replace(entry_at(level="high"), floor=floor)
        assert recompute.floor(e, RS, ts) == "notice"
        assert recompute.floor(e, RS) == ("high" if floor in (None, "high") else "critical")  # no scope: as before
        assert recompute.floor(e, RS, git) == "high"
    assert recompute.floor(replace(entry_at(level="notice"), floor=None), RS, ts) == "notice"


def sdk_thread(env, name=TS, product="npm:@modelcontextprotocol/sdk", repo=REPO, level="high", floor=None):
    """A thread as the poster posted it before wa6n: under the product's old name, at
    ``level``, with no claim on its root and (by default) no recorded floor."""
    scope = rules.scope_named(name, former=True)
    f = finding(fid=G, product=product, severity="high", fixed="1.24.0",
                sources=(f"https://github.com/{repo}/security/advisories/{G}",))
    c = main.inputs.candidate_from(main.candidates.from_collector({"schema_version": 1, "findings": [f]})[0].to_dict())
    adv = main.compose.root_post(c, (level, None), scope, posted_at=T0 - 600)[1]
    with Ledger(env.config.ledger) as led:
        led.record_root(adv, "ef" * 32, {"feed": "ef" * 32}, scope=name, exploited=False, now=T0 - 600, floor=floor)
    (e,) = entries(env)
    assert "claim" not in e and e.get("floor") == floor and e["level"] == level


def test_a_catalog_thread_at_high_with_no_floor_and_no_claim_falls_to_notice_with_no_person_acting(env):
    """Acceptance (aqcf): its vendor's reviewed advisory, read whole, gives the catalog
    product notice. A wait starts, the level is held 24 hours over complete reads, and
    the run after lowers it once, by the scheduled runs alone."""
    sdk_thread(env)
    env.api.put(G, ghsa_json(G, **SDK))
    assert sent(env, 1, 24) == []
    root = entries(env)[0]["root_event_id"]
    assert state(env)["dwell"][root]["level"] == "notice"
    assert levels(run(env, 25)) == [{"level": "notice"}]
    (e,) = entries(env)
    assert (e["level"], e["lowered"], e.get("floor")) == ("notice", True, None)  # no candidate came to record one
    assert "claim" not in e and "ended" not in e  # the lowering enrols nothing: only a root's claim does
    assert sent(env, 26, 60) == [] and entries(env)[0]["level"] == "notice"


def test_a_recorded_floor_of_high_holds_a_catalog_thread_no_longer(env):
    sdk_thread(env, name=PY, product="pip:mcp", repo="modelcontextprotocol/python-sdk", floor="high")
    env.api.put(G, ghsa_json(G, packages=[("pip", "mcp", "< 1.9", "1.9")], repo="modelcontextprotocol/python-sdk"))
    assert sent(env, 1, 25) == [(25, "notice")]
    assert sent(env, 26, 50) == [] and entries(env)[0]["floor"] == "high"  # the record stands; only its use is capped
    e = replace(entry_at(level="notice"), floor="high")
    assert recompute.floor(e, RS, rules.scope_named("Claude Code")) == "high"  # a channel product: the old floor holds


def test_an_advisory_that_names_no_product_of_the_thread_moves_nothing(env):
    """Point c: the TypeScript SDK's version 2 server package is no package the scope
    entry binds. The reading counts, but names none of the products the thread's name
    stands for: unknown, so nothing starts and nothing is lowered."""
    sdk_thread(env)
    env.api.put(G, ghsa_json(G, **V2))
    assert sent(env, 1, 48) == [] and state(env)["dwell"] == {} and env.api.calls
    assert entries(env)[0]["level"] == "high"
    with Ledger(env.config.ledger) as led:
        (e,) = led.entries()
    counted = []
    found, known = recompute.support(e, rules.scope_named(TS, former=True), None, RS,
                                     main.sources.Reader(env.api).read, counted)[:2]
    assert (found, known) == (ruleset.NONE, False) and [s for s, _ in counted] == ["ghsa"]  # read, counted, names none


@pytest.mark.parametrize("floor", [None, "high"])
def test_a_git_thread_keeps_a_floor_of_high(env, floor):
    """git is out with channel_if: what its own rows give reaches high, so its floor does."""
    sdk_thread(env, name=GIT, product="git", repo="git/git", floor=floor)
    env.api.put(G, ghsa_json(G, packages=[], repo="git/git", cwes=()))
    assert sent(env, 1, 30) == [] and entries(env)[0]["level"] == "high"
    assert state(env)["dwell"] == {} and env.api.calls  # read, and no wait for less than high
    with Ledger(env.config.ledger) as led:
        (e,) = led.entries()
    counted = []
    found, known = recompute.support(e, rules.scope_named(GIT), None, RS, main.sources.Reader(env.api).read, counted)[:2]
    assert (found, known, len(counted)) == (ruleset.NONE, True, 1)  # a whole read gives nothing: the floor holds it


def test_a_withdrawn_advisory_takes_a_catalog_thread_with_a_recorded_high_floor_out_and_back(env):
    """With the floor held to notice, what the sources state decides, as for any thread
    whose prose floor is notice (kk2q): the withdrawal after 24 hours of complete reads,
    and, published again with only notice supported, no reply: the thread has no claim, so on
    readers the withdrawal waits as an offer, and a notice reply would replace it and show high
    while it waited (``recompute.below_widest``). A read supporting high restores it."""
    from test_withdrawn_state import moved, moves
    sdk_thread(env, floor="high")
    env.api.put(G, ghsa_json(G, withdrawn_at="2026-11-06T00:00:00Z", **SDK))
    assert moved(env, 1, 24) == [] and entries(env)[0]["level"] == "high"
    assert moves(run(env, 25)) == ["withdrawn"] and entries(env)[0]["withdrawn"] == ["feed"]
    env.api.put(G, ghsa_json(G, **SDK))
    assert moved(env, 26, 30) == [] and entries(env)[0]["withdrawn"] == ["feed"]
    (e,) = entries(env)
    assert e["widest"] == "high" and "claim" not in e


def test_a_withdrawn_catalog_thread_with_a_recorded_high_floor_is_raised_only_to_what_a_read_supports():
    """``raised`` (a busy thread's check, ``Run._raise_clears``) caps the floor as ``judge``
    does: an unknown read raises a withdrawn thread to nothing, its floor no longer to high."""
    e = replace(entry_at(level="high"), floor="high", withdrawn=["feed"])
    ts = rules.scope_named(TS, former=True)
    assert e.gone and recompute.raised(e, ts, None, RS, lambda i: None) is None
    assert recompute.raised(e, rules.scope_named("Claude Code"), None, RS, lambda i: None) == "high"


def test_a_thread_with_no_claim_lowered_once_is_not_lowered_again(env):
    """A reader shows a thread at its widest level while a lowering waits, and a newer
    lowering replaces the one it applied: OpenSSH, critical lowered to high, would show
    critical again while a lowering to notice waited. So it stays at high."""
    sdk_thread(env)
    data = json.loads(env.config.ledger.read_text())
    data["entries"][0]["lowered"] = True
    env.config.ledger.write_text(json.dumps(data))
    env.api.put(G, ghsa_json(G, **SDK))
    assert sent(env, 1, 40) == [] and state(env)["dwell"] == {} and entries(env)[0]["level"] == "high"
    e = replace(entry_at(), claim=None, lowered=True, level="high")
    assert recompute.below_widest(e)  # widest unknown: taken as critical
    assert recompute.below_widest(replace(e, widest="critical"), "notice")
    assert not recompute.below_widest(replace(e, widest="critical"), "critical")  # a full restore is allowed
    assert not recompute.below_widest(replace(e, widest="high"))  # raised back to its widest: may be lowered again
    assert not recompute.below_widest(replace(e, claim="x"))
    assert not recompute.below_widest(replace(e, lowered=None))

