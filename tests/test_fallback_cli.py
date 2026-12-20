"""A level the relay bot named stays applied through the CLI while a lower one waits or
is refused (ai-tools-alerts#z3bp): a served mirror, the real verifier, a fake network."""

import json
from pathlib import Path

from aitools_alerts import cli, config, pull, verify
from aitools_alerts.state import State
from test_curator_hold_cli import levels, serve
from test_refusal_memory_cli import M, MALWARE, RETRY, thread
from test_unverified_cli import C0, WAIT, clock_at, lower
from test_verify import G1, Net, ghsa, gurl
from test_verify_cli import env, feed, out_of, use  # noqa: F401 - env and feed are fixtures

DOWN = OSError("down")


def shown(capsys) -> dict:
    """The one match of ``check --json``, after a pull."""
    assert cli.main(["pull"]) == 0
    (d,) = json.loads(out_of(capsys, ["check", "--json"])[1])
    return d


def stood_high(feed, monkeypatch, capsys, reader_clock):
    """critical, lowered to high with no source to read; high has stood; then lowered to
    notice, listed from C0 + WAIT + 100."""
    m, root, low = thread(feed, reader_clock)
    clock_at(monkeypatch, M)
    use(monkeypatch, Net().set(gurl(G1), DOWN))
    assert levels(capsys) == {G1: "critical"}
    serve(m, reader_clock, C0 + WAIT)
    assert levels(capsys) == {G1: "high"}
    lowest = lower(m, root, "notice", at=C0 + 50)
    at = C0 + WAIT + 100
    serve(m, reader_clock, at)
    clock_at(monkeypatch, at)
    return m, root, low, lowest, at


def test_the_level_that_stood_stays_while_the_lower_one_waits_its_own_72_hours(feed, monkeypatch, capsys, reader_clock):
    m, root, low, lowest, at = stood_high(feed, monkeypatch, capsys, reader_clock)
    d = shown(capsys)
    assert (d["level"], d["lowering_waits"], d["lowering_refused"]) == ("high", "notice", None)
    assert State.load().lowerings == {low["id"]: C0, lowest["id"]: at}
    serve(m, reader_clock, at + WAIT - 1)
    assert shown(capsys)["level"] == "high"
    serve(m, reader_clock, at + WAIT)
    assert shown(capsys)["level"] == "notice"


def test_a_lower_one_the_source_refuses_leaves_the_level_the_source_supports(feed, monkeypatch, capsys, reader_clock):
    m, root, low, lowest, at = stood_high(feed, monkeypatch, capsys, reader_clock)
    use(monkeypatch, Net().set(gurl(G1), ghsa()))  # the source gives high
    assert cli.main(["pull"]) == 0
    cli.main(["verify"])
    d = shown(capsys)
    assert (d["level"], d["lowering_waits"], d["lowering_refused"]) == ("high", None, "notice")
    assert State.load().refusals == {root["id"]: ["high", at]}
    serve(m, reader_clock, at + 5 * WAIT)  # the refused reply's wait does not run; the level's own reply stands
    d = shown(capsys)
    assert (d["level"], d["lowering_refused"]) == ("high", "notice")
    assert State.load().lowerings == {low["id"]: C0, lowest["id"]: at + 5 * WAIT}


def test_support_for_more_than_the_level_that_stood_ends_it(feed, monkeypatch, capsys, reader_clock):
    m, root, low, lowest, at = stood_high(feed, monkeypatch, capsys, reader_clock)
    use(monkeypatch, Net().set(gurl(G1), MALWARE))  # the source gives critical
    assert cli.main(["pull"]) == 0
    cli.main(["verify"])
    d = shown(capsys)
    assert (d["level"], d["lowering_refused"]) == ("critical", "notice")
    assert State.load().refusals == {root["id"]: ["critical", at]}
    use(monkeypatch, Net().set(gurl(G1), DOWN))  # and no failed read brings either level back
    for later in (at + WAIT, at + 5 * WAIT):
        serve(m, reader_clock, later)
        clock_at(monkeypatch, later)
        assert shown(capsys)["level"] == "critical"
        assert State.load().lowerings == {low["id"]: later, lowest["id"]: later}  # each level's wait is held


def test_support_read_for_the_alert_as_shown_at_the_level_that_stood_ends_it(feed, monkeypatch, capsys, reader_clock):
    m, root, low, lowest, at = stood_high(feed, monkeypatch, capsys, reader_clock)
    # the alert as shown at high was read critical; the lowering's own question was never read
    t = next(t for t in pull.advisories(State.load()) if t.root_id == root["id"])
    state = cli.replace(pull.widest(t), level="high")
    verify.run([state], [state], State.load().dir, fetch=Net().set(gurl(G1), MALWARE), now=at - 10)
    d = shown(capsys)
    assert d["level"] == "critical" and State.load().refusals == {root["id"]: ["critical", at - 10]}


def test_a_refused_lowering_replaced_by_a_lower_one_never_applies_behind_failing_reads(feed, monkeypatch, capsys,
                                                                                         reader_clock):
    m, root, low = thread(feed, reader_clock)
    clock_at(monkeypatch, M)
    use(monkeypatch, Net().set(gurl(G1), MALWARE))  # the source gives critical: high is refused
    cli.main(["verify"])
    assert State.load().refusals == {root["id"]: ["critical", M]}
    lowest = lower(m, root, "notice", at=C0 + 50)
    use(monkeypatch, Net().set(gurl(G1), DOWN))
    for at in (C0 + 100, C0 + WAIT + 100, C0 + 5 * WAIT):
        serve(m, reader_clock, at)
        clock_at(monkeypatch, at)
        d = shown(capsys)
        assert (d["level"], d["lowering_waits"]) == ("critical", None)
        assert State.load().lowerings == {low["id"]: at, lowest["id"]: at}
        assert State.load().refusals == {root["id"]: ["critical", M]}


def test_no_level_of_a_key_on_probation_stands(feed, monkeypatch, capsys, reader_clock):
    m, root, low, lowest, at = stood_high(feed, monkeypatch, capsys, reader_clock)
    st = State.load()
    with st.locked():
        st.probation = {"strikes": {}, "since": {m.bot: at}}
        st.save_unverified()
    serve(m, reader_clock, at + 60)
    clock_at(monkeypatch, at + 60)
    assert shown(capsys)["level"] == "critical"  # the root's key signed both replies: neither counts
    assert State.load().lowerings == {low["id"]: at + 60, lowest["id"]: at + 60}


def test_a_reply_omitted_and_listed_again_by_pull_alone_starts_its_wait_again(feed, monkeypatch, capsys, reader_clock):
    m, root, low, lowest, at = stood_high(feed, monkeypatch, capsys, reader_clock)
    assert shown(capsys)["level"] == "high"
    m.clock = reader_clock.at = at + 100
    m.checkpoint(ids=[i for i in m.honest_ids(at + 100) if i != low["id"]], now=at + 100)  # the first reply is left out
    m.write(Path(config.load().mirror_url[len("file://"):]))
    assert cli.main(["pull"]) == 0  # taken by ``pull`` alone: no command that shows alerts
    assert State.load().lowerings == {lowest["id"]: at}
    serve(m, reader_clock, at + 200)  # listed again
    d = shown(capsys)
    assert d["level"] == "critical" and State.load().lowerings == {low["id"]: at + 200, lowest["id"]: at}
