"""The memory of a refused relay-bot lowering through the CLI (ai-tools-alerts#ha3b): it
keeps the level a source supported and the time of the read, it refuses whatever a cached
answer says, and only a later read brings it down."""

import json
from dataclasses import replace

import pytest

from aitools_alerts import cli, config, pull, verify
from aitools_alerts.state import State
from mirror_helpers import T0
from test_curator_hold_cli import ALL, AT, DAY, levels, serve
from test_narrowing_cli import PAST, narrow
from test_unverified_cli import C0, WAIT, clock_at, lower, refusal
from test_verify import CVE, G1, KEV_CC, Net, ghsa, gurl
from test_verify_cli import bot, env, feed, out_of, use  # noqa: F401 - env and feed are fixtures

M = C0 - 50  # this machine's clock at the first read: before the checkpoints the tests go on to
MALWARE = ghsa(type="malware")  # the source gives critical
RETRY = verify.RETRY_S + 60  # on from a read: its result is due again


def remember(mem):
    """Put ``mem`` in the stored record, as an earlier command would have left it."""
    st = State.load()
    with st.locked():
        st.refusals = mem
        st.save_unverified()


def thread(feed, reader_clock, level="critical", to="high", ident=G1):
    m = feed([bot(id=ident, level=level)], ALL)
    root = m.events["feed.json"][0]
    low = lower(m, root, to)
    serve(m, reader_clock, C0)
    assert cli.main(["pull"]) == 0
    return m, root, low


def command(m, argv=("check",)):
    a = cli._parser().parse_args(list(argv))
    a.root, a.ignored_env, a.settings = m.root, [], config.load()
    return a


def test_the_memory_holds_the_level_the_source_supported_and_the_time_of_the_read(feed, monkeypatch, capsys,
                                                                                  reader_clock):
    m, root, _ = thread(feed, reader_clock, to="notice")
    clock_at(monkeypatch, M)
    use(monkeypatch, Net().set(gurl(G1), ghsa()))  # the source gives high
    assert refusal(G1, "notice", "high") in out_of(capsys, ["verify"])[1]
    assert State.load().refusals == {root["id"]: ["high", M]}
    clock_at(monkeypatch, M + RETRY)
    use(monkeypatch, Net().set(gurl(G1), MALWARE))  # read again: critical
    cli.main(["verify"])
    assert State.load().refusals == {root["id"]: ["critical", M + RETRY]}
    clock_at(monkeypatch, M + 2 * RETRY)
    use(monkeypatch, Net().set(gurl(G1), ghsa()))  # and high again: the level stays, the time moves on
    cli.main(["verify"])
    assert State.load().refusals == {root["id"]: ["critical", M + 2 * RETRY]}
    serve(m, reader_clock, C0 + 5 * WAIT)
    assert levels(capsys) == {G1: "critical"}


def test_confirming_a_lowering_to_high_leaves_a_later_one_to_notice_refused(feed, monkeypatch, capsys, reader_clock):
    m, root, _ = thread(feed, reader_clock, to="notice")
    clock_at(monkeypatch, M)
    use(monkeypatch, Net().set(gurl(G1), ghsa()))  # the source gives high
    cli.main(["verify"])
    m.reply(m.bot_sec, root, m.patch_text(level="critical"), created_at=AT + 20)
    lower(m, root, "high", at=AT + 30)  # an offer the source agrees with
    serve(m, reader_clock, C0 + 100)
    clock_at(monkeypatch, C0 + 100)
    assert cli.main(["pull"]) == 0
    cli.main(["verify"])
    assert levels(capsys) == {G1: "high"}  # confirmed, and applied
    assert State.load().refusals == {root["id"]: ["high", M]}  # what was read against going lower is kept
    m.reply(m.bot_sec, root, m.patch_text(level="critical"), created_at=AT + 40)
    again = lower(m, root, "notice", at=AT + 50)
    use(monkeypatch, Net().set(gurl(G1), OSError("down")))  # and from now the source cannot be read
    for at in (C0 + 200, C0 + WAIT + 300, C0 + 5 * WAIT):
        serve(m, reader_clock, at)
        clock_at(monkeypatch, at)
        assert cli.main(["pull"]) == 0
        cli.main(["verify"])
        assert levels(capsys) == {G1: "critical"}  # never notice unchecked
        assert State.load().lowerings == {again["id"]: at} and State.load().refusals == {root["id"]: ["high", M]}


def test_no_cached_answer_applies_a_lowering_the_memory_refuses_until_a_later_read_allows_it(feed, monkeypatch, capsys,
                                                                                               reader_clock):
    m, root, low = thread(feed, reader_clock)
    clock_at(monkeypatch, M)
    use(monkeypatch, Net().set(gurl(G1), ghsa()))  # the source gives high: the lowering to high is confirmed
    cli.main(["verify"])
    assert levels(capsys) == {G1: "high"} and State.load().refusals == {}
    remember({root["id"]: ["critical", M + 50]})  # support for critical, read after that confirmation
    clock_at(monkeypatch, M + 60)
    for at in (C0 + 100, C0 + 2 * WAIT):
        serve(m, reader_clock, at)
        assert levels(capsys) == {G1: "critical"}  # the older answer, still fresh, applies nothing
        st = State.load()
        assert st.refusals == {root["id"]: ["critical", M + 50]} and st.lowerings == {low["id"]: at}
    clock_at(monkeypatch, C0 + 2 * WAIT + RETRY)
    serve(m, reader_clock, C0 + 2 * WAIT + RETRY + 10)
    assert cli.main(["pull"]) == 0
    cli.main(["verify"])  # read again, after the memory: the source gives high
    assert levels(capsys) == {G1: "high"}
    assert State.load().refusals == {root["id"]: ["high", C0 + 2 * WAIT + RETRY]}  # down to what the read allowed


def test_a_refusal_does_not_end_under_a_checkpoint_issued_before_the_read_that_ends_it(feed, monkeypatch, capsys,
                                                                                         reader_clock):
    m, root, low = thread(feed, reader_clock, level="high", to="notice")
    clock_at(monkeypatch, M)
    use(monkeypatch, Net().set(gurl(G1), ghsa()))  # the source gives high
    cli.main(["verify"])
    assert State.load().refusals == {root["id"]: ["high", M]}
    late = C0 + 10 * DAY  # the machine was off; it still holds the checkpoint of C0
    clock_at(monkeypatch, late)
    use(monkeypatch, Net().set(gurl(G1), ghsa(high=False)))  # now the source gives notice
    cli.main(["verify"])
    cli.main(["check"])
    assert State.load().refusals == {root["id"]: ["high", M]}  # not under the old checkpoint
    serve(m, reader_clock, late + 100)
    assert levels(capsys) == {G1: "high"}
    st = State.load()
    assert st.refusals == {} and st.lowerings == {low["id"]: late + 100}  # the 72 hours start here
    serve(m, reader_clock, late + 100 + WAIT - 1)
    assert levels(capsys) == {G1: "high"}
    serve(m, reader_clock, late + 100 + WAIT)
    assert levels(capsys) == {G1: "notice"}


def test_support_read_for_the_alert_as_it_shows_once_lowered_refuses_the_lowering(feed, monkeypatch, capsys,
                                                                                    reader_clock):
    m, root, low = thread(feed, reader_clock, level="high", to="notice")
    clock_at(monkeypatch, M)
    (t,) = pull.advisories(State.load())
    shown = replace(pull.widest(t), level="notice")
    net = Net().set(gurl(G1), MALWARE)
    verify.run([shown], [shown], State.load().dir, fetch=net, now=M)  # read for the alert as shown: critical
    assert levels(capsys) == {G1: "high"}
    assert State.load().refusals == {root["id"]: ["critical", M]}
    (d,) = json.loads(out_of(capsys, ["check", "--json"])[1])
    assert (d["lowering_refused"], d["lowering_waits"]) == ("notice", None)  # said, though the question read nothing
    assert refusal(G1, "notice") in out_of(capsys, ["check"])[1]
    serve(m, reader_clock, C0 + 2 * WAIT)
    assert levels(capsys) == {G1: "high"} and State.load().lowerings == {low["id"]: C0 + 2 * WAIT}
    n = use(monkeypatch, net)
    clock_at(monkeypatch, M + RETRY)
    cli.main(["verify"])  # the state stays asked about while the refusal is remembered
    assert gurl(G1) in n.urls
    held = verify.load(State.load().dir)["results"][verify.state_key(shown)]
    assert held["at"] == M + RETRY and State.load().refusals == {root["id"]: ["critical", M + RETRY]}


def test_a_refusal_is_remembered_by_each_channel_copy_of_the_thread(feed, monkeypatch, capsys, reader_clock):
    m = feed([], ALL)
    a = bot(id=CVE, level="critical")
    one = m.root_post(m.bot_sec, a, files=("feed.json",), created_at=T0 + 100)
    two = m.root_post(m.bot_sec, a, files=("critical.json",), created_at=T0 + 101)
    lows = [lower(m, one, "high"), m.post(m.bot_sec, m.patch_text(level="high"), created_at=AT, files=("critical.json",),
                                          tags=[["e", two["id"], "", "root"]])]
    serve(m, reader_clock, C0)
    assert cli.main(["pull"]) == 0
    clock_at(monkeypatch, M)
    use(monkeypatch, Net().set(verify.KEV_URL, KEV_CC))
    cli.main(["verify"])
    assert State.load().refusals == {one["id"]: ["critical", M], two["id"]: ["critical", M]}
    serve(m, reader_clock, C0 + 2 * WAIT)
    assert levels(capsys) == {CVE: "critical"}
    assert State.load().lowerings == {low["id"]: C0 + 2 * WAIT for low in lows}


def test_a_refusal_recorded_before_levels_were_kept_refuses_every_lowering(feed, monkeypatch, capsys, reader_clock):
    m, root, low = thread(feed, reader_clock)
    st = State.load()
    with st.locked():
        st.refused = {root["id"]}  # as a record written before ha3b holds it
        st.save_unverified()
    clock_at(monkeypatch, M)
    use(monkeypatch, Net().set(gurl(G1), OSError("down")))
    cli.main(["verify"])
    st = State.load()
    assert st.refusals == {root["id"]: ["critical", M]} and st.refused == set()
    serve(m, reader_clock, C0 + 2 * WAIT)
    clock_at(monkeypatch, M + 10)
    assert levels(capsys) == {G1: "critical"} and State.load().refusals == {root["id"]: ["critical", M]}
    clock_at(monkeypatch, M + RETRY)
    use(monkeypatch, Net().set(gurl(G1), ghsa()))  # a later read: the source gives high
    cli.main(["verify"])
    assert levels(capsys) == {G1: "high"} and State.load().refusals == {root["id"]: ["high", M + RETRY]}


@pytest.mark.parametrize("had, want", [
    (["critical", M + 10 * DAY], ["critical", M + 60]),  # dated after the clock: restated as now
    (["critical", M + 50], ["critical", M + 50]),  # support read earlier at a lower level moves nothing back
    (["notice", M - 50], ["high", M]),  # higher support replaces the level, and its read's time the time
])
def test_the_time_of_the_memory_never_moves_back_and_never_passes_the_clock(feed, monkeypatch, capsys, reader_clock,
                                                                             had, want):
    m, root, _ = thread(feed, reader_clock, to="notice")
    clock_at(monkeypatch, M)
    use(monkeypatch, Net().set(gurl(G1), ghsa()))  # the source gives high, read at M
    cli.main(["verify"])
    remember({root["id"]: had})
    clock_at(monkeypatch, M + 60)
    cli.main(["check"])
    assert State.load().refusals == {root["id"]: want}


def test_support_a_command_read_is_kept_when_the_results_on_disk_have_changed_since(feed, monkeypatch, capsys,
                                                                                     reader_clock):
    m, root, low = thread(feed, reader_clock, ident=CVE)
    clock_at(monkeypatch, M)
    use(monkeypatch, Net().set(verify.KEV_URL, KEV_CC))
    a, early = command(m), State.load()
    a.raw = pull.advisories(early)
    now, listed = pull.head_clock(early)
    got = verify.run([x for t in a.raw for x in [cli._asked(a, early, t, "high")]],
                     [cli._asked(a, early, t, "high") for t in a.raw], early.dir, now=M)
    check = cli._Check(got, cli.ruleset.load(), None)  # what this command's own source check returned
    (early.dir / verify.FILE).unlink()  # and what is on disk when it has the lock is another command's
    since = cli._note_offers(a, early, now, listed, check)
    assert State.load().refusals == {root["id"]: ["critical", M]} and since == {}


def test_support_is_remembered_by_a_command_with_no_checkpoint_and_with_no_check_nothing_is(feed, monkeypatch, capsys,
                                                                                            reader_clock):
    m, root, low = thread(feed, reader_clock, ident=CVE)
    clock_at(monkeypatch, M)
    a, st = command(m), State.load()
    a.raw = pull.advisories(st)
    monkeypatch.setattr(pull, "head_clock", lambda state: (None, None))  # no usable checkpoint, under the lock too
    st.lowerings = {"0" * 64: 1}  # a change to write, so the record is saved
    assert cli._note_offers(a, st, None, None, None) == {"0" * 64: 1} and State.load().refusals == {}  # no check: nothing read
    asked = [cli._asked(a, st, t, "high") for t in a.raw]
    verify.run(asked, asked, st.dir, fetch=Net().set(verify.KEV_URL, KEV_CC), now=M)
    cli._note_offers(a, st, None, None, cli._lowering_check(a, st))
    st = State.load()
    assert st.refusals == {root["id"]: ["critical", M]} and low["id"] not in st.lowerings  # and no wait starts


def test_support_the_command_s_own_source_check_read_is_remembered_when_the_results_cannot_be_saved(
        feed, monkeypatch, capsys, reader_clock):
    m, root, low = thread(feed, reader_clock, ident=CVE)
    clock_at(monkeypatch, M)
    use(monkeypatch, Net().set(verify.KEV_URL, KEV_CC))

    def full(*a, **kw):
        raise OSError("disk full")
    monkeypatch.setattr(verify, "write_json", full)
    cli.main(["verify"])
    assert verify.load(State.load().dir)["results"] == {}  # nothing on disk
    assert State.load().refusals == {root["id"]: ["critical", M]}
    serve(m, reader_clock, C0 + 2 * WAIT)
    assert levels(capsys) == {CVE: "critical"}


def test_a_clock_set_back_does_not_let_a_confirmation_from_before_the_refusal_end_it(feed, monkeypatch, capsys,
                                                                                       reader_clock):
    m, root, low = thread(feed, reader_clock)
    clock_at(monkeypatch, M + 1000)  # the clock is ahead
    use(monkeypatch, Net().set(gurl(G1), ghsa()))  # the source gives high: the lowering to high is confirmed
    cli.main(["verify"])
    remember({root["id"]: ["critical", M + 2000]})  # support for critical, read after that
    back = M - DAY
    clock_at(monkeypatch, back)  # the clock is set back, behind both
    cli.main(["check"])
    assert State.load().refusals == {root["id"]: ["critical", M + 2000]}  # not restated: a result is dated after the clock
    clock_at(monkeypatch, M + 1001)  # the clock reaches the confirmation's date: it is fresh again
    serve(m, reader_clock, C0 + 2 * WAIT)
    assert levels(capsys) == {G1: "critical"}  # and still older than the memory, restated only now
    assert State.load().refusals == {root["id"]: ["critical", M + 1001]}
    clock_at(monkeypatch, M + 2000 + RETRY)
    serve(m, reader_clock, C0 + 2 * WAIT + DAY)
    assert cli.main(["pull"]) == 0
    cli.main(["verify"])  # a read after the refusal
    assert levels(capsys) == {G1: "high"} and State.load().refusals == {root["id"]: ["high", M + 2000 + RETRY]}


def test_support_read_for_the_alert_shown_with_its_narrowed_products_refuses_the_lowering(feed, monkeypatch, capsys,
                                                                                            reader_clock):
    m = feed([bot(id=G1, level="high")], ALL)
    root = m.events["feed.json"][0]
    narrow(m, root, PAST, at=AT + 5)
    lower(m, root, "notice", at=AT + 10)
    serve(m, reader_clock, C0)
    assert cli.main(["pull"]) == 0
    clock_at(monkeypatch, M)
    (t,) = pull.advisories(State.load())
    assert t.narrowed is not None
    shown = replace(t.wide, products=list(t.narrowed), level="notice")
    verify.run([shown], [shown], State.load().dir, fetch=Net().set(gurl(G1), MALWARE), now=M)
    assert levels(capsys) == {G1: "high"} and State.load().refusals == {root["id"]: ["critical", M]}


def test_a_channel_copy_with_no_entry_of_its_own_is_refused_with_the_copy_that_has_one(feed, monkeypatch, capsys,
                                                                                        reader_clock):
    m = feed([], ALL)
    a = bot(id=CVE, level="critical")
    one = m.root_post(m.bot_sec, a, files=("feed.json",), created_at=T0 + 100)
    two = m.root_post(m.bot_sec, a, files=("critical.json",), created_at=T0 + 101)
    lows = [lower(m, one, "high"), m.post(m.bot_sec, m.patch_text(level="high"), created_at=AT, files=("critical.json",),
                                          tags=[["e", two["id"], "", "root"]])]
    serve(m, reader_clock, C0)
    assert cli.main(["pull"]) == 0
    clock_at(monkeypatch, M)
    use(monkeypatch, Net().set(verify.KEV_URL, OSError("down")))
    remember({one["id"]: ["critical", M]})  # only one copy holds the memory
    for at in (C0 + 100, C0 + 2 * WAIT):
        serve(m, reader_clock, at)
        assert levels(capsys) == {CVE: "critical"}
        assert State.load().lowerings == {low["id"]: at for low in lows}  # neither wait runs


def test_a_copy_s_memory_holds_the_other_copy_while_its_own_offer_is_withdrawn_and_both_come_down_together(
        feed, monkeypatch, capsys, reader_clock):
    m = feed([], ALL)
    a = bot(id=G1, level="critical")
    one = m.root_post(m.bot_sec, a, files=("feed.json",), created_at=T0 + 100)
    two = m.root_post(m.bot_sec, a, files=("critical.json",), created_at=T0 + 101)
    lower(m, one, "high")
    low = m.post(m.bot_sec, m.patch_text(level="high"), created_at=AT, files=("critical.json",),
                 tags=[["e", two["id"], "", "root"]])
    m.reply(m.bot_sec, one, m.patch_text(level="critical"), created_at=AT + 20)  # the first copy's offer is withdrawn
    serve(m, reader_clock, C0)
    assert cli.main(["pull"]) == 0
    clock_at(monkeypatch, M)
    use(monkeypatch, Net().set(gurl(G1), ghsa()))  # the source gives high: the second copy's lowering is confirmed
    cli.main(["verify"])
    remember({one["id"]: ["critical", M + 50]})  # and the first copy remembers critical, read after that
    clock_at(monkeypatch, M + 60)
    serve(m, reader_clock, C0 + 2 * WAIT)
    assert levels(capsys) == {G1: "critical"}  # the older confirmation applies to neither
    assert State.load().lowerings == {low["id"]: C0 + 2 * WAIT}
    clock_at(monkeypatch, C0 + 2 * WAIT + RETRY)
    serve(m, reader_clock, C0 + 2 * WAIT + RETRY + 10)
    assert cli.main(["pull"]) == 0
    cli.main(["verify"])  # a read after the memory allows high: through the copy whose offer stands
    assert State.load().refusals == {one["id"]: ["high", C0 + 2 * WAIT + RETRY]}
    shown = {t: d["level"] for d in json.loads(out_of(capsys, ["check", "--json"])[1]) for t in d["threads"]}
    assert shown == {one["id"]: "critical", two["id"]: "high"}  # the copy with the offer is lowered


def test_the_memory_of_a_relay_bot_lowering_does_not_hold_a_curator_s(feed, monkeypatch, capsys, reader_clock):
    m, root, _ = thread(feed, reader_clock, to="notice")
    clock_at(monkeypatch, M)
    use(monkeypatch, Net().set(gurl(G1), MALWARE))
    cli.main(["verify"])
    assert State.load().refusals == {root["id"]: ["critical", M]}
    m.reply(m.cur_sec, root, "level: high", created_at=AT + 50)  # a curator lowers it; the source then gives high
    after = AT + 50 + pull.CURATOR_HOLD_S + 100
    serve(m, reader_clock, after)
    clock_at(monkeypatch, after)
    use(monkeypatch, Net().set(gurl(G1), ghsa()))
    assert cli.main(["pull"]) == 0
    cli.main(["verify"])
    assert levels(capsys) == {G1: "high"}  # the hold is over, and the check confirms the curator's level
