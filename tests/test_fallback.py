"""A level the relay bot named stays applied while a lower one waits or is refused
(ai-tools-alerts#z3bp): what the replay keeps, what a reader shows, the record of waits,
and the signer's core."""

import pytest

from aitools_alerts import cli, pull, verify
from aitools_alerts.poster import signer
from test_curator_hold import AT, HOLD, bot_root, says, thread
from test_unchecked_lowering import HOURS, WAIT, level_at, lower
from test_withdrawn import GONE, state, withdraw

T = AT + 100  # the checkpoint that first lists the first reply
LATE = T + 900 * 86400


@pytest.fixture(autouse=True)
def _home(home):
    return home


class Mem:
    """A check with a memory: ``answer`` when called, ``plainly`` for a curator's word, and
    ``floor`` as the level the memory holds."""

    def __init__(self, answer, floor=None, plainly=None):
        self.answer, self.floor, self.plainly = answer, floor, plainly

    def __call__(self, adv, level, stated=()):
        return self.answer

    def plain(self, adv, level, stated=()):
        return self.plainly

    def floor_of(self, adv):
        return self.floor


def ids(*events):
    return tuple(e["id"] for e in events)


# ---------------------------------------------------------------- what the replay keeps

def test_each_level_the_bot_named_keeps_its_first_and_newest_reply(mirror):
    root = bot_root(mirror)
    r1 = lower(mirror, root, "high")
    t = thread(mirror)
    assert t.lows == (("high", ids(r1)),) and pull.unchecked(t) == t.lows and t.offered_by == r1["id"]
    r2 = lower(mirror, root, "notice", AT + 10)
    t = thread(mirror)
    assert t.lows == (("notice", ids(r2)), ("high", ids(r1, r2)))
    assert (t.offered, t.offered_by) == ("notice", r2["id"])
    r3 = lower(mirror, root, "high", AT + 20)  # back to a level it named: the first reply, and its wait, are kept
    t = thread(mirror)
    assert t.lows == (("high", ids(r1, r3)),) and (t.offered, t.offered_by) == ("high", r1["id"])


def test_a_withdrawal_is_a_word_for_notice_and_a_level_after_it_starts_anew(mirror):
    root = bot_root(mirror)
    w = withdraw(mirror, root)
    t = thread(mirror)
    assert t.lows == (("notice", ids(w)),) and (t.offered, t.offered_by) == (GONE, w["id"])
    r2 = lower(mirror, root, "high", AT + 10)  # the bot had not named high: a new wait
    assert thread(mirror).lows == (("high", ids(r2)),)


def test_both_orders_of_a_withdrawal_and_a_notice_keep_the_notice_entry(mirror):
    root = bot_root(mirror)
    r1 = lower(mirror, root, "high")
    w = withdraw(mirror, root, AT + 10)
    assert thread(mirror).lows == (("notice", ids(w)), ("high", ids(r1, w)))
    r3 = lower(mirror, root, "notice", AT + 20)
    t = thread(mirror)
    assert t.lows == (("notice", ids(w, r3)), ("high", ids(r1, r3))) and t.offered_by == w["id"]
    w2 = withdraw(mirror, root, AT + 30)
    t = thread(mirror)
    assert t.lows == (("notice", ids(w, w2)), ("high", ids(r1, w2))) and (t.offered, t.offered_by) == (GONE, w2["id"])


def test_the_reply_a_reader_to_0_8_6_waits_on_is_kept_for_the_lowest_level(mirror):
    root = bot_root(mirror)
    w = withdraw(mirror, root)
    n1 = lower(mirror, root, "notice", AT + 10)
    n2 = lower(mirror, root, "notice", AT + 20)
    assert thread(mirror).lows == (("notice", ids(w, n1, n2)),)
    # a checkpoint that omits the withdrawal and lists both notices: the first notice has stood
    listed = {root["id"], n1["id"], n2["id"]}
    since = pull.offers([thread(mirror)], {n1["id"]: T}, T + WAIT, listed)
    assert since == {n1["id"]: T, n2["id"]: T + WAIT}
    assert level_at(mirror, T + WAIT, says(None), since, listed) == ("notice", None, None)


def test_a_withdrawal_of_a_thread_at_notice_keeps_nothing(mirror):
    root = bot_root(mirror, level="notice")
    w = withdraw(mirror, root)
    t = thread(mirror)
    assert t.lows == () and pull.unchecked(t) == () and t.offered_by == w["id"]


@pytest.mark.parametrize("who, text, cleared", [
    ("cur", "retract", True), ("cur", "level: notice", True), ("cur", {"level": "high"}, True),
    ("bot", {"level": "critical"}, True), ("cur", {"title": "A better title"}, False)])
def test_a_raise_and_a_curator_s_level_clear_the_kept_levels_and_a_title_does_not(mirror, who, text, cleared):
    root = bot_root(mirror)
    r1 = lower(mirror, root, "high")
    r2 = lower(mirror, root, "notice", AT + 10)
    text = text if isinstance(text, str) else mirror.patch_text(**text)
    mirror.reply(mirror.cur_sec if who == "cur" else mirror.bot_sec, root, text, created_at=AT + 20)
    t = thread(mirror)
    assert t.lows == (() if cleared else (("notice", ids(r2)), ("high", ids(r1, r2))))
    assert pull.unchecked(t) == (() if cleared else t.lows)


# ---------------------------------------------------------------- what a reader shows

@pytest.fixture
def twice(mirror):
    """critical, lowered to high (listed since T) and then to notice (listed 10 hours later)."""
    root = bot_root(mirror)
    r1 = lower(mirror, root, "high")
    r2 = lower(mirror, root, "notice", AT + 10)
    return mirror, {r1["id"]: T, r2["id"]: T + 10 * HOURS}


def test_the_level_that_stood_stays_while_the_lower_one_waits(twice):
    m, since = twice
    assert level_at(m, T + WAIT - 1, says(None), since) == ("critical", "notice", None)  # a replaced lowering matures
    assert level_at(m, T + WAIT, says(None), since) == ("high", "notice", None)
    assert level_at(m, T + WAIT + 10 * HOURS - 1, says(None), since) == ("high", "notice", None)
    assert level_at(m, T + WAIT + 10 * HOURS, says(None), since) == ("notice", None, None)
    assert level_at(m, T + WAIT, None, since) == ("high", "notice", None)  # no check at all: the mirror's page
    assert level_at(m, LATE, says(None), None) == ("critical", None, None)  # no record: nothing applies unchecked
    assert level_at(m, LATE, says(True), since) == ("notice", None, None)


def test_a_check_that_says_no_and_has_no_memory_lets_nothing_apply(twice):
    m, since = twice
    assert level_at(m, LATE, says(False), since) == ("critical", None, "notice")
    assert level_at(m, LATE, Mem(False), since) == ("critical", None, "notice")  # a memory that holds nothing


def test_the_memory_refuses_every_level_below_what_it_holds_and_no_other(twice):
    m, since = twice
    assert level_at(m, LATE, Mem(None, "critical"), since) == ("critical", None, None)
    assert level_at(m, LATE, Mem(False, "critical"), since) == ("critical", None, "notice")
    assert level_at(m, LATE, Mem(None, "high"), since) == ("high", None, None)  # nothing waits: notice is refused
    assert level_at(m, LATE, Mem(False, "high"), since) == ("high", None, "notice")
    assert level_at(m, T + WAIT - 1, Mem(False, "high"), since) == ("critical", None, "notice")  # high has not stood
    assert level_at(m, LATE, Mem(False, "notice"), since) == ("high", None, "notice")  # never the offer's own level


def test_a_withdrawal_after_a_level_that_stood(mirror):
    root = bot_root(mirror)
    r1 = lower(mirror, root, "high")
    w = withdraw(mirror, root, AT + 10)
    since = {r1["id"]: T, w["id"]: T + 10 * HOURS}
    assert state(mirror, T + WAIT, says(None), since) == ("high", "notice", None)
    assert state(mirror, T + WAIT + 10 * HOURS, says(None), since) == ("notice", None, None)
    assert state(mirror, T + WAIT, says(True), since) is None  # confirmed: hidden
    assert state(mirror, LATE, says(False), since) == ("critical", None, GONE)
    assert state(mirror, LATE, Mem(False, "high"), since) == ("high", None, GONE)  # refused, and it stays at high
    lower(mirror, root, "notice", AT + 20)  # a level after the withdrawal: the thread shows again
    assert state(mirror, T + WAIT, says(True), since) == ("notice", None, None)


def test_a_notice_after_a_withdrawal_stands_by_the_withdrawal_s_reply(mirror):
    root = bot_root(mirror)
    w = withdraw(mirror, root)
    n = lower(mirror, root, "notice", AT + 10)
    since = {w["id"]: T, n["id"]: T + 10 * HOURS}
    assert level_at(mirror, T + WAIT - 1, says(None), since) == ("critical", "notice", None)
    assert level_at(mirror, T + WAIT, says(None), since) == ("notice", None, None)


def test_a_level_stands_by_its_newest_reply_when_the_checkpoint_omits_the_first(mirror):
    root = bot_root(mirror)
    r1 = lower(mirror, root, "high")
    r2 = lower(mirror, root, "high", AT + 10)  # said again
    t = thread(mirror)
    assert t.lows == (("high", ids(r1, r2)),)
    listed = {root["id"], r2["id"]}
    since = pull.offers([t], {r1["id"]: T - WAIT, r2["id"]: T}, T + HOURS, listed)
    assert since == {r2["id"]: T}  # the omitted reply's time is dropped
    assert level_at(mirror, T + WAIT - 1, says(None), since, listed) == ("critical", "high", None)
    assert level_at(mirror, T + WAIT, says(None), since, listed) == ("high", None, None)
    # and a time still held for the omitted reply counts for nothing while it is not listed
    assert level_at(mirror, T + HOURS, says(None), {r1["id"]: T - WAIT, r2["id"]: T}, listed) == ("critical", "high", None)


def test_the_record_keeps_a_time_for_every_reply_a_level_rests_on(twice):
    m, since = twice
    t = thread(m)
    (r2,), (r1, _) = (replies for _, replies in t.lows)
    assert pull.offers([t], {}, T, None) == {}
    assert pull.offers([t], since, T + WAIT, {t.root_id, r1, r2}) == since
    assert pull.offers([t], since, T + WAIT, {t.root_id, r1}) == {r1: T}
    assert pull.offers([t], since, T + WAIT, {r1, r2}) == {}  # the root is not listed


def test_a_clean_reader_starts_every_wait_at_its_first_checkpoint(twice):
    m, since = twice
    clean = dict.fromkeys(since, T + WAIT)
    assert level_at(m, T + WAIT, says(None), since) == ("high", "notice", None)  # the continuing reader
    assert level_at(m, T + WAIT, says(None), clean) == ("critical", "notice", None)
    assert level_at(m, T + 2 * WAIT, says(None), clean) == ("notice", None, None)


def test_a_curator_s_lowering_is_judged_without_the_memory_of_a_relay_bot_s(mirror):
    root = bot_root(mirror)
    mirror.reply(mirror.cur_sec, root, "level: high", created_at=AT)
    after = AT + HOLD + 1  # the hold has lapsed: the lowering is an offer the check decides
    assert level_at(mirror, after, Mem(None, "critical", plainly=True)) == ("high", None, None)
    assert level_at(mirror, after, Mem(True, "critical", plainly=None)) == ("critical", None, None)
    assert level_at(mirror, after, says(True)) == ("high", None, None)  # a check with no ``plain`` is asked as before


def test_a_curator_s_confirmation_counts_beside_a_memory_only_when_read_after_it(monkeypatch):
    adv = object()
    monkeypatch.setattr(verify, "state_key", lambda a: "k")
    monkeypatch.setattr(verify, "lowering", lambda *a, **kw: True)
    read = {"at": 50}
    monkeypatch.setattr(verify, "allowed_at", lambda *a, **kw: read["at"])
    check = cli._Check({}, None, None, {"k": "critical"})
    assert check(adv, "high") is None and check.floor_of(adv) == "critical"
    assert check.plain(adv, "high") is None  # the memory has no time: nothing read counts as later
    check.at = {"k": 100}
    assert check.plain(adv, "high") is None  # read before the memory's support
    read["at"] = 150
    assert check.plain(adv, "high") is True and check(adv, "high") is None  # a relay bot's stays held back
    assert cli._Check({}, None, None).plain(adv, "high") is True  # no memory


# ---------------------------------------------------------------- the signer's core

def _core(m, root):
    return {e["id"] for e in signer._core(m.events["feed.json"], root["id"], m.man, lambda evs: False)}


def test_the_core_of_a_thread_takes_a_withdrawal_a_reader_keeps_and_no_obsolete_one(mirror):
    root = bot_root(mirror)
    w = withdraw(mirror, root)
    talk = mirror.reply(mirror.bot_sec, root, "No block: a reader ignores this.", created_at=AT + 5)
    n = lower(mirror, root, "notice", AT + 10)
    whole = thread(mirror)
    assert _core(mirror, root) == {root["id"], w["id"], n["id"]} and talk["id"] not in _core(mirror, root)
    (kept,) = pull.threads_from([root, w, n], mirror.man)
    assert kept.lows == whole.lows == (("notice", ids(w, n)),)  # a reader of the core builds the same waits
    up = mirror.reply(mirror.bot_sec, root, mirror.patch_text(level="critical"), created_at=AT + 20)
    assert _core(mirror, root) == {root["id"], n["id"], up["id"]}  # the withdrawal changes nothing any more


def test_only_the_withdrawal_that_counts_joins_the_core(mirror):
    root = bot_root(mirror)
    w0 = withdraw(mirror, root)
    up = mirror.reply(mirror.bot_sec, root, mirror.patch_text(level="critical"), created_at=AT + 5)
    w1 = withdraw(mirror, root, AT + 10)
    n = lower(mirror, root, "notice", AT + 20)
    assert _core(mirror, root) == {root["id"], up["id"], w1["id"], n["id"]} and w0["id"] not in _core(mirror, root)


# ---------------------------------------------------------------- the questions kept as evidence

def test_a_withdrawal_and_a_notice_keep_each_other_s_question_and_a_level_above_keeps_its_own(mirror):
    root = bot_root(mirror)
    lower(mirror, root, "high")
    assert cli._above(thread(mirror)) == []
    withdraw(mirror, root, AT + 10)
    assert cli._above(thread(mirror)) == ["notice", "high"]  # the notice it is read as, and the level above
    lower(mirror, root, "notice", AT + 20)
    assert cli._above(thread(mirror)) == ["high", GONE]  # what was read against the withdrawal still counts


def test_a_withdrawal_said_again_between_the_first_and_the_newest_word_stays_out_of_the_core(mirror):
    root = bot_root(mirror)
    w1 = withdraw(mirror, root)
    w2 = withdraw(mirror, root, AT + 10)
    n = lower(mirror, root, "notice", AT + 20)
    assert _core(mirror, root) == {root["id"], w1["id"], n["id"]} and w2["id"] not in _core(mirror, root)
