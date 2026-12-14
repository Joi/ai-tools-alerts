"""The poster renews the threads whose root carries a claim, and steps down a level no
read has confirmed for 45 days (ai-tools-alerts#gtw9). Through ``main.run`` with the fake
relay, KEV fetch and advisory API, one run a day unless a test says otherwise."""

import json

import pytest

from aitools_alerts import pull, ruleset, schema, wire
from aitools_alerts.poster import compose, main, signer

from advisories import ghsa_json
from test_advisory_recompute import G, WEAK, entries, post
from test_main import T0, FakeKEV, FakeRelay, env, finding, kev_fixed, kev_item  # noqa: F401  (env is a fixture)
from test_recompute import catalog
from test_signer import PutRelay, signing  # noqa: F401  (signing is a fixture)

HOUR, DAY = 3600, 86400
RS = ruleset.load()
BLOCKED = FakeKEV(403)  # the catalog refuses the poster: every read of it is unknown


def day(env, d, kev=None, hours=0, **kw):
    """One run ``d`` days (and ``hours``) after the root; the relay it sent through."""
    code, summary, relay = env.run(now=T0 + d * DAY + hours * HOUR, kev=kev, **kw)
    relay.summary, relay.code = summary, code
    return relay


def renewals(relay):
    """The claim of each renewal a run sent, with its channel."""
    assert all(c[1] is not None for c in relay.calls if c[2] == compose.RENEWAL)  # a reply, always
    return [(c[0], wire.claim_of({"tags": [c.claim]})) for c in relay.calls if c[2] == compose.RENEWAL]


def steps(relay):
    return [c for c in relay.calls if c[2].startswith("Level is now")]


def critical(env, **kw):
    """A KEV critical in both channels, its root and copy claimed at T0."""
    kev_fixed(env)
    relay = day(env, 0, **kw)
    assert [c[0] for c in relay.calls] == ["critical", "feed"] and relay.claims[0] == relay.claims[1]
    return wire.claim_of({"tags": [relay.claims[0]]})


def test_a_renewal_is_one_line_with_no_block():
    text = compose.renewal_post()
    assert text == compose.RENEWAL and pull._patch(text) is None and "```" not in text


def test_a_blocked_source_for_30_days_is_renewed_and_the_alert_stays_critical_on_a_reader(env):
    root = critical(env)
    seen, sent = [(root["confirmed_at"], root["checked_at"])], {}
    for d in range(1, 31):
        relay = day(env, d, kev=BLOCKED)
        assert relay.code == 0 and not steps(relay)
        if renewals(relay):
            sent[d] = renewals(relay)
            assert "renewed=2" in relay.summary
        else:
            assert "renewed" not in relay.summary
        seen += [(c["confirmed_at"], c["checked_at"]) for _, c in renewals(relay)]
        # what a reader of r0ra computes from the claims it has been sent
        assert RS.level_at("critical", seen, T0 + d * DAY) == "critical"
    assert sorted(sent) == [7, 14, 21, 28]  # each when seven days of life were left
    for d, pair in sent.items():
        assert [ch for ch, _ in pair] == ["critical", "feed"]
        for _, c in pair:  # the source's fields as last confirmed; confirmed then, checked now
            assert c == {**root, "checked_at": T0 + d * DAY} and ruleset.check_claim(c, "Claude Code") == "ok"
    (e,) = entries(env)
    assert e["level"] == "critical" and json.loads(e["claim"])["checked_at"] == T0 + 28 * DAY
    assert env.state()["outbox"] == [] and env.ledger()[1] == []  # nothing journaled, nothing pending


def test_a_confirming_source_renews_with_a_new_confirmation_and_never_steps(env):
    critical(env)
    last = None
    for d in range(1, 61):
        relay = day(env, d)
        assert not steps(relay)
        for _, c in renewals(relay):
            assert c["confirmed_at"] == c["checked_at"] == T0 + d * DAY and c["level"] == "critical"
            last = d
    assert last == 56 and entries(env)[0]["level"] == "critical"  # every seven days: day 7, 14, ... 56


def test_45_days_unconfirmed_steps_down_one_level_with_the_reason_then_again_by_the_levels_own_life(env):
    root = critical(env)
    sent = {}
    for d in range(1, 170):
        relay = day(env, d, kev=BLOCKED)
        if steps(relay):
            sent[d] = steps(relay)
        assert d < 44 or not renewals(relay)  # nothing can extend it past the ceiling
    assert sorted(sent) == [44, 73]  # a day before the 45th; then 29 days on, a day before high's 30 run out
    first, second = sent[44], sent[73]
    assert [c[0] for c in first] == ["critical", "feed"]
    assert first[0][2].startswith("Level is now high. No source has confirmed the higher level for 44 days.\n")
    assert json.loads(schema._last_block(first[0][2])) == {"level": "high"}
    claim = wire.claim_of({"tags": [first[0].claim]})
    assert claim == {**root, "checked_at": T0 + 44 * DAY}  # confirmed_at never moves without a confirming read
    assert second[0][2].startswith("Level is now notice. No source has confirmed the higher level for 73 days.\n")
    (e,) = entries(env)
    assert e["level"] == "notice" and e["lowered"] is True


def test_a_step_is_not_sent_a_day_early_and_a_poster_stopped_for_13_days_renews_instead(env):
    root = critical(env)
    relay = day(env, 13, kev=BLOCKED, hours=12)  # life ends in half a day; a renewal extends it to day 27
    assert not steps(relay) and [c for _, c in renewals(relay)] == [{**root, "checked_at": T0 + 13 * DAY + 12 * HOUR}] * 2
    relay = day(env, 43, kev=BLOCKED, hours=23)
    assert not steps(relay)
    relay = day(env, 44, kev=BLOCKED)  # a day before the ceiling
    assert len(steps(relay)) == 2


def test_a_source_that_states_the_stepped_level_confirms_it(env):
    """A high from the advisory's fields; the API fails for 44 days and the thread steps
    to notice. The advisory then reads as a notice: that is the level being kept, so it
    confirms, though the standing claim was of high."""
    post(env)
    (e,) = entries(env)
    assert e["level"] == "high" and json.loads(e["claim"])["level"] == "high"
    env.api.default = lambda i: 503
    del env.api.answers[G]
    for d in range(1, 45):
        relay = day(env, d)
    assert len(steps(relay)) == 1 and entries(env)[0]["level"] == "notice"
    env.api.put(G, ghsa_json(G, **WEAK))
    sent = {}
    for d in range(60, 140):
        relay = day(env, d)
        assert not steps(relay)
        sent.update({d: c for _, c in renewals(relay)})
    # confirmed again: sent at once, by a claim of notice; then when 45 of notice's 90 days are left
    assert sorted(sent) == [60, 105]
    assert sent[60]["level"] == "notice" and sent[60]["confirmed_at"] == sent[60]["checked_at"] == T0 + 60 * DAY
    assert entries(env)[0]["level"] == "notice"


def test_a_reading_too_large_for_a_tag_still_confirms(env, monkeypatch):
    root = critical(env)
    monkeypatch.setattr(main.Run, "_claim", lambda self, readings, ids, scope: None)  # as rules.claim_text past 2048 bytes
    for d in range(1, 60):
        relay = day(env, d)
        assert not steps(relay)
        for _, c in renewals(relay):  # the fields of the last reading that fit, confirmed now
            assert c == {**root, "confirmed_at": T0 + d * DAY, "checked_at": T0 + d * DAY}
    assert json.loads(entries(env)[0]["claim"])["confirmed_at"] == T0 + 56 * DAY


def test_a_thread_whose_root_carries_no_claim_is_never_renewed_or_stepped_unconfirmed(env, monkeypatch):
    """No renewal (readers would not count it: its root has no claim) and no step for want
    of confirmation, which counts from a confirmation it never had. It ends by age
    (aqcf): at 90 days, lowered once, straight to notice: a reader shows the widest level
    while a lowering waits, so a second step would bring critical back for its wait."""
    monkeypatch.setattr(main, "ROOT_CLAIMS", False)  # as every thread posted before this change
    kev_fixed(env)
    day(env, 0)
    monkeypatch.setattr(main, "ROOT_CLAIMS", True)
    for d in list(range(1, 20)) + [44, 45, 89]:
        relay = day(env, d, kev=BLOCKED)
        assert relay.calls == [] and "renewed" not in relay.summary
    assert "claim" not in entries(env)[0] and entries(env)[0]["level"] == "critical" and "ended" not in entries(env)[0]
    relay = day(env, 90, kev=BLOCKED)
    assert [(c[0], c[2].split("\n")[0]) for c in steps(relay)] == [
        (ch, "Level is now notice. This alert is 90 days old and is no longer renewed.") for ch in ("critical", "feed")]
    assert all(c.claim is None for c in relay.calls) and not renewals(relay)
    for d in range(91, 140):
        assert day(env, d, kev=BLOCKED).calls == []
    (e,) = entries(env)
    assert (e["level"], e["ended"], "claim" in e) == ("notice", "critical", False)


def test_a_renewal_the_relay_did_not_take_is_sent_by_the_next_run(env):
    critical(env)
    before = entries(env)[0]["claim"]
    relay = day(env, 7, hours=23, relay=FakeRelay("ok", "fail"))  # the critical channel took it, the feed did not
    assert relay.code == 0 and relay.summary.endswith(" renewed=1/1")
    assert entries(env)[0]["claim"] == before and env.ledger()[1] == [] and env.state()["outbox"] == []
    relay = day(env, 8, hours=1, relay=FakeRelay("unknown"))
    assert relay.summary.endswith(" renewed=0/1") and entries(env)[0]["claim"] == before
    relay = day(env, 8, hours=2)
    assert [ch for ch, _ in renewals(relay)] == ["critical", "feed"]  # both again: a renewal twice is harmless
    assert json.loads(entries(env)[0]["claim"])["checked_at"] == T0 + 8 * DAY + 2 * HOUR
    assert not renewals(day(env, 8, hours=3))


def test_a_thread_whose_renewal_keeps_failing_does_not_keep_another_unrenewed(env):
    env.kev.catalog = {"vulnerabilities": [kev_item(), kev_item("CVE-2026-0002")]}
    env.collector([finding(fid=i["cveID"], fixed="2.1.0") for i in env.kev.catalog["vulnerabilities"]])
    day(env, 0)
    a, b = entries(env)
    bad = set(a["channel_ids"].values())

    class Picky(FakeRelay):
        def __call__(self, channel_id, text, reply_to=None, claim=None):
            self.queue = ["fail"] if reply_to in bad else []
            return super().__call__(channel_id, text, reply_to, claim)
    done = set()
    for h in range(4):  # day 15: the critical's renewal is overdue and the high's is due
        relay = day(env, 15, hours=h, relay=Picky())
        done |= {c[1] for c in relay.calls if c[2] == compose.RENEWAL and c[1] not in bad}
    assert a["level"] == "critical" and b["level"] == "high" and done == set(b["channel_ids"].values())
    assert json.loads(entries(env)[1]["claim"])["checked_at"] >= T0 + 15 * DAY


def test_a_thread_the_poster_could_not_renew_is_left_out_of_the_checkpoint(signing, monkeypatch):
    env = signing
    critical(env, relay=PutRelay())
    roots = set(entries(env)[0]["channel_ids"].values())
    seen = []
    real = signer.run_checkpoint
    monkeypatch.setattr(signer, "run_checkpoint", lambda *a, **k: (seen.append(set(k["suppress"])), real(*a, **k))[1])
    day(env, 8, relay=PutRelay("fail"))  # six days of life left: still vouched for
    assert seen[-1] == set()
    day(env, 13, hours=23, relay=PutRelay("fail"))  # an hour left, and the renewal was not delivered
    assert seen[-1] == roots
    day(env, 14, relay=PutRelay())
    assert seen[-1] == set()


def test_after_the_checkpoint_state_is_lost_every_enrolled_thread_is_renewed_once(signing):
    env = signing
    critical(env, relay=PutRelay())
    relay = day(env, 1, relay=PutRelay())
    assert not renewals(relay)
    env.config.owed_state.unlink()  # what the relay acknowledged is no longer known
    relay = day(env, 1, hours=1, relay=PutRelay())
    assert [ch for ch, _ in renewals(relay)] == ["critical", "feed"] and "checkpoint=held" in relay.summary
    owed = signer.load_owed(env.config.owed_state, T0 + DAY + HOUR)["owed"]
    assert len(owed) == 2 and all(o["renewal"] == [T0 + DAY + HOUR] * 2 for o in owed)
    assert not renewals(day(env, 1, hours=2, relay=PutRelay()))


def test_a_step_down_that_could_not_be_sent_keeps_its_roots_out_of_the_checkpoint(signing, monkeypatch):
    env = signing
    critical(env, relay=PutRelay())
    e = entries(env)[0]
    seen = []
    real = signer.run_checkpoint
    monkeypatch.setattr(signer, "run_checkpoint", lambda *a, **k: (seen.append(set(k["suppress"])), real(*a, **k))[1])
    relay = day(env, 44, kev=BLOCKED, relay=PutRelay("fail"))  # the relay took neither channel's reply
    assert relay.code == 1 and entries(env)[0]["level"] == "critical"
    assert seen[-1] == set(e["channel_ids"].values())
    relay = day(env, 44, kev=BLOCKED, hours=1, relay=PutRelay("ok", "fail"))  # the critical channel's only
    assert entries(env)[0]["level"] == "high" and seen[-1] == {e["channel_ids"]["feed"]}
    relay = day(env, 44, kev=BLOCKED, hours=2, relay=PutRelay())
    assert [c[0] for c in steps(relay)] == ["feed"] and seen[-1] == set()


def test_a_level_change_recorded_by_a_later_run_counts_from_its_attempt(env):
    """The reader counts a level reply from the event's date. A reply whose outcome was
    unknown and that the mirror shows two days later is recorded then; the ledger's
    ``changed`` still says when it was sent, so the poster's life is not two days long."""
    from test_settle import show
    critical(env)
    relay = day(env, 44, kev=BLOCKED, relay=FakeRelay("unknown"))
    assert relay.code == 1 and len(steps(relay)) == 1
    show(env, relay.calls[0], when=T0 + 44 * DAY + 5)
    relay = day(env, 46, kev=BLOCKED)
    (e,) = entries(env)
    assert e["level"] == "high" and e["changed"][-1] == T0 + 44 * DAY
    assert "settled=delivered:1" in relay.summary and [c[0] for c in steps(relay)] == ["feed"]


def test_a_renewal_names_only_an_id_the_first_root_stated(env):
    """A later reply brings the thread an alias and a higher level. The standing claim
    stays one about the root's id: a reader that lacks that reply still counts every renewal."""
    post(env)
    (e,) = entries(env)
    assert e["root_ids"] == [G] and json.loads(e["claim"])["id"] == G
    for d in range(1, 40):
        for _, c in renewals(day(env, d)):
            assert c["id"] == G
    assert json.loads(entries(env)[0]["claim"])["confirmed_at"] == T0 + 30 * DAY


def test_a_claim_about_an_alias_a_later_reply_brought_never_becomes_the_standing_claim(env):
    """The root states one id. A candidate later brings the CVE, which KEV lists: the
    raise's claim is about the CVE. A reader that lacks that reply does not hold the
    CVE, so the standing claim, and each renewal, stays about the root's own id."""
    from test_advisory_recompute import CVE
    post(env)
    assert entries(env)[0]["root_ids"] == [G]
    env.api.put(G, ghsa_json(G, cve=CVE))
    env.kev.catalog = catalog("v1", CVE)
    env.collector([finding(fid=CVE, fixed="2.1.0", aliases=(G,))], name="2026-11-07T000000Z")
    relay = day(env, 1)
    raised = [wire.claim_of({"tags": [c.claim]}) for c in relay.calls if c[1] and c.claim and c[2] != compose.RENEWAL]
    (e,) = entries(env)
    assert e["level"] == "critical" and raised and all(c["id"] == CVE for c in raised)
    assert e["root_ids"] == [G] and json.loads(e["claim"])["id"] == G
    seen = [c for d in range(2, 20) for _, c in renewals(day(env, d))]
    assert seen and all(c["id"] == G for c in seen)


def test_a_confirmation_between_two_renewals_is_sent_at_once(env):
    root = critical(env)
    for d in range(1, 37):
        day(env, d, kev=BLOCKED)
    relay = day(env, 37)  # eight days of life left: not due by time, but the source answers again
    assert [c["confirmed_at"] for _, c in renewals(relay)] == [T0 + 37 * DAY] * 2
    for d in range(38, 50):
        assert not steps(day(env, d, kev=BLOCKED))  # 45 days count from day 37 now
    assert root["confirmed_at"] == T0


def test_a_renewal_pass_that_raises_costs_the_run_its_exit_code_and_nothing_else(env, monkeypatch):
    env.collector([finding()])
    monkeypatch.setattr(main.Run, "_renew", lambda self: (_ for _ in ()).throw(RuntimeError("boom")))
    code, summary, relay = env.run()
    assert code == 1 and "error=" not in summary and len(relay.calls) == 1
    assert env.state()["outbox"] == [] and len(entries(env)) == 1  # the root is recorded and the state saved
    monkeypatch.undo()
    code, summary, relay = env.run(now=T0 + HOUR)
    assert code == 0 and relay.calls == []  # nothing is sent again


# ---------------------------------------------------------------- a level change and a lost state (ai-tools-alerts#p93w)

def _changes_seen(monkeypatch):
    seen, real = [], signer.run_checkpoint
    monkeypatch.setattr(signer, "run_checkpoint", lambda *a, **k: (seen.append(sorted(k["changes"])), real(*a, **k))[1])
    return seen


def test_after_a_lost_state_a_level_change_made_before_it_is_passed_to_the_signer(signing, monkeypatch):
    """The checkpoint state held the only memory of an acknowledged level reply. After its
    loss the run gives the signer what the ledger still knows: each channel root of a
    claimed thread whose level last changed before the loss, when the reply was first
    attempted and when the run that recorded it began. A later level change is owed in
    the new record, so the thread is passed no more."""
    env = signing
    critical(env, relay=PutRelay())
    seen = _changes_seen(monkeypatch)
    relay = day(env, 44, kev=BLOCKED, relay=PutRelay())  # the step down, acknowledged in both channels
    (e,) = entries(env)
    at = T0 + 44 * DAY
    assert len(steps(relay)) == 2 and e["level"] == "high" and (e["changed"][-1], e["last_change"]) == (at, at)
    assert seen[-1] == []  # the record is whole: the reply is owed there
    env.config.owed_state.unlink()
    day(env, 44, kev=BLOCKED, hours=1, relay=PutRelay())
    roots = sorted({e["root_event_id"], *e["channel_ids"].values()})
    assert len(roots) == 2 and seen[-1] == [(r, at, at) for r in roots]
    day(env, 50, kev=BLOCKED, relay=PutRelay())  # and on every run after the hold, while nothing later replaces it
    assert seen[-1] == [(r, at, at) for r in roots]
    relay = day(env, 73, kev=BLOCKED, hours=12, relay=PutRelay())  # high has run its 30 days: the next step
    assert len(steps(relay)) == 2 and entries(env)[0]["level"] == "notice" and seen[-1] == []


def test_a_level_reply_sent_again_by_a_later_run_is_passed_with_both_times(signing, monkeypatch):
    """The first send of a step had no answer and the mirror showed it two days later. The
    ledger dates the change from the attempt; the reply may be as late as the run that
    recorded it, so a confirmation counts only when it is later than that run began."""
    from aitools_alerts.poster import sent as sent_record
    from test_settle import show
    env = signing
    critical(env, relay=PutRelay())
    seen = _changes_seen(monkeypatch)
    relay = day(env, 44, kev=BLOCKED, relay=PutRelay("unknown"))
    ev = show(env, relay.calls[0], when=T0 + 44 * DAY + 5)
    # m729: with a checkpoint key a send is settled by its recorded id; the real sender writes it down first
    sent_record.note(env.config.sent_state, ev["id"], T0 + 44 * DAY)
    day(env, 46, kev=BLOCKED, relay=PutRelay())
    (e,) = entries(env)
    assert e["level"] == "high" and (e["changed"][-1], e["last_change"]) == (T0 + 44 * DAY, T0 + 46 * DAY)
    env.config.owed_state.unlink()
    day(env, 46, kev=BLOCKED, hours=1, relay=PutRelay())
    assert seen[-1] and all(c[1:] == (T0 + 44 * DAY, T0 + 46 * DAY) for c in seen[-1])


def test_a_withdrawn_thread_is_not_passed(signing):
    """Its last change is the withdrawal (ai-tools-alerts#kk2q): no level, no renewal on
    a reader, and nothing the poster would send to end the wait. Asked of the ledger
    directly: a run would itself move the thread out of a state set by hand."""
    from types import SimpleNamespace
    env = signing
    critical(env, relay=PutRelay())
    env.config.owed_state.unlink()
    now = T0 + DAY
    signer.save_owed(env.config.owed_state, signer.load_owed(env.config.owed_state, now))  # the loss, on record
    with main.Ledger(env.config.ledger) as led:
        run = SimpleNamespace(config=env.config, now=now, led=led)
        entry = led._state()["entries"][0]
        entry.update(changed=[T0 + 60], withdrawn=["critical", "feed"])
        assert main.Run.level_changes(run) == []
        entry.pop("withdrawn")  # the same entry out of that state is passed, for both its roots
        assert [c[1:] for c in main.Run.level_changes(run)] == [(T0 + 60, entry["last_change"])] * 2


def test_a_thread_whose_level_never_changed_is_not_passed(signing, monkeypatch):
    env = signing
    critical(env, relay=PutRelay())
    seen = _changes_seen(monkeypatch)
    env.config.owed_state.unlink()
    day(env, 1, relay=PutRelay())
    assert seen[-1] == [] and "changed" not in entries(env)[0]


def test_a_level_change_of_a_thread_with_no_claim_is_not_passed(signing, monkeypatch):
    env = signing
    monkeypatch.setattr(main, "ROOT_CLAIMS", False)  # as every thread posted before roots carried claims
    kev_fixed(env)
    day(env, 0, relay=PutRelay())
    monkeypatch.setattr(main, "ROOT_CLAIMS", True)
    seen = _changes_seen(monkeypatch)
    with main.Ledger(env.config.ledger) as led:  # a level change on record, as a raise or a lowering leaves it
        led._state()["entries"][0]["changed"] = [T0]
        led._save()
    env.config.owed_state.unlink()
    day(env, 1, kev=BLOCKED, relay=PutRelay())
    (e,) = entries(env)
    assert e["changed"] == [T0] and "claim" not in e and seen[-1] == []


def test_a_ledger_that_cannot_give_the_level_changes_means_no_checkpoint_is_signed(signing, monkeypatch):
    def broken(self):
        raise main.LedgerError("unreadable")
    monkeypatch.setattr(main.Run, "level_changes", broken)
    relay = PutRelay()
    code, summary, _ = signing.run(relay=relay)
    assert code == 0 and summary.endswith(" checkpoint=error") and relay.puts == []


def test_the_runs_clock_reaches_the_signer(signing):
    relay = PutRelay()
    env_code, summary, _ = signing.run(relay=relay, clock=lambda: T0 + 30)
    assert summary.endswith(" checkpoint=sent") and relay.last().created_at == T0 + 30


def test_the_poster_command_dates_checkpoints_by_the_machines_clock(monkeypatch, tmp_path):
    import time
    got = {}
    monkeypatch.setattr(main, "run", lambda now, cfg, **kw: (got.update(kw), (0, "ok"))[1])
    monkeypatch.setattr(main.inputs, "load_config", lambda path: type("C", (), {"check_relay": lambda self: None})())
    assert main.main(["run", "--config", str(tmp_path / "poster.toml")]) == 0 and got["clock"] is time.time


# ---------------------------------------------------------------- a thread ends (ai-tools-alerts#65xv)

def run_down(env, last, first=1, **kw):
    """Daily runs from day ``first`` to ``last``: ({day: renewals}, {day: steps}, every other send)."""
    renewed, stepped, other = {}, {}, []
    for d in range(first, last + 1):
        relay = day(env, d, **kw)
        assert relay.code == 0, relay.summary
        if renewals(relay):
            renewed[d] = renewals(relay)
        if steps(relay):
            stepped[d] = steps(relay)
        other += [(d, c) for c in relay.calls if c[2] != compose.RENEWAL and not c[2].startswith("Level is now")]
    return renewed, stepped, other


def test_a_confirmed_high_is_renewed_for_90_days_then_runs_down(env):
    """The advisory states high on every run. The thread is renewed every 15 days until
    it is 90 days old, then no more; its level is stepped down a day before the last
    renewal's 30 days run out, with its age on the line, and nothing raises it back."""
    post(env)
    renewed, stepped, other = run_down(env, 89)
    assert sorted(renewed) == [15, 30, 45, 60, 75] and not stepped and "ended" not in entries(env)[0]
    renewed, stepped, more = run_down(env, 220, first=90)
    assert not renewed and sorted(stepped) == [104] and not other and not more
    (reply,) = stepped[104]
    assert reply[0] == "feed" and reply[2].startswith(
        "Level is now notice. This alert is 104 days old and is no longer renewed.\n")
    assert json.loads(schema._last_block(reply[2])) == {"level": "notice"}
    claim = wire.claim_of({"tags": [reply.claim]})
    assert claim["confirmed_at"] == T0 + 75 * DAY and claim["checked_at"] == T0 + 104 * DAY and claim["level"] == "high"
    (e,) = entries(env)
    assert e["ended"] == "high" and e["level"] == "notice" and e["lowered"] is True
    assert env.state()["outbox"] == [] and env.ledger()[1] == []


def test_a_thread_ends_on_the_day_it_is_90_days_old_and_not_before(env):
    post(env)
    for d in range(1, 90):
        day(env, d)
    day(env, 89, hours=23)
    assert "ended" not in entries(env)[0]
    day(env, 90)
    assert entries(env)[0]["ended"] == "high"


def test_a_critical_ends_through_high_to_notice(env):
    critical(env)
    renewed, stepped, _ = run_down(env, 230)
    assert sorted(renewed) == list(range(7, 90, 7))  # to day 84
    assert sorted(stepped) == [97, 126]  # a day before 84 + 14, then a day before 97 + 30
    assert [c[0] for c in stepped[97]] == ["critical", "feed"] and [c[0] for c in stepped[126]] == ["critical", "feed"]
    assert stepped[97][0][2].startswith("Level is now high. This alert is 97 days old and is no longer renewed.\n")
    assert stepped[126][0][2].startswith("Level is now notice. This alert is 126 days old and is no longer renewed.\n")
    (e,) = entries(env)
    assert e["ended"] == "critical" and e["level"] == "notice"


def test_an_ended_thread_is_raised_only_above_the_level_it_ended_at(env):
    """Ended at high and stepped to notice. A candidate that brings high again raises
    nothing. KEV then lists its CVE: critical is above high, so it is raised, it is an
    ordinary thread again, and it is renewed."""
    from test_advisory_recompute import CVE
    post(env)
    run_down(env, 110)
    assert entries(env)[0]["level"] == "notice"
    env.collector([finding(fid=G, severity="remote code execution")], name="2027-02-25T000000Z")
    relay = day(env, 111)
    assert entries(env)[0]["level"] == "notice" and not [c for c in relay.calls if "Level is now" in c[2] or "level" in c[2].lower()]
    env.api.put(G, ghsa_json(G, cve=CVE))
    env.kev.catalog = catalog("v1", CVE)
    env.collector([finding(fid=CVE, fixed="2.1.0", aliases=(G,))], name="2027-02-26T000000Z")
    day(env, 112)
    (e,) = entries(env)
    assert e["level"] == "critical" and "ended" not in e
    renewed, stepped, _ = run_down(env, 140, first=113)
    assert renewed and not stepped and entries(env)[0]["level"] == "critical"
    assert "ended" not in entries(env)[0]  # its 90 days count from the raise


def test_a_thread_with_work_in_flight_ends_on_a_later_run(env):
    post(env)
    run_down(env, 89)
    st = env.state()
    (e,) = entries(env)
    st["outbox"].append({"kind": "reply", "key": f"{G}#fix:feed", "scope": e["scope"], "ids": [G], "channel": "feed",
                         "text": "x", "root": e["root_event_id"], "sent": None, "adv": e["advisory"], "exploited": False,
                         "date": None})
    env.config.state.write_text(json.dumps(st))
    relay = day(env, 90, relay=FakeRelay("fail"))  # the journaled reply fails: the thread stays busy
    assert "ended" not in entries(env)[0]


def test_a_thread_whose_root_carries_no_claim_ends_at_90_days_and_steps_down(env, monkeypatch):
    """Acceptance (aqcf, point b): a thread with no claim ends as an enrolled one does,
    90 days after its last level change, with no person acting. Its source states high
    throughout, which raises nothing above the level it ended at. The step is a
    level-only reply with no claim: no reading states notice."""
    monkeypatch.setattr(main, "ROOT_CLAIMS", False)
    post(env)
    renewed, stepped, other = run_down(env, 89)
    assert not renewed and not stepped and not other
    day(env, 89, hours=23)
    assert "ended" not in entries(env)[0] and "claim" not in entries(env)[0]
    renewed, stepped, other = run_down(env, 130, first=90)
    assert not renewed and not other and sorted(stepped) == [90]
    (reply,) = stepped[90]
    assert reply[0] == "feed" and reply.claim is None and reply[2].startswith(
        "Level is now notice. This alert is 90 days old and is no longer renewed.\n")
    assert json.loads(schema._last_block(reply[2])) == {"level": "notice"}
    (e,) = entries(env)
    assert (e["level"], e["ended"], e["lowered"], "claim" in e) == ("notice", "high", True, False)
    assert env.state()["outbox"] == [] and env.ledger()[1] == []


def test_a_level_change_restarts_the_90_days_of_a_thread_with_no_claim(env, monkeypatch):
    monkeypatch.setattr(main, "ROOT_CLAIMS", False)
    post(env)
    path = env.config.ledger
    data = json.loads(path.read_text())
    data["entries"][0]["changed"] = [T0 + 50 * DAY]  # its level last changed on day 50
    path.write_text(json.dumps(data))
    renewed, stepped, other = run_down(env, 139)
    assert not renewed and not stepped and not other and "ended" not in entries(env)[0]
    renewed, stepped, other = run_down(env, 145, first=140)
    assert sorted(stepped) == [140] and entries(env)[0]["ended"] == "high"


def test_a_step_of_a_thread_with_no_claim_that_could_not_be_sent_keeps_it_in_the_checkpoint(signing, monkeypatch):
    """Readers never decay such a thread, so being listed costs it nothing; unlisted, the
    step it is owed could never be applied on a reader (72 hours of checkpoints)."""
    monkeypatch.setattr(main, "ROOT_CLAIMS", False)
    env = signing
    env.api.put(G, ghsa_json(G))
    env.collector([finding(fid=G, severity="moderate")])
    day(env, 0, relay=PutRelay())
    for d in range(1, 90):
        day(env, d, relay=PutRelay())
    seen = []
    real = signer.run_checkpoint
    monkeypatch.setattr(signer, "run_checkpoint", lambda *a, **k: (seen.append(set(k["suppress"])), real(*a, **k))[1])
    relay = day(env, 90, relay=PutRelay("fail"))
    assert steps(relay) and seen[-1] == set()
    relay = day(env, 90, hours=1, relay=PutRelay())
    assert [c[0] for c in steps(relay)] == ["feed"] and seen[-1] == set()
    assert entries(env)[0]["level"] == "notice"


def test_a_step_of_a_thread_with_no_claim_that_compose_refuses_costs_nothing_else(signing, monkeypatch):
    """``_step_down`` returns False when compose refuses the reply. For a claimed thread
    that keeps its roots out of the checkpoint; for one with no claim it keeps nothing out
    and raises nothing, and the next run sends the step."""
    monkeypatch.setattr(main, "ROOT_CLAIMS", False)
    env = signing
    env.api.put(G, ghsa_json(G))
    env.collector([finding(fid=G, severity="moderate")])
    day(env, 0, relay=PutRelay())
    for d in range(1, 90):
        day(env, d, relay=PutRelay())
    seen = []
    real = signer.run_checkpoint
    monkeypatch.setattr(signer, "run_checkpoint", lambda *a, **k: (seen.append(set(k["suppress"])), real(*a, **k))[1])
    level_items = main.Run._level_items

    def refuse(self, *a, **k):
        raise ValueError("refused")
    monkeypatch.setattr(main.Run, "_level_items", refuse)
    relay = day(env, 90, relay=PutRelay())
    assert relay.code == 0 and not steps(relay) and seen[-1] == set() and "withheld=1" in relay.summary
    assert entries(env)[0]["ended"] == "high" and entries(env)[0]["level"] == "high"
    monkeypatch.setattr(main.Run, "_level_items", level_items)
    assert [c[0] for c in steps(day(env, 91, relay=PutRelay()))] == ["feed"] and entries(env)[0]["level"] == "notice"


def test_a_thread_with_no_claim_already_at_notice_is_not_ended_or_sent_anything(env, monkeypatch):
    """Lowered to notice by its source on day 1: nothing to lower, so it is never ended (it also
    stands below its widest level; a notice never starts a thread, so no unlowered one exists)."""
    monkeypatch.setattr(main, "ROOT_CLAIMS", False)
    post(env)
    env.api.put(G, ghsa_json(G, **WEAK))
    for h in range(1, 26):
        day(env, 0, hours=h)
    assert entries(env)[0]["level"] == "notice"
    renewed, stepped, other = run_down(env, 120, first=2)
    assert not renewed and not stepped and not other and "ended" not in entries(env)[0]  # nothing to lower: not ended


def test_a_thread_with_no_claim_and_work_in_flight_ends_on_a_later_run(env, monkeypatch):
    monkeypatch.setattr(main, "ROOT_CLAIMS", False)
    post(env)
    run_down(env, 89)
    st = env.state()
    (e,) = entries(env)
    st["outbox"].append({"kind": "reply", "key": f"{G}#fix:feed", "scope": e["scope"], "ids": [G], "channel": "feed",
                         "text": "x", "root": e["root_event_id"], "sent": None, "adv": e["advisory"], "exploited": False,
                         "date": None})
    env.config.state.write_text(json.dumps(st))
    day(env, 90, relay=FakeRelay("fail"))  # the journaled reply fails: the thread stays busy
    assert "ended" not in entries(env)[0]
    relay = day(env, 90, hours=1)  # the reply goes; the thread is free again
    assert entries(env)[0]["ended"] == "high" and env.state()["outbox"] == []
    assert len(steps(relay)) == 1 and entries(env)[0]["level"] == "notice"
    assert not steps(day(env, 91))


def test_a_thread_with_no_claim_below_its_widest_level_is_not_ended_or_stepped(env, monkeypatch):
    monkeypatch.setattr(main, "ROOT_CLAIMS", False)
    post(env)
    data = json.loads(env.config.ledger.read_text())
    data["entries"][0]["lowered"] = True
    env.config.ledger.write_text(json.dumps(data))
    renewed, stepped, other = run_down(env, 120)
    assert not renewed and not stepped and "ended" not in entries(env)[0] and entries(env)[0]["level"] == "high"


def test_a_withdrawn_thread_with_no_claim_is_not_ended_or_stepped(env, monkeypatch):
    """A step names a level, which would end the withdrawal on every reader (kk2q)."""
    monkeypatch.setattr(main, "ROOT_CLAIMS", False)
    post(env)
    data = json.loads(env.config.ledger.read_text())
    data["entries"][0]["withdrawn"] = ["feed"]
    env.config.ledger.write_text(json.dumps(data))
    env.api.put(G, ghsa_json(G, withdrawn_at="2026-11-06T00:00:00Z"))
    renewed, stepped, _ = run_down(env, 100, first=85)
    assert not renewed and not stepped and "ended" not in entries(env)[0]


def test_a_candidate_does_not_pass_over_an_ended_threads_unsent_step(env):
    """The step of an ended critical reaches the critical channel and fails in feed. A
    candidate then brings critical again: it is no raise, so the unsent reply is not
    passed over, and the run sends it."""
    critical(env)
    run_down(env, 96)
    relay = day(env, 97, relay=FakeRelay("ok", "fail"))
    assert [c[0] for c in steps(relay)] == ["critical", "feed"] and relay.code == 1
    kev_fixed(env)
    relay = day(env, 97, hours=1)
    assert [c[0] for c in steps(relay)] == ["feed"] and "superseded" not in relay.summary
    (e,) = entries(env)
    assert e["level"] == "high" and e["ended"] == "critical" and env.state()["outbox"] == []


def test_a_candidate_with_prose_alone_does_not_raise_a_thread_stepped_down_unconfirmed(env):
    """The API fails for 44 days and the high is stepped to notice. A candidate whose
    page says high again, with the API still failing, raises nothing; once the API
    answers, the candidate's own reading of the fields states high and it is raised."""
    post(env)
    env.api.default = lambda i: 503
    del env.api.answers[G]
    for d in range(1, 45):
        relay = day(env, d)
    assert len(steps(relay)) == 1 and entries(env)[0]["level"] == "notice"
    env.collector([finding(fid=G, severity="remote code execution")], name="2026-12-25T000000Z")
    relay = day(env, 50)
    assert entries(env)[0]["level"] == "notice" and not steps(relay)
    env.api.put(G, ghsa_json(G))
    env.collector([finding(fid=G, severity="remote code execution")], name="2026-12-26T000000Z")
    day(env, 51)
    (e,) = entries(env)
    assert e["level"] == "high" and json.loads(e["claim"])["confirmed_at"] == T0 + 51 * DAY


def test_after_a_lost_checkpoint_state_an_ended_thread_is_renewed_once_confirmed_now(signing, monkeypatch):
    """An ended notice inside its life. The checkpoint state is lost: a renewal the relay
    acknowledged and the ledger never recorded may be owed by nobody. Only a confirmation
    made now covers it, so the thread's roots are out of the checkpoint until a run's read
    confirms; then one renewal, confirmed now, and no other."""
    env = signing
    env.api.put(G, ghsa_json(G))
    env.collector([finding(fid=G, severity="moderate")])
    day(env, 0, relay=PutRelay())
    for d in range(1, 111):
        day(env, d, relay=PutRelay())
    (e,) = entries(env)
    assert e["level"] == "notice" and e["ended"] == "high"
    seen = []
    real = signer.run_checkpoint
    monkeypatch.setattr(signer, "run_checkpoint", lambda *a, **k: (seen.append(set(k["suppress"])), real(*a, **k))[1])
    env.config.owed_state.unlink()
    answer = env.api.answers.pop(G)
    env.api.default = lambda i: 503
    relay = day(env, 111, relay=PutRelay())
    assert not renewals(relay) and seen[-1] == set(e["channel_ids"].values())
    env.api.put(G, answer)
    relay = day(env, 111, hours=1, relay=PutRelay())
    assert [(c["confirmed_at"], c["checked_at"]) for _, c in renewals(relay)] == [(T0 + 111 * DAY + HOUR,) * 2]
    assert seen[-1] == set()
    assert not renewals(day(env, 111, hours=2, relay=PutRelay()))
    assert not renewals(day(env, 300, relay=PutRelay()))  # long off readers, another loss or not: nothing


def test_an_ended_thread_past_its_life_is_sent_nothing_and_stays_listed_after_a_lost_checkpoint_state(signing, monkeypatch):
    """By the ledger the notice ran out on day 194. After the checkpoint state is lost
    nothing is sent to it (a renewal would bring it back), and its roots are not left out
    of the checkpoint: a reader does not judge a thread its checkpoint does not list, so
    one that still stores the expired thread would show it again."""
    env = signing
    env.api.put(G, ghsa_json(G))
    env.collector([finding(fid=G, severity="moderate")])
    day(env, 0, relay=PutRelay())
    for d in range(1, 111):
        day(env, d, relay=PutRelay())
    day(env, 250, relay=PutRelay())
    seen = []
    real = signer.run_checkpoint
    monkeypatch.setattr(signer, "run_checkpoint", lambda *a, **k: (seen.append(set(k["suppress"])), real(*a, **k))[1])
    env.config.owed_state.unlink()
    for d in (251, 300):
        relay = day(env, d, relay=PutRelay())
        assert relay.calls == [] and seen[-1] == set(), d


def test_a_new_advisory_does_not_join_a_thread_that_has_ended(env):
    """btqg joins a new advisory to the open thread of its fix. A thread that has ended
    is running down: the new advisory is news and gets a root of its own."""
    other = "GHSA-zzzz-zzzz-zzzz"
    post(env)
    run_down(env, 95)
    assert entries(env)[0]["ended"] == "high" and entries(env)[0]["level"] == "high"
    env.api.put(other, ghsa_json(other))
    env.collector([finding(fid=other, severity="moderate")], name="2027-02-09T000000Z")
    relay = day(env, 96)
    assert "roots=1" in relay.summary and len(entries(env)) == 2
    assert other.casefold() not in {i.casefold() for i in entries(env)[0]["aliases"]}
