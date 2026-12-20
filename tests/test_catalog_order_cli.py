"""Catalog work comes after every notification and correction a run sends, and a run
that interrupts does none (ai-tools-alerts#8nb4). The alert side is the fixture of
tests/test_fixed_stated_cli.py: a critical whose notification is sent before the source
is read, and the correction the same or a later run sends for it."""

import pytest

from aitools_alerts import catalog, cli
from test_fixed_stated_cli import G1, ghsa, gurl, out_of, raised, source
from test_unverified_cli import sent  # noqa: F401 - a fixture
from test_verify_cli import env, feed  # noqa: F401 - fixtures

WORK = ("fetch", "current", "unseen", "mark_told", "_load")


@pytest.fixture
def seen_work(monkeypatch, sent):  # noqa: F811
    """[(catalog function, how many notifications had been sent when it ran)]."""
    log = []
    for name in WORK:
        real = getattr(catalog, name)
        monkeypatch.setattr(catalog, name,
                            lambda *a, _n=name, _r=real, **k: log.append((_n, len(sent["texts"]))) or _r(*a, **k))
    return log


def test_a_run_that_notifies_and_corrects_and_interrupts_does_no_catalog_work(feed, sent, monkeypatch, capsys,  # noqa: F811
                                                                              reader_clock, seen_work):
    raised(feed, reader_clock)
    source(monkeypatch)
    del seen_work[:]  # the pull inside ``raised`` fetched the catalog
    assert out_of(capsys, ["run"])[0] == cli.EXIT_UNSEEN_CRITICAL
    assert len(sent["texts"]) == 2 and sent["texts"][1].startswith(cli.CORRECTION_LINE)
    assert seen_work == []


def test_the_catalog_is_read_after_a_correction_sent_by_a_run_that_does_not_interrupt(feed, sent, monkeypatch, capsys,  # noqa: F811
                                                                                     reader_clock, seen_work):
    raised(feed, reader_clock)
    n = source(monkeypatch, 404)
    assert out_of(capsys, ["run"])[0] == cli.EXIT_UNSEEN_CRITICAL and len(sent["texts"]) == 1
    n.set(gurl(G1), ghsa())
    del seen_work[:]
    status, out, _ = out_of(capsys, ["run"])
    assert status == 0 and len(sent["texts"]) == 2 and sent["texts"][1].startswith(cli.CORRECTION_LINE)
    assert seen_work and seen_work[0][0] == "fetch"
    assert {at for _, at in seen_work} == {2}  # every catalog step ran with the correction already sent
