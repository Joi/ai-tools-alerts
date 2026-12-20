"""The poster's reads of GitHub's advisory database and of OSV (ai-tools-alerts#3qyq).

Three endpoints and no other URL, all fixed in ``aitools_alerts.verify``:
``api.github.com/advisories/<GHSA id>``, ``api.osv.dev/v1/vulns/<id>`` and, for a GHSA id
the first answered 404 for, the vendor's own advisory at
``api.github.com/repos/<owner>/<repo>/security-advisories/<GHSA id>`` (ai-tools-alerts#m50q,
as the member's check since 19tb; the repository is the scope file's, never text of an
event or a page; ai-tools-alerts#92pz: also for a GHSA alias of a CVE first id, which the
entry ties itself to by naming that CVE, ``tied``). The request, the limits and the field builders are the member's own
(``verify``), so the poster and a member's check build the same reading from one response.

``Reader.read`` gives a ``Read`` or None. None is ``unknown``: the id is not one a
lookup uses, the lane's share is spent, or the request did not end in a 200 whose
body arrived whole, parsed strictly and is a reading the ruleset accepts. A timeout,
a 3xx (no redirect is followed), 403, 404, 429 and 5xx are all None, and a 404 is
never a withdrawal: with no repository to ask, or none that answers, it is unknown.
Nothing is kept between runs and nothing a response says is printed.

A run makes at most ``LANE_READS`` requests, in at most ``LANE_SECONDS`` spent inside
them, in each of four
lanes, which cannot spend each other's share: ``admit`` (new candidates), ``wait``
(threads with a wait for a lowering running), ``rest`` (every other thread) and
``notice`` (ai-tools-alerts#ark8: the listed notices rated again, two a run).
No lane asks in one fixed order: admission asks first for what it never asked for
and then goes on where the last run's requests ended (``in_turn``,
ai-tools-alerts#vszx), and the threads take turns by the hour (``main.Run._in_turn``).
"""

from __future__ import annotations

import bisect
import time
from dataclasses import dataclass

from aitools_alerts import ruleset, verify
from aitools_alerts.poster import inputs

__all__ = ["LANES", "LANE_READS", "LANE_SECONDS", "TIMEOUT", "Read", "Reader", "advisory_id", "in_turn", "load_turn",
           "remembered", "save_turn", "tied", "chosen"]

LANES = ("admit", "wait", "rest", "notice")
LANE_READS = 10  # GitHub allows one address 60 unauthenticated requests an hour; a run is hourly
LANE_SECONDS = 20.0  # spent inside the lane's requests; the ledger lock is held
TIMEOUT = 5.0  # one request, from the call to the last byte


@dataclass(frozen=True)
class Read:
    """One good read of one id. ``fields``: the reading. ``support``: per scope product
    ``[level, lowers, stop_using]`` (``verify._record``). ``lowers``: the reading's own
    authority, about a product it does not name and about which ids are one advisory.
    ``names``: the lookup ids the response names, in ``verify.norm_id``'s form.
    ``vendor`` (ai-tools-alerts#92pz): None for the database's entry; for a vendor's
    repository entry, the CVE ids it states for itself (``verify._repo_names``). They tie
    the entry to a CVE first id (``tied``) and are no ``names``: nothing is read on from
    them, and no thread takes an id from them."""
    source: str
    fields: dict
    support: dict
    lowers: bool
    names: tuple
    vendor: tuple | None = None


def advisory_id(i) -> str | None:
    """``i`` when it is an id one of the two endpoints is asked for, exactly as a
    lookup writes it (``verify.norm_id``); None for a CVE and for anything else."""
    if not isinstance(i, str) or verify.norm_id(i) != i or ruleset.source_of(i) not in ("ghsa", "osv"):
        return None
    return i


_SPENT = object()  # ``Reader._timed``: the lane's share was used up, no request was made
MAX_SEEN = 2000  # the ids the turn file remembers having asked for; a record holds far fewer at a time


def in_turn(ids, after=None, seen=()) -> list:
    """The order the ``admit`` lane asks for ``ids`` in (ai-tools-alerts#vszx): every
    distinct id once, whatever order they came in.

    First the ids never asked for (those not in ``seen``), sorted: a new advisory is
    news, and waits for no turn. One request makes an id seen, whatever the answer,
    so none stays ahead of the rest. Then the others, sorted, as a ring that starts
    with the first id past ``after``, the last of them the run before made a request
    for (``load_turn``): each run goes on where the last one's requests ended,
    however many it could make. So no id is asked for twice before every other one
    has been asked for once, and a request that is slow or fails keeps no other id
    waiting for good: it is behind the next run's start like any other. ``after``
    need not be one of ``ids`` (its candidate may be gone); None or anything that is
    not a string starts the ring at its first id."""
    ids, seen = set(ids), set(seen)
    new, ring = sorted(ids - seen), sorted(ids & seen)
    k = bisect.bisect_right(ring, after) if isinstance(after, str) else 0
    return new + ring[k:] + ring[:k]


def load_turn(path) -> tuple[str | None, frozenset]:
    """(the last id of the ring the ``admit`` lane made a request for, the ids it has
    asked for) from the file ``save_turn`` wrote; (None, no ids) for no file, one that
    is not a regular file or does not read, or one that holds anything but lookup
    ids. Losing it costs one round its order and nothing else, so it is never an error."""
    try:
        got = inputs.read_regular_json(path, 1 << 18)  # never blocks: a FIFO at the path is not a file
        if not (isinstance(got, dict) and set(got) == {"after", "seen"} and isinstance(got["seen"], list)
                and len(got["seen"]) <= MAX_SEEN and all(advisory_id(i) is not None for i in got["seen"])
                and (got["after"] is None or advisory_id(got["after"]) is not None)):
            return None, frozenset()
        return got["after"], frozenset(got["seen"])
    except Exception:  # noqa: BLE001 - whatever the file holds, the turn starts over
        return None, frozenset()


def remembered(seen, now=()) -> list:
    """At most ``MAX_SEEN`` of ``seen``, sorted: all of them while they fit, else those
    among this run's candidates (``now``) before the rest."""
    seen, now = set(seen), set(now)
    if len(seen) <= MAX_SEEN:
        return sorted(seen)
    return sorted((sorted(seen & now) + sorted(seen - now))[:MAX_SEEN])


def save_turn(path, after, seen) -> None:
    """Keep the turn. A file of its own, never the journal: a release that does not
    know it leaves it alone, so installing an earlier one needs nothing."""
    inputs.write_json(path, {"after": after, "seen": remembered(seen)})


class Reader:
    """A run's reads. ``fetch(url, etag, limit, timeout) -> (status, etag, body)`` or an
    exception; the default is ``verify.default_fetch``, looked up at each call."""

    def __init__(self, fetch=None, clock=time.monotonic, rs=None):
        self._fetch = fetch if fetch is not None else (lambda *a: verify.default_fetch(*a))
        self._clock, self._rs = clock, rs
        self._memo: dict = {}
        self._absent: set = set()  # m50q: the GHSA ids the database answered 404 for in this run
        self._vendor: dict = {}  # m50q: (id, repository) -> what that repository's entry gave, a Read or None
        self._lanes: dict = {}  # lane -> [requests, seconds spent inside them]
        self.requests = 0
        self.unread: set = set()  # ids not asked for: their lane's share was spent

    def _spend(self, lane: str) -> float | None:
        """Count one request of ``lane`` and give its timeout, or None when the lane's
        requests or seconds are used up."""
        used = self._lanes.setdefault(lane, [0, 0.0])
        left = LANE_SECONDS - used[1]
        if used[0] >= LANE_READS or left <= 0:
            return None
        used[0] += 1
        self.requests += 1
        return min(TIMEOUT, left)

    def read(self, lookup_id, lane: str = "rest", repos=()) -> Read | None:
        """The read of ``lookup_id``, asked for at most once a run (a failed read is not
        tried again in it). Never raises.

        ``repos`` (m50q): the repositories ``spec/scope.json`` lists as an advisory location
        of the product the id is read for (``Ruleset.repositories``), given only for the ids
        a member's check asks a repository for (``verify.repo_asks``: the first id of a
        post and, 92pz, the GHSA aliases of a CVE first id). When the database answered 404 for a GHSA id, each is asked
        for its own entry, in order, and the first good read is the answer
        (``verify._Run.vendor``). With more than ``verify.MAX_REPOS`` none is asked."""
        i = advisory_id(lookup_id)
        if i is None or lane not in LANES:
            return None
        if i not in self._memo:
            got = self._timed(lane, i, lambda timeout: self._get(i, timeout))
            if got is _SPENT:
                return None  # not memoised: another lane may still ask
            self._memo[i] = got
        if self._memo[i] is not None or i not in self._absent:
            return self._memo[i]
        if not isinstance(repos, tuple) or not 0 < len(repos) <= verify.MAX_REPOS:
            return None
        for repo in repos:
            if (i, repo) not in self._vendor:
                got = self._timed(lane, i, lambda timeout, repo=repo: self._get(i, timeout, repo))
                if got is _SPENT:
                    return None
                self._vendor[i, repo] = got
            if self._vendor[i, repo] is not None:
                return self._vendor[i, repo]
        return None

    def absent(self, lookup_id) -> bool:
        """Whether the database answered 404 for the id in this run (m50q): a ``Read`` of
        it is then a vendor's repository entry, which a member's check reads only for the
        ids of ``verify.repo_asks``."""
        return lookup_id in self._absent

    def _timed(self, lane: str, i: str, ask):
        """``ask(timeout)`` as one request of ``lane``; ``_SPENT``, with ``i`` unread, when
        the lane's share is used up."""
        timeout = self._spend(lane)
        if timeout is None:
            self.unread.add(i)
            return _SPENT
        self.unread.discard(i)
        start = self._clock()
        got = ask(timeout)
        # Only the time inside its own requests: a candidate's page fetch between two
        # reads is not the lane's, or five slow vendor pages would end admission's reads.
        self._lanes[lane][1] += max(0.0, self._clock() - start)
        return got

    def _get(self, i: str, timeout: float, repo: str | None = None) -> Read | None:
        """The database's entry for ``i``, or (m50q) ``repo``'s own. A repository entry
        names no other id and has no say about a product whose repository it is not; the
        CVE ids it states for itself are its ``vendor`` (92pz)."""
        source = ruleset.source_of(i)
        try:
            url = verify.url_of(i) if repo is None else verify.repo_url(i, repo)
            status, _etag, body = self._fetch(url, None, verify.LIMITS[source], timeout)
            if repo is None and source == "ghsa" and type(status) is int and status == 404:
                self._absent.add(i)
            if type(status) is not int or status != 200 or type(body) is not bytes or len(body) > verify.LIMITS[source]:
                return None
            if repo is not None:
                obj = verify._strict(body)
                fields, named = verify._repo_reading(obj, i, repo), []
                own = tuple(sorted({verify.norm_id(n) for n in verify._repo_names(obj)}))
            else:
                fields, named = (verify._ghsa_reading if source == "ghsa" else verify._osv_reading)(verify._strict(body), i)
            rec = verify._record(self._rs or ruleset.load(), source, [fields], named, None, 0)
            return Read(source=source, fields=fields, support=rec["support"], lowers=rec["lowers"],
                        names=tuple(rec["names"]), vendor=own if repo is not None else None)
        except Exception:  # noqa: BLE001 - nothing of the failure is kept or shown: its text may quote the response
            return None


def chosen(first, aliases, read) -> tuple[list, bool]:
    """(the ids a member's check reads beside the first id, in its order; whether that
    is all of them): ``verify._Run.thread``'s own selection, so the poster counts no
    id a member never reads. ``first`` a CVE: the advisory ids among ``aliases`` (the
    thread's published aliases, in lookup form, in order). ``first`` a GHSA or MAL id
    whose response may lower: the ids that response names, CVEs among them, sorted.
    Only the first ``verify.MAX_ALIASES`` are read; with more, the thread is not read
    whole, and beside a CVE first id none is chosen. ``read``: id -> Read or None."""
    if not isinstance(first, str):
        return [], True
    if ruleset.source_of(first) == "kev":
        ids = list(dict.fromkeys(a for a in aliases if advisory_id(a) is not None))
        if len(ids) > verify.MAX_ALIASES:
            # Which three a member reads then depends on what its own machine read
            # before (tavj): no three are every member's, so none is counted.
            return [], False
    elif advisory_id(first) is not None:
        r = read(first)
        ids = [n for n in r.names if n != first] if r is not None and r.lowers else []
    else:
        return [], True
    return ids[:verify.MAX_ALIASES], len(ids) <= verify.MAX_ALIASES


def names_first(first, i, read) -> bool:
    """92pz: whether the read of ``i`` is a vendor's own repository entry that names the
    CVE ``first``. Such an id is this thread's advisory whether or not the entry counts in
    this run (``tied`` holds it back while another alias has no record): it is no member
    of another advisory to be released (``recompute.loose``)."""
    r = read(i) if isinstance(i, str) and isinstance(first, str) and ruleset.source_of(first) == "kev" else None
    return r is not None and r.vendor is not None and first in r.vendor


def tied(first, i, read, aliases=(), beside=()) -> bool:
    """Whether a member's check would count id ``i`` for a thread whose first id is
    ``first`` (``verify._Run.thread``). ``i`` is the first id itself, an advisory id; or
    it is one of the ids that check reads (``chosen``) and the source ties it: for a
    CVE first id, ``i``'s own response names that CVE and may lower, or (92pz) is the
    vendor's own repository entry, which ``read`` gives only for an id of
    ``verify.repo_asks`` and from a repository of the thread's product, and which counts
    only while every other alias read has a record; for a GHSA or
    MAL first id, being named by the first id's response is the tie. The bot's word
    that two ids are one advisory counts for nothing.

    ``beside`` (92pz): ids the thread holds and has not published. Its next post lists
    them, and a member's check reads them from then on, so a vendor's entry counts only
    while each of them has a record too (``recompute.held_aliases``)."""
    if not isinstance(first, str) or not isinstance(i, str):
        return False
    if i == first:
        return advisory_id(first) is not None
    ids = chosen(first, aliases, read)[0]
    if i not in ids:
        return False
    if ruleset.source_of(first) == "kev":
        r = read(i)
        if r is None or r.vendor is None:
            return r is not None and first in r.names and r.lowers

        def stands(a) -> bool:
            o = read(a)
            return o is not None and (o.vendor is None or first in o.vendor)
        # 92pz: the vendor's entry counts only while every other alias read has a record in
        # this run. A member's check that once tied such an alias holds its read incomplete
        # without one (nx25) and would report this thread unread, not confirmed.
        more = [a for a in beside if advisory_id(a) is not None and a not in ids and a != first]
        return first in r.vendor and all(stands(a) for a in [*ids, *more] if a != i)
    return True
