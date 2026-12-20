"""When a posted thread's level may fall (ai-tools-alerts#ny5g; findings D4 and D13).

The poster recomputes the level of every open thread the ledger marks exploited, and
of every thread that carries a GHSA id (ai-tools-alerts#3qyq), from the KEV catalog
and the advisory responses it read, each run. A read of a source, for one thread, has one
of three results: ``confirmed`` (the source states it), ``contradicted`` (a complete
read that does not) or ``unknown``. A thread's product is found by the name the thread
was posted under (``rules.scope_named``, ai-tools-alerts#zmg2); a thread whose product
left the scope file is not recomputed. A thread under a product's former name is judged
as every scope product that lists the name (``Ruleset.stands_for``, ai-tools-alerts#aabw):
its readings are its own advisory's, and what they support for any of those products is
what they support for the thread, as a member's check reads it (``verify.judge``). Such
a thread is unknown while no reading names one of those products. Only
evidence moves a level:

- ``unknown`` changes nothing, starts no wait and adds no time to one. A fetch that
  failed and a body that did not parse give no copy at all. A copy reached through a
  redirect, one with no version,
  one that disagrees with its own count, and one with fewer entries than ``SHRINK``
  of the largest complete copy ever read are not complete (``kev_copy``): what such
  a copy lists still counts, what it lacks proves nothing. An advisory id whose
  response was not read this run (``sources.Reader``: any failure, a 404 too, and a
  spent share), one the source does not tie to the thread's first id
  (``sources.tied``), and one whose class cannot lower (``Support.lowers``: an
  unreviewed advisory that is not the vendor's own) are unknown as well.
- A raise publishes in the run that sees the entry, from any copy that parses.
- A lowering needs every source of the thread read whole; the same lower level
  held for ``DWELL``, counted only from one complete read to the next when no
  more than ``MAX_GAP`` and no unknown read lies between them, the last read of
  a later ``catalogVersion`` than the first (``judge``); for each CVE that is gone,
  a complete copy that listed it for this product before; no level change on the
  thread in the seven days before (``ledger.QUIET``); and a run in which no more
  than ``TRIP_MIN`` threads or ``TRIP_SHARE`` of the threads judged fall due
  within a day (``select``).

A fix group's thread (faxq, btqg) carries advisories no source ties to its first id.
When the first id's sources, read whole, state less than the thread's level and
another member's own response supports more, the members leave the thread
(``outlived``, ai-tools-alerts#yd1y; ``Run.part`` posts them anew) and it is judged by
its first id alone: an id a thread released is no longer one of its ids (``released``).

A thread the poster has stopped renewing (the ledger's ``ended``, ai-tools-alerts#65xv)
is raised only above the level it ended at: its sources still state that level, and
that is no news.

A level that rests on a reading of prose is never recomputed below it (the
ledger's ``floor``, held to what the product's scope class can carry: ai-tools-alerts#aqcf),
and ``notice`` is the lowest level. Below it there is one state,
``withdrawn`` (ai-tools-alerts#kk2q; spec/wire.md "A withdrawal"): every advisory
reading counted states the withdrawal, nothing supports the product, no KEV entry
lists a CVE of the thread and its prose floor is notice. It is reached as a lowering
is, under every rule above, and left as a raise is, in the run that reads the cause
(``leaving``). There is no retraction here. Nothing in this module sends or fetches.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path

from aitools_alerts import ruleset, schema, verify, wire
from aitools_alerts.poster import inputs, sources
from aitools_alerts.poster.candidates import THREAD_ID
from aitools_alerts.poster.ledger import QUIET

DWELL = 24 * 3600  # a lower level must be held this long, over complete reads
MAX_GAP = 2 * 3600  # two complete reads further apart than this add nothing to that time
SHRINK = 0.98  # a KEV copy with fewer entries than this share of the largest complete one is not complete
TRIP_MIN, TRIP_SHARE = 2, 0.2  # more than both due in one run, counting the last TRIP_WINDOW's: lower none
TRIP_WINDOW = 24 * 3600
RELEASE_AFTER = 7 * 86400  # a trip this long without a break lets RELEASE lowerings a run through
RELEASE = 2
_VERSION = re.compile(r"[0-9]{1,6}(?:\.[0-9]{1,6}){1,4}")  # CISA's catalogVersion: 2026.11.24
MAX_LOWERED = 200  # ids waiting for the digest line
_LEVELS = ("notice", "high", "critical")
_BELOW = (*_LEVELS, wire.WITHDRAWN)  # kk2q: what a wait may be for, and what the digest reports
_DWELL = {"level": str, "held": int}  # "last": the complete read before, or None; "version": the KEV copy's, or None
_KEV = {"version": str, "peak": int, "at": int}  # the latest version and the largest size of a complete copy
_TRIP = {"since": int, "due": int}


@dataclass(frozen=True)
class Copy:
    """One run's KEV read. ``complete``: its absences are evidence too."""
    version: str | None
    index: dict
    complete: bool


def new_state() -> dict:
    return {"kev": None, "direct": None, "listed": {}, "dwell": {}, "lowered": [], "reported": None,
            "recent": [], "tripped": None, "open": None, "exploited": {}}


def _shaped(v, shape: dict) -> bool:
    return isinstance(v, dict) and set(v) == set(shape) and all(type(v[k]) is t for k, t in shape.items())


def _ok(st) -> bool:
    return (isinstance(st, dict) and set(st) == set(new_state())
            and (st["kev"] is None or _shaped(st["kev"], _KEV))
            and isinstance(st["listed"], dict)
            and all(isinstance(k, str) and isinstance(v, list) and all(isinstance(i, str) for i in v)
                    for k, v in st["listed"].items())
            and isinstance(st["dwell"], dict)
            and isinstance(st["exploited"], dict)
            and all(isinstance(k, str) and isinstance(v, list) and v and all(isinstance(i, str) for i in v)
                    for k, v in st["exploited"].items())
            and all(isinstance(k, str) and isinstance(v, dict) and (v.get("last") is None or type(v["last"]) is int)
                    and "last" in v and "version" in v and (v["version"] is None or isinstance(v["version"], str))
                    and _shaped({x: v[x] for x in v if x not in ("last", "version")}, _DWELL) and v["level"] in _BELOW
                    for k, v in st["dwell"].items())
            and isinstance(st["lowered"], list)
            and all(isinstance(x, list) and len(x) == 2 and isinstance(x[0], str) and x[1] in _BELOW
                    for x in st["lowered"])
            and (st["direct"] is None or isinstance(st["direct"], str))
            and isinstance(st["recent"], list)
            and all(isinstance(x, list) and len(x) == 2 and type(x[0]) is int and isinstance(x[1], str)
                    for x in st["recent"])
            and (st["reported"] is None or isinstance(st["reported"], str))
            and (st["open"] is None or type(st["open"]) is int)
            and (st["kev"] is None or version_of(st["kev"]["version"]) is not None)
            and all(v["version"] is None or version_of(v["version"]) is not None for v in st["dwell"].values())
            and (st["tripped"] is None or _shaped(st["tripped"], _TRIP)))


def load(path: Path) -> tuple[dict, bool]:
    """(state, replaced). A missing file is the empty state. One that does not read or
    is malformed is replaced by the empty state: every wait starts over, and a CVE's
    absence proves nothing again until a complete copy has listed it, so a lost file
    can only delay a lowering."""
    try:
        st = inputs.read_json(path, inputs.MAX_RECORD)
    except FileNotFoundError:
        return new_state(), False
    except (OSError, ValueError, RecursionError):
        return new_state(), True
    try:
        if isinstance(st, dict):
            st.setdefault("exploited", {})  # 3qyq: a state written before it has none
        return (st, False) if _ok(st) else (new_state(), True)
    except Exception:  # noqa: BLE001 - whatever the file holds, it is one that does not read
        return new_state(), True


def save(path: Path, st: dict) -> None:
    inputs.write_json(path, st)


def version_of(text) -> tuple | None:
    """A catalogVersion as numbers that order (CISA writes the date: 2026.11.24), or
    None for any other text: "advanced" has no meaning for a version that does not order."""
    if not isinstance(text, str) or not _VERSION.fullmatch(text.strip()):
        return None
    return tuple(int(x) for x in text.strip().split("."))


def begin(st: dict, now: int) -> None:
    """A run starts observing. If the run before never finished (it stopped between
    here and the save that ends ``Run.observe``), what it read is not known: every
    wait takes nothing for the stretch up to the next complete read."""
    if st["open"] is not None:
        for root in st["dwell"]:
            pause(st, root)
    st["open"] = now


def kev_copy(catalog, status, st: dict, now: int, redirected: bool | None = None) -> Copy | None:
    """This run's KEV read, or None when there is none to use: not fetched (any status
    but ``ok`` and ``304``; never the synthetic ``--kev-file``), not the CISA shape, or
    an entry that is not an object with a ``cveID``.

    The copy is complete only when this run's answer was not reached through a
    redirect (a 3xx is not an answer from the catalog's own address; ``redirected`` is
    what the fetch said, for a 200 and for a 304 alike. A 304 stands for whatever copy
    the cache holds, so ``st["direct"]`` keeps the digest of the last body that came
    direct, and a cached body is direct only when it is that very body: a redirected
    one cached by a run that stopped before saying so never matches), has a version
    that orders and is not older than the latest complete copy's (an old catalog served
    again says nothing about now), a ``count`` equal to its number
    of entries (a catalog that disagrees with its own count is cut short), and no
    fewer entries than ``SHRINK`` of the peak: the largest complete copy this state
    has read. The peak never falls, so no run of small copies, however long, becomes
    the measure. If CISA ever prunes more than 2% the poster stops lowering on KEV
    absences and says so each run; it still raises."""
    if status not in ("ok", "304") or not inputs._catalog_ok(catalog):
        return None
    version, items = catalog.get("catalogVersion"), catalog["vulnerabilities"]
    if not all(isinstance(it, dict) and isinstance(it.get("cveID"), str) for it in items):
        return None
    index = {it["cveID"].strip().upper(): it for it in items}  # as bare_ids writes a CVE
    version = version.strip() if version_of(version) is not None else None
    try:
        digest = hashlib.sha256(json.dumps(catalog, sort_keys=True).encode("utf-8")).hexdigest()
    except (TypeError, ValueError):
        return None
    if status == "ok":
        st["direct"] = digest if redirected is False else None
    whole = redirected is False and st["direct"] == digest and version is not None and bool(items) \
        and type(catalog.get("count")) is int and catalog["count"] == len(items) == len(index)
    peak = st["kev"]["peak"] if st["kev"] else 0
    latest = version_of(st["kev"]["version"]) if st["kev"] else None
    if not whole or len(items) < SHRINK * peak or (latest is not None and version_of(version) < latest):
        return Copy(version, index, False)
    st["kev"] = {"version": version, "peak": max(peak, len(items)), "at": now}
    return Copy(version, index, True)


def bare_ids(entry) -> set[str] | None:
    """The thread's ids as sources are looked up by them (CVE upper case, GHSA as the
    API writes it), from its published advisory and the ledger's identity set; None
    when any id has another shape, which no reader here can look up."""
    adv = entry.advisory
    out = set()
    for i in [adv.get("id"), *(adv.get("aliases") or ()), *entry.aliases]:
        m = THREAD_ID.fullmatch(i) if isinstance(i, str) else None
        if m is None:
            return None
        base = m.group(1)
        out.add(base.upper() if base[:3].upper() == "CVE" else "GHSA" + base[4:].lower())
    return out


def released(entry) -> set[str]:
    """The ids the thread released (``Entry.split``; z360, yd1y), as lookups write them,
    never its first id: they are another thread's now, or will be. Its published
    advisory still lists them, so ``support`` leaves one out only while no source ties
    it to the first id: one that id's response comes to name is read by every member's
    check, and counts here again."""
    out = {lookup_id(i) for i in (getattr(entry, "split", None) or {}).get("released", ())}
    return out - {None, lookup_id(entry.advisory.get("id"))}


def floor(entry, rs, scope=None) -> str:
    """The level the recompute never goes below: what readings of prose alone gave
    the thread, as the ledger recorded it when the thread was planned (``Entry.floor``).
    A reading never justifies a lowering. An entry written before the ledger kept it
    cannot say what its level rested on, so it is taken to rest on a reading as far as
    a reading can reach: its own level, or ``reading_cap`` when that is lower.

    Held to what the thread's product can carry today (``scope``, the entry it is judged
    under; ``Ruleset.ceiling``, ai-tools-alerts#aqcf): no reading of prose posts a
    catalog product above notice, so a floor recorded, or taken, before the scope file
    classed it so holds it there no longer."""
    low = entry.floor if entry.floor in _LEVELS else min(entry.level, rs.reading_cap, key=rs.rank)
    cap = rs.ceiling(scope.name) if scope is not None else None
    return low if cap is None else min(low, cap, key=rs.rank)


def lookup_id(i) -> str | None:
    """A thread's id as a source is looked up by it (CVE upper case, ``GHSA-`` then
    lower case, a thread key's slug dropped), or None for another shape."""
    m = THREAD_ID.fullmatch(i) if isinstance(i, str) else None
    if m is None:
        return None
    base = m.group(1)
    return base.upper() if base[:3].upper() == "CVE" else "GHSA" + base[4:].lower()


def publishable(i, known: bool = False) -> bool:
    """The one rule on the id of a root the poster signs (xm9j): the poster never
    publishes an id that its own recompute and the member's check cannot both read.

    A new id must be read by ``lookup_id``, by this release's ``verify.norm_id`` and by
    ``verify.released_id``, the check of the releases members already run, all three as
    the same id. ``known``: the id of a thread already on the feed, which a copy and a
    catalog root state again and no rule can change; it must be read by the first two.
    A synthetic check id passes: such a thread is a test, takes no update, and the
    member's check leaves it out by design (``schema.is_synthetic``). Only the bare
    reserved id is one: under a slug it would post as a real alert no member's check
    reads, so it does not pass.

    ``main.Run._item`` applies it to every root and copy it journals, ``Run.deliver``
    again before one is sent, and ``compose.catalog_post`` to every catalog root; ``tests/poster/test_thread_ids.py``
    holds the rule to its parts."""
    base = lookup_id(i)
    if base is None:
        return False
    if schema.is_synthetic(i):
        return True
    return verify.norm_id(i) == base and (known or verify.released_id(i) == base)


def unread(entry) -> list:
    """The thread's ids that ``bare_ids`` cannot read (its published ones and the ledger's
    identity set), in order: why ``judged`` leaves the thread out, for the run's log."""
    adv = entry.advisory
    return [i for i in dict.fromkeys([adv.get("id"), *(adv.get("aliases") or ()), *entry.aliases])
            if lookup_id(i) is None]


def judged(entry) -> bool:
    """Whether the thread has a source a lowering could rest on: the ledger marks it
    exploited (KEV), or one of its ids is looked up in an advisory database."""
    return entry.exploited is True or any(sources.advisory_id(i) for i in bare_ids(entry) or ())


def published_aliases(entry) -> list:
    """The thread's published aliases as lookups write them, in order: what a member's
    check sees of it."""
    return [x for x in (lookup_id(a) for a in entry.advisory.get("aliases") or ()) if x is not None]


def unpublished(entry, more=()) -> list:
    """92pz: the advisory ids the thread holds and has not published (learned by a run
    that posted nothing, 8ke5), and those of ``more`` (a candidate's ids), as lookups
    write them. The thread's next post lists them, and a member's check reads them from
    then on, so a level rated on the published aliases is not the level that post shows.
    A vendor's entry beside a CVE first id therefore raises nothing while there is one
    (``judge``, ``raised``, ``Run._tied``). It still confirms the level already published:
    the published block is what a member reads until a post changes it."""
    first, seen = lookup_id(entry.advisory.get("id")), published_aliases(entry)
    out = []
    for x in map(lookup_id, [*(getattr(entry, "aliases", None) or ()), *more]):
        if x is not None and x != first and x not in seen and x not in out and sources.advisory_id(x) is not None:
            out.append(x)
    return out


def support(entry, scope, copy: Copy | None, rs, read=None, counted: list | None = None,
            skip=frozenset(), marks: set | None = None) -> tuple[str, bool, set, set, bool]:
    """(found, known, listed, gone, stop): the level the thread's sources state for its
    product by their fields (``ruleset.NONE`` when none does); whether every source
    was read whole; the CVEs the copy lists as this product, and those it does not
    list; whether a read gives ``found`` through a stop_using row.

    The ids that count are the ones a member's check reads (``sources.chosen``,
    ``verify._Run.thread``), so no level is published that it could not confirm: the
    first id; beside a CVE first id, the first three advisory ids among the published
    aliases, each only when its own response may lower and names that CVE, and (as
    ny5g) the thread's other CVEs; beside a GHSA first id whose response may lower,
    the first three ids that response names, CVEs among them, carried by the thread
    or not. That is how an OSV entry is reached. ``read``: advisory id ->
    ``sources.Read`` or None (None: every advisory id is unread).

    Not known: an id of another shape; with a CVE among the ids that count, no
    complete KEV copy; a CVE the catalog lists under a name that is not this product
    (a rename is not a removal) or that is not a reading; an advisory id that was not
    read; any id of the thread a member's check does not read or the source does not
    tie (it is not counted either: neither a listing nor an absence of it says
    anything about this thread); a response whose class for this product cannot
    lower (3qyq: its support, a notice at most, is not counted); a first response
    that names more ids than a member reads.

    ``marks``, when given, receives ``"vendor"`` when a reading counted is a vendor's
    repository entry tied to a CVE first id (92pz). It is support: it raises and holds a
    level. ``judge`` starts no wait for a lower level or a withdrawal on a thread that
    has one, as a member's check confirms no lowering by one.

    ``counted``, when given, receives each reading counted, as ``(source, fields)``:
    an advisory response that was read, is tied and may lower, whatever it supports
    (a withdrawal too), and each KEV entry read as this product's. They are what a
    level change of this run rests on (hh5s: its claim).

    An id the thread released (``released``) that no source ties to its first id is
    left out: it is another thread's, and a member's check of this one does not count
    it. ``skip``: more ids to leave out (yd1y, ``lead``: what the thread's sources state
    without the members no source ties to its first id).

    ``scope.name`` may be a former name (aabw): "this product" is then each scope
    product the name stands for (``Ruleset.stands_for``). A response counts only when
    its support for every one of them it names may lower, and the highest of them is
    what it supports. And the thread is known only when some counted reading names one
    of them: the name was a wider entry once ("MCP servers and clients" matched any
    MCP server), so a thread under it may be about a product that is none of those,
    and sources that never name them say nothing about it (``verify.judge`` answers
    ``unknown`` then). A withdrawn advisory still names its package."""
    ids = bare_ids(entry)
    names = sorted(rs.stands_for(scope.name))
    named = names == [scope.name]  # a current name is its own product: silence about it is evidence
    counted = [] if counted is None else counted
    read = read or (lambda i: None)
    found, listed, gone, stop = ruleset.NONE, set(), set(), False
    if ids is None:
        return found, False, listed, gone, stop
    first = lookup_id(entry.advisory.get("id"))
    aliases = published_aliases(entry)
    picked, known = sources.chosen(first, aliases, read)
    first_kev = ruleset.source_of(first) == "kev"
    left = {i for i in released(entry) if not sources.tied(first, i, read, aliases)} | set(skip)
    for i in sorted((ids | set(picked)) - left):
        if ruleset.source_of(i) != "kev":
            # tied first: an id a member's check does not read is not asked for either
            r = read(i) if sources.tied(first, i, read, aliases) else None
            if r is None:
                known = False
                continue
            owns = [r.support[n] for n in names if n in r.support]
            if not (all(own[1] for own in owns) if owns else r.lowers):
                known = False  # a source its subject's attacker can write justifies no lowering
            else:
                counted.append((r.source, r.fields))
                named = named or bool(owns)
                if first_kev and r.vendor is not None and marks is not None:
                    marks.add("vendor")
                for own in owns:
                    if own[0] != ruleset.NONE:
                        if rs.rank(own[0]) > rs.rank(found):
                            found, stop = own[0], False
                        stop = stop or (own[0] == found and own[2])
            continue
        if not first_kev and i not in picked:
            known = False  # a CVE the first id's response does not name, or names past what a member reads
            continue
        if copy is None or not copy.complete:
            known = False
        item = copy.index.get(i) if copy is not None else None
        if item is None:
            gone.add(i)  # a contradiction when the copy is complete, nothing otherwise
            continue
        try:
            vendor, product = item.get("vendorProject"), item.get("product")
            fields = {"cve_id": i, "name": f"{vendor.strip()} {product.strip()}"}
            got = next((s for n, s in rs.read("kev", fields).items() if n in names), None)  # the catalog names one
        except (ruleset.RulesetError, AttributeError):
            got = None
        if got is None or got.level == ruleset.NONE:
            known = False
        else:
            counted.append(("kev", fields))
            named = True
            if rs.rank(got.level) > rs.rank(found):
                found, stop = got.level, False
            listed.add(i)
    return found, known and named, listed, gone, stop


def held(entry, scope, found: str, rs, stop: bool = False, infer: bool = True) -> str:
    """``found`` as the thread can carry it (9kgk, ``Ruleset.action_level``): with its
    published actions and the fix its root stated, the one every reader keeps (tyje). A
    KEV listing of a thread with no such fix supports high, not critical. ``stop``: a
    read of this run gives ``found`` through a stop_using row (3qyq), so a published
    stop_using completes it again after the advisory was withdrawn and came back.
    ``infer``: some source was not read whole, so a thread standing at ``found`` by a
    published stop_using is taken to stand there by a reading that said so. With
    every source read (``infer`` false) only what this run read says so: an advisory
    that now states a patched version no longer completes the level by stop_using,
    as a member's check of the same response finds."""
    acts = [(a.get("verb"), a.get("target"), a.get("value")) for a in entry.advisory.get("actions") or []
            if isinstance(a, dict)]
    stop = stop or (infer and found == entry.level and any(v == "stop_using" and t == scope.name for v, t, _ in acts))
    capped = rs.action_level(found, acts, scope.name, entry.fix_at_root, stop_using=stop or None)
    if not entry.root_known:  # an entry from before root_fixed, already replied to: raise-only
        return rs.highest(capped, min(found, entry.level, key=rs.rank))
    return capped


def _rises(entry, found: str, rs) -> bool:
    """Whether ``found`` raises the thread: above its level and, for a thread that has
    ended (65xv), above the level it ended at."""
    ended = getattr(entry, "ended", None)
    return rs.rank(found) > rs.rank(entry.level) and (ended is None or rs.rank(found) > rs.rank(ended))


def _stated(counted) -> list:
    """For each advisory reading counted, whether it states the withdrawal."""
    return [fields.get("withdrawn_at" if source == "ghsa" else "withdrawn") is not None
            for source, fields in counted if source != "kev"]


def withdrawal(counted) -> bool:
    """Whether the advisory readings counted (``support``'s ``counted``) state the
    withdrawal: at least one, and every one of them (kk2q). A KEV entry is no advisory
    reading; one that lists the thread supports it, which ``judge`` asks separately."""
    said = _stated(counted)
    return bool(said) and all(said)


def leaving(entry, found: str, known: bool, counted, rs, scope=None) -> str | None:
    """The level a withdrawn thread (``Entry.gone``) returns to on this read, or
    None while it stays withdrawn (kk2q). Its level reads as ``none``, so each way out
    is a raise and needs no wait: a read supports a level (``found``, as ``held`` gave
    it); its prose floor is above notice (a candidate taught it since); or every source
    was read whole (``known``), none supports the product and no reading counted states
    the withdrawal, which returns it to notice. While any reading counted still states
    it the thread stays, though another reading no longer does: the state is entered
    when all state it and left on this path when none does. An unknown read changes
    nothing."""
    low = floor(entry, rs, scope)
    if found != ruleset.NONE or rs.rank(low) > rs.rank("notice"):
        level = rs.highest(found, low, "notice")
    else:
        level = "notice" if known and not any(_stated(counted)) else None
    # aqcf: on a reader the withdrawal is an offer; a reply below the widest level would
    # replace it and show that level while it waits. Stay withdrawn: unconfirmed, the
    # withdrawal reads as notice there, and a member whose check reads more shows it.
    return None if level is not None and below_widest(entry, level) else level


def raised(entry, scope, copy: Copy | None, rs, read=None) -> str | None:
    """The level ``judge`` would raise the thread to on this read, or None. It reads
    only: the thread's wait is ``judge``'s to keep (jsje: asked of a thread with work
    in flight, which is not judged). Of a withdrawn thread (kk2q) it answers for a
    level a read supports and for the floor, not for the return to notice, which rests
    on ``judge``'s own account of what was read whole."""
    marks: set = set()
    found, known, _, _, stop = support(entry, scope, copy, rs, read, marks=marks)
    found = held(entry, scope, found, rs, stop, infer=not known and "vendor" not in marks)
    if "vendor" in marks and unpublished(entry):
        return None  # 92pz: the raise would list ids this rating did not read (``unpublished``)
    if entry.gone:
        return leaving(entry, found, False, (), rs, scope)
    return found if _rises(entry, found, rs) else None


def judge(entry, scope, copy: Copy | None, rs, st: dict, now: int, read=None, info: dict | None = None):
    """("raise", level), ("due", level or ``wire.WITHDRAWN``) or None for one thread; keeps its wait in
    ``st["dwell"]``. A raise rests on a source's fields alone and needs no complete
    read: an unread source can only add. ``info``, when given, receives ``known``
    (every source read whole this run) and ``listed``.

    The two rules about a CVE's absence from KEV (it must have been seen listed by a
    complete copy; the wait must end on a later catalog) govern a thread the ledger
    marks exploited, and one a copy, complete or not, has ever listed for this product
    (``info["readings"]``: the readings counted, ``support``'s ``counted``.)
    (``st["exploited"]``: per thread the CVEs listed, recorded here whether or not a
    level changes; ``Run.recompute`` then marks the ledger). Such a thread is not
    known without a complete copy, while a CVE once listed is no longer among the ids
    judged (an advisory that stopped naming it says nothing about KEV), and when no
    CVE of it is judged at all. A thread KEV never listed does not rest on it: that
    absence is not what lowers it (3qyq).

    kk2q: ("due", "withdrawn") when what is held is the withdrawal (module docstring):
    a state below every level, so a thread at notice waits for it too, under the same
    rules. A wait for a level and a wait for the state are two waits: when one becomes
    the other it starts over. A thread the ledger marks withdrawn is never due; it
    is raised or stays (``leaving``)."""
    counted: list = []
    marks: set = set()
    found, known, listed, gone, stop = support(entry, scope, copy, rs, read, counted, marks=marks)
    root, dwell = entry.root_event_id, st["dwell"]
    ever = set(st["exploited"].get(root, ()))
    if listed - ever:
        ever |= listed
        st["exploited"][root] = sorted(ever)
    kev = entry.exploited is True or bool(ever)
    if kev and (copy is None or not copy.complete or ever - (listed | gone) or not (listed | gone)):
        known = False
    if info is not None:
        info.update(known=known, listed=listed, readings=counted)
    off = found == ruleset.NONE and not listed and withdrawal(counted)  # before ``held``: what the sources state
    # 92pz: a vendor's entry that was read says itself whether stop_using completes the
    # level. Nothing is inferred from the published action beside it, though another id
    # went unread: a member's check of the same entry infers nothing either.
    found = held(entry, scope, found, rs, stop, infer=not known and "vendor" not in marks)
    if info is not None and "vendor" in marks and rs.rank(found) < rs.rank(entry.level):
        # 92pz: no wait lowers this thread (below), so what its readings no longer support
        # as the thread can carry it must not be renewed either: it steps down unconfirmed.
        info["readings"] = []
    wait = "vendor" in marks and bool(unpublished(entry))  # 92pz: no raise would show what was rated
    if entry.gone:
        dwell.pop(root, None)
        level = None if wait else leaving(entry, found, known, counted, rs, scope)
        return ("raise", level) if level is not None else None
    if _rises(entry, found, rs):
        dwell.pop(root, None)
        return None if wait else ("raise", found)
    seen = set(st["listed"].get(root, ()))
    if known and listed - seen:
        st["listed"][root] = sorted(seen | listed)
    level = rs.highest(found, floor(entry, rs, scope), "notice")
    if off and found == ruleset.NONE and level == "notice":
        level = wire.WITHDRAWN  # below notice: the floor is notice and nothing holds the thread up
    elif rs.rank(level) >= rs.rank(entry.level):
        # What the copy lists holds the level, complete or not: evidence for the level needs
        # no completeness, and it ends a wait for a lower one.
        dwell.pop(root, None)
        return None
    if below_widest(entry):
        dwell.pop(root, None)  # aqcf: a second lowering would show the widest level on readers
        return None
    if not known or (kev and gone - seen) or "vendor" in marks:
        # Unknown, or gone from the catalog without this state ever having seen it there
        # (absence proves nothing yet): nothing moves. A wait already running keeps its
        # time and takes none for the stretch up to the next complete read.
        # 92pz: nor on a thread whose reading counted is a vendor's entry tied to a CVE
        # first id. It is support only: a member's check confirms no lowering by one.
        pause(st, root)
        return None
    version = copy.version if copy is not None and copy.complete else None
    rec = dwell.get(root)
    if rec is None or rec["level"] != level or (kev and rec["version"] is None):
        dwell[root] = {"level": level, "version": version, "last": now, "held": 0}
        return None
    if rec["last"] is not None and 0 <= now - rec["last"] <= MAX_GAP:
        rec["held"] += now - rec["last"]  # from one complete read to the next, nothing unknown between
    rec["last"] = now
    if rec["held"] >= DWELL and (not kev or version_of(version) > version_of(rec["version"])):
        return "due", level  # a later catalog than the one the wait began with still says so
    return None


def below_widest(entry, level=None) -> bool:
    """Whether a lowering of the thread to ``level`` (default: any) now would replace one
    a reader may have applied, with nothing a member's check can settle: its root carries
    no claim (so ``verify.claimed`` is false and the lowering waits for its 72 hours, or
    for good where the check reads more) and the thread already stands below the highest
    level it stated (``Entry.widest``; unknown on a thread lowered before the ledger kept
    it, taken as critical). A reader shows a thread at its widest level while a lowering
    waits, and a newer one replaces the one it had applied (``pull.standing``), so this
    one would bring that higher level back for its wait. Such a thread stays where it is
    (ai-tools-alerts#aqcf: the OpenSSH thread, critical lowered to high; #1qdg). A raise
    to the widest level clears it on the reader, and here."""
    if entry.claim is not None or entry.lowered is not True:
        return False
    widest = entry.widest if entry.widest in _LEVELS else "critical"
    current = "notice" if entry.gone else entry.level
    return _LEVELS.index(current) < _LEVELS.index(widest) and (level is None or level != widest)


def loose(entry, read=None, turn: int = 0) -> tuple[list, set]:
    """(members, cves) of the thread that no source ties to its first id (yd1y):
    the advisory ids a member's check does not count (``sources.tied``), sorted, which
    are the other advisories of a fix group (faxq) and those that joined by the fix
    (btqg); and, beside an advisory first id, the CVEs its response does not name,
    which are theirs. Either keeps ``support`` unknown for as long as the thread has
    it. Not the ids the thread has released. ``turn``: the members start one further
    on with each turn, so a read share that ends before the last of them reaches
    every one in as many turns as there are members."""
    ids = bare_ids(entry)
    first = lookup_id(entry.advisory.get("id"))
    if ids is None or first is None:
        return [], set()
    read = read or (lambda i: None)
    aliases = published_aliases(entry)
    ids = ids - released(entry)
    picked = sources.chosen(first, aliases, read)[0]
    # 92pz: only an id a member's check reads is asked whether its entry names the first id
    # (no request is made here for any other, so the turn below still reaches every member).
    members = [i for i in sorted(ids) if ruleset.source_of(i) != "kev" and i != first
               and not sources.tied(first, i, read, aliases)
               and not (i in picked and sources.names_first(first, i, read))]
    cves = {i for i in ids if ruleset.source_of(i) == "kev" and i not in picked} \
        if ruleset.source_of(first) != "kev" else set()
    k = turn % len(members) if members else 0
    return members[k:] + members[:k], cves


def lead(entry, scope, copy: Copy | None, rs, st: dict, read=None, turn: int = 0) -> tuple[str, list, set] | None:
    """(level, members, cves): what the sources of the thread's first id state by their
    fields, every one read whole this run, for a thread that has ``members`` no source
    ties to that id (``loose``); None when it has none or a source was not read whole
    (yd1y). ``level`` is as the thread can carry it (``held``), ``ruleset.NONE`` when
    they state nothing, and takes no account of the prose floor: a member's check reads
    fields. Known is ``support``'s without the loose ids, under ``judge``'s rules about
    a CVE's absence from KEV. It keeps no wait. One thing it records, as ``judge``
    does for a thread it knows: the CVEs a complete copy lists for the first id
    (``st["listed"]``), since ``judge`` never knows a thread that has loose members and
    a later absence proves nothing unless the listing was seen. None for a withdrawn
    thread and for one that has ended (65xv: it runs down by its age)."""
    if entry.gone or getattr(entry, "ended", None) is not None:  # aqtf: the standing reply is the withdrawal
        return None
    members, cves = loose(entry, read, turn)
    if not members:
        return None
    found, known, listed, gone, stop = support(entry, scope, copy, rs, read, skip={*members, *cves})
    root = entry.root_event_id
    ever = set(st["exploited"].get(root, ())) | listed
    kev = entry.exploited is True or bool(ever)
    if kev and (copy is None or not copy.complete or ever - (listed | gone) or not (listed | gone)):
        known = False
    seen = set(st["listed"].get(root, ()))
    if known and listed - seen:
        seen |= listed
        st["listed"][root] = sorted(seen)
    if not known or (kev and gone - seen):
        return None
    return held(entry, scope, found, rs, stop, infer=False), members, cves


def outlived(entry, scope, copy: Copy | None, rs, st: dict, read=None, turn: int = 0, member=None) -> tuple[list, set]:
    """([(member, level)], cves): the members that leave a thread whose first id supports
    less than they do (yd1y), each with the level its own advisory response supports
    for the thread's product, as this thread could carry it (``held``); and the CVEs
    that may be theirs.

    Empty unless the first id's sources were read whole (``lead``). A member leaves when
    its own response was read, may lower (``Support.lowers``, as a counted reading) and
    supports more than those sources state. Its alert rests on a first id that does not
    carry it: lost when the first id is withdrawn or lowers, and never as loud as its
    own source when it comes to say more than the first id does. A member whose response
    was not read, or is one its subject's attacker can write, stays. So does one that
    supports no more than the first id (a withdrawn one too): it loses nothing by
    staying, and what else its own sources may support (a KEV listing of a CVE it
    names) is not asked here. Nor does an id the thread keeps (``Entry.split``'s
    ``kept``): its own page assigns an id of the thread's, so it is no other advisory
    but an id of this one that the source does not tie. While any member stays the
    thread stays unknown, as before. ``turn``: ``loose``'s, so no member is unread for
    good. ``member`` (m50q): the read of a member's own advisory, as the first id of the
    root it would get (its vendor's repository entry where the database has none);
    ``read`` when not given."""
    top = lead(entry, scope, copy, rs, st, read, turn)
    if top is None or read is None:
        return [], set()
    level, members, cves = top
    names = sorted(rs.stands_for(scope.name))
    kept = {lookup_id(i) for i in (getattr(entry, "split", None) or {}).get("kept", ())}
    out = []
    for i in members:
        r = (member or read)(i) if i not in kept else None
        if r is None:
            continue
        owns = [r.support[n] for n in names if n in r.support]
        if all(own[1] for own in owns) if owns else r.lowers:
            best = max((own[0] for own in owns), key=rs.rank, default=ruleset.NONE)
            stop = any(own[0] == best and own[2] for own in owns)
            mine = held(entry, scope, best, rs, stop, infer=False)
            if rs.rank(mine) > rs.rank(level):
                out.append((i, mine))
    return (out, cves) if out else ([], set())


def note(st: dict, root: str, now: int) -> None:
    """A lowering of this thread was recorded: the breaker counts it for ``TRIP_WINDOW``.
    Once a thread: a replay of the journal after a failed ledger write comes here again
    for the same lowering, and a thread is lowered at most once in seven days."""
    if not any(r == root and 0 <= now - t < TRIP_WINDOW for t, r in st["recent"]):
        st["recent"].append([now, root])


def pause(st: dict, root: str) -> None:
    """The thread was not judged this run: its wait keeps what it holds and takes
    nothing for the stretch up to the next complete read."""
    if root in st["dwell"]:
        st["dwell"][root]["last"] = None


def quiet(entry, now: int) -> bool:
    """No level change on the thread in the last seven days: it may be lowered."""
    return not any(now - t < QUIET for t in entry.changed or ())


def select(due: list, open_count: int, st: dict, now: int) -> list:
    """The circuit breaker over ``due``, [(entry, level)]; what it returns is lowered
    now. The count is of the threads due plus those lowered in the last ``TRIP_WINDOW``
    (``st["recent"]``: ``note`` adds a thread when its lowering is recorded, never for
    one that did not send), so a source that sheds its entries a few an hour
    trips it as one that sheds them at once does. More than ``TRIP_MIN`` and more than
    ``TRIP_SHARE`` of the ``open_count`` threads judged: none is lowered and
    ``st["tripped"]`` says since when, for the digest; once that has lasted
    ``RELEASE_AFTER``, ``RELEASE`` a run go through, oldest thread first. Otherwise all
    of them."""
    st["recent"] = [x for x in st["recent"] if 0 <= now - x[0] < TRIP_WINDOW][-1000:]
    count = len(due) + len(st["recent"])
    if not due or count <= TRIP_MIN or count <= TRIP_SHARE * open_count:
        st["tripped"] = None
        out = due
    else:
        since = st["tripped"]["since"] if st["tripped"] else now
        st["tripped"] = {"since": since, "due": len(due)}
        out = [] if now - since < RELEASE_AFTER else \
            sorted(due, key=lambda d: (d[0].posted_at, d[0].root_event_id))[:RELEASE]
    return out
