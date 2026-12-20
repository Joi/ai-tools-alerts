"""Read the mirror's catalog (ai-tools-alerts#8nb4; the producer is ai-tools-alerts#q03f).

``catalog.json`` holds the roots of the catalog channel: one root per advisory and
product, carrying the whole block; a changed advisory is a new root. This module
fetches the file, decides which events to believe, keeps them, and gives the current
entries. The CLI matches them against the inventory and tells the member; an entry
never interrupts, is never notified and is never planned for auto-apply.

What is trusted. An event counts only when its BIP-340 signature verifies, its key is
a poster in the effective manifest (which the trust root signs), and it is a kind 9
root with exactly one ``h`` tag naming the catalog channel id of the packaged
``spec/catalog-channel.json``: never an alert channel. The mirror can therefore write
or alter no entry. The manifest, the channel id, the trust root and the manifest's
``retracted`` list are applied on every read of the store (``current``), not only when
a fetch succeeds: a key the manifest drops loses its entries at once.

What is not. No signed checkpoint lists catalog events (released readers refuse a
checkpoint that names an event outside the two alert files), so the mirror can
withhold an entry or serve an older file and nothing here detects it. Two things bound
that. Accepted events are stored and each fetch is merged into them: within what the
store retains, an entry this machine has held is never replaced by an older one nor
lost because the mirror stopped serving it, and nothing dated at or before the newest
entry the caps ever evicted is admitted (``floor``). And an entry cannot interrupt, so
a withheld one leaves the member where a reader with no catalog is. A catalog
checkpoint is a later slice.

A key the manifest drops is a rollback boundary: its entries do not count, their dates
included, so where the mirror still serves an older root of the same advisory by a key
that remains, that root is admitted again and shows. A removed key's word on what is
newest is not kept. The eviction floor is the one exception: it is a date and carries
no signer, so nothing dated at or before it returns, whoever signed it.

The manifest is read from the state directory at the moment of use, after the GET and
at every ``current``, never from the caller's ``State`` alone: a pull another process
finished meanwhile (a revocation, a retraction) governs. The alert events are the
caller's own: an alert thread governs a catalog entry in the command that also reports
that thread, so no command drops an advisory from both lists.

An alert thread governs (``current``): the service's word on an advisory it alerts
about is the thread, a curator's correction or retraction included.

Nothing here can delay or fail an alert. ``fetch`` is called by the CLI after the
alert pull and after any interrupt was sent, never by ``pull.fetch``; it takes its own
lock (``.catalog.lock``, never waited for) and never the state lock; the GET is cut
off after ``TIMEOUT`` seconds of wall clock and verification after ``VERIFY_BUDGET``;
it never raises, and on any failure the stored catalog stays as it is. The store is
``catalog.json`` in the state directory, one record per trust root, which released
readers ignore. A missing or damaged store is an empty catalog: it holds no manifest
floor and no record of an interrupt, so the next fetch brings back what it held.
"""

from __future__ import annotations

import contextlib
import copy
import fcntl
import hashlib
import json
import os
import stat
import threading
import time
from collections import Counter
from dataclasses import dataclass, replace
from urllib.parse import urlsplit
from urllib.request import url2pathname

from . import check, manifest, nostr, pull, schema
from .schema import Advisory
from .state import EVENT_KEYS, MAX_STATE_BYTES, State, write_json

__all__ = ["SPEC", "FILE", "TIMEOUT", "VERIFY_BUDGET", "MAX_ENTRIES", "MAX_BYTES", "SpecError", "Entry",
           "channel_id", "fetch", "current", "unseen", "mark_told"]

SPEC = "catalog-channel.json"
FILE = "catalog.json"  # the mirror's file, and the store's in the state directory
LOCK = ".catalog.lock"
TIMEOUT = 10  # seconds of wall clock for the one GET
VERIFY_BUDGET = 5  # seconds of signature checks a fetch may spend; the rest waits for the next
MAX_ENTRIES = 4000  # twice what the mirror serves
MAX_BYTES = 16 << 20  # the whole store, as written (below ``MAX_STATE_BYTES``, which ``_load`` reads)
MAX_REFUSED = 8000  # digests of served events whose signature failed, so they are not verified again
VERSION = 1
_clock = time.monotonic


class SpecError(ValueError):
    """spec/catalog-channel.json is there and names no usable catalog channel."""


@dataclass(frozen=True)
class Entry:
    """A current catalog entry: its root's id and date, and its advisory, with
    ``posted_by`` the manifest role of the key that signed it."""
    event_id: str
    created_at: int
    adv: Advisory


def channel_id() -> str | None:
    """The catalog channel id of the packaged spec file; None when there is no file
    (no catalog). SpecError when the file is not exactly ``{"catalog": <lowercase
    uuid>}``, or names an alert channel."""
    try:
        fd = os.open(schema.SPEC_DIR / SPEC, os.O_RDONLY | os.O_NONBLOCK)  # a FIFO there never holds a command
    except FileNotFoundError:
        return None
    except OSError:
        raise SpecError(f"spec/{SPEC} is unreadable") from None
    try:
        with os.fdopen(fd, "rb") as f:
            data = f.read(4097) if stat.S_ISREG(os.fstat(f.fileno()).st_mode) else b""
        obj = json.loads(data.decode("utf-8"), object_pairs_hook=schema._no_duplicates,
                         parse_constant=schema._reject_constant) if 0 < len(data) <= 4096 else None
        alert = pull.channel_ids()
    except (OSError, ValueError, RecursionError):
        raise SpecError(f"spec/{SPEC} is unreadable") from None
    cid = obj.get("catalog") if isinstance(obj, dict) and set(obj) == {"catalog"} else None
    if not isinstance(cid, str) or not pull._UUID.fullmatch(cid) or cid in alert:
        raise SpecError(f"spec/{SPEC} does not name a catalog channel")
    return cid


def _adv(ev: dict) -> Advisory | None:
    """The event's block, when it validates and names exactly one product (a catalog
    key is one advisory for one product)."""
    adv = schema.parse_post(ev["content"])
    return adv if adv is not None and len(adv.products) == 1 else None


def _key(adv: Advisory) -> tuple:
    p = adv.products[0]
    return p.ecosystem, p.name.casefold(), adv.id.casefold()


def _order(ev: dict) -> tuple:
    return ev["created_at"], ev["id"]


def _shaped(ev, exact: bool = True) -> bool:
    """An event with the seven signed fields, each of its type; ``exact``: and no other
    (a stored one). A served event may carry more: they are never stored."""
    return (isinstance(ev, dict) and (set(ev) == set(EVENT_KEYS) if exact else set(ev) >= set(EVENT_KEYS))
            and all(isinstance(ev[k], str) for k in ("id", "pubkey", "content", "sig"))
            and type(ev["created_at"]) is int and type(ev["kind"]) is int
            and isinstance(ev["tags"], list) and all(isinstance(t, list) for t in ev["tags"]))


def _load(state: State) -> dict:
    """The store's roots map; {} for a missing, oversized or malformed file."""
    try:
        fd = os.open(state.dir / FILE, os.O_RDONLY | os.O_NONBLOCK)  # a FIFO there never holds a command
        with os.fdopen(fd, "rb") as f:
            data = f.read(MAX_STATE_BYTES + 1) if stat.S_ISREG(os.fstat(f.fileno()).st_mode) else b""
        doc = json.loads(data.decode("utf-8")) if 0 < len(data) <= MAX_STATE_BYTES else None
    except (OSError, ValueError, RecursionError):
        return {}
    roots = doc.get("roots") if isinstance(doc, dict) and doc.get("v") == VERSION else None
    return roots if isinstance(roots, dict) else {}


def _strs(x) -> set:
    return {i for i in x if isinstance(i, str)} if isinstance(x, list) else set()


def _record(roots: dict, root: str) -> tuple[list, int, set, set]:
    """(the well-formed events, the floor, the ids told, the digests refused) of
    ``root``'s record."""
    rec = roots.get(root)
    rec = rec if isinstance(rec, dict) else {}
    evs, floor = rec.get("events"), rec.get("floor")
    return ([ev for ev in evs if _shaped(ev)] if isinstance(evs, list) else [],
            floor if type(floor) is int else -1, _strs(rec.get("told")), _strs(rec.get("refused")))


def _digest(ev: dict) -> str:
    seven = [ev[k] for k in EVENT_KEYS]
    return hashlib.sha256(json.dumps(seven, ensure_ascii=False).encode("utf-8", "replace")).hexdigest()


def _size(doc: dict) -> int:
    return len(json.dumps(doc, ensure_ascii=False, sort_keys=True).encode("utf-8"))


def _newest(events, m, cid: str) -> list:
    """(event, advisory) for the newest root of each key, newest first, among the
    events a poster of ``m`` signed as roots of channel ``cid``."""
    best: dict = {}
    for ev in events:
        if (manifest.role_of(m, ev["pubkey"]) is None or not pull._bound(ev, (cid,))
                or not pull._is_root(ev)):
            continue
        adv = _adv(ev)
        if adv is None:
            continue
        k = _key(adv)
        if k not in best or _order(ev) > _order(best[k][0]):
            best[k] = (ev, adv)
    return sorted(best.values(), key=lambda x: _order(x[0]), reverse=True)


@contextlib.contextmanager
def _locked(state: State):
    """The catalog's own lock, never waited for: yields False when another process
    holds it. Never the state lock, which pulls and notifications share."""
    state.dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(state.dir / LOCK, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            yield False
        else:
            yield True
    finally:
        os.close(fd)


def _get(get, url: str) -> bytes:
    """``get(url)`` within TIMEOUT seconds of wall clock: a body that trickles is left
    behind in its daemon thread, and the command goes on."""
    box: dict = {}

    def work():
        try:
            box["data"] = get(url)
        except BaseException as e:  # noqa: BLE001 - carried to the caller's thread
            box["error"] = e
    t = threading.Thread(target=work, daemon=True)
    t.start()
    t.join(TIMEOUT)
    if t.is_alive():
        raise TimeoutError
    if "error" in box:
        raise box["error"]
    return box["data"]


def _manifest(state: State, root: str):
    return pull.effective_manifest(state) if state.manifest_root == root else None


def _fresh(state: State) -> State:
    """The state as the directory holds it now: another process may have pulled since
    the caller loaded its own."""
    return State.load(state.dir)


def fetch(base_url: str, state: State, get, root: str, now: float) -> dict:
    """Fetch the mirror's catalog.json and merge it into the store of ``root``.
    Returns ``{"result", "entries", "dropped"}``; ``result`` is ``off`` (no spec file),
    ``bad spec``, ``busy`` (another process holds the catalog lock), ``absent`` (no
    such file on the mirror), ``ok``, or what failed: a ``pull.PULL_ERRORS`` string,
    ``http <status>`` or ``error``. Never raises; on anything but ``ok`` the store is
    as it was.

    A fetched event is kept when it verifies, a poster of the effective manifest
    signed it, it is a root bound to the catalog channel alone, it is not dated more
    than ``pull.MAX_AHEAD_S`` ahead and its block names one product; each refusal is
    counted. An event no newer than the entry held for its key cannot become current
    and is passed over unverified, so a pull that brings nothing new verifies nothing.
    Every check but the signature is made first, at a cost too small to count; an event whose
    signature failed is remembered by digest while the mirror serves it, so a file of
    bad events cannot use up the budget on every fetch and keep a good one waiting."""
    out = {"result": "off", "entries": 0, "dropped": {}}
    try:
        try:
            cid = channel_id()
        except SpecError:
            return {**out, "result": "bad spec"}
        if cid is None:
            return out
        with _locked(state) as mine:
            if not mine:
                return {**out, "result": "busy"}
            return _merge(base_url, state, get, root, now, cid, out)
    except Exception:  # noqa: BLE001 - the catalog never costs a command anything
        return {**out, "result": "error"}


def _merge(base_url, state, get, root, now, cid, out) -> dict:
    m = _manifest(state, root)
    if m is None:
        return {**out, "result": "error"}
    stored, floor, told, refused = _record(_load(state), root)
    held = _newest(stored, m, cid)
    out["entries"] = len(held)
    url = (base_url if base_url.endswith("/") else base_url + "/") + FILE
    parts = urlsplit(url)
    if parts.scheme == "file" and not os.path.exists(url2pathname(parts.path)):
        return {**out, "result": "absent"}  # default_fetch calls this unreachable
    try:
        data = _get(get, url)
        if len(data) > pull.MAX_FETCH_BYTES:
            return {**out, "result": "too large"}
        fetched = pull._events_file(data, FILE)
    except ValueError:
        return {**out, "result": "bad event file"}
    except Exception as e:  # noqa: BLE001
        kind = pull._kind(e)
        return {**out, "result": "absent" if kind == "http 404" else kind}
    m = _manifest(_fresh(state), root)  # as it stands after the GET: a pull may have finished meanwhile
    if m is None:
        return {**out, "result": "error"}
    held = _newest(stored, m, cid)
    best = {_key(adv): _order(ev) for ev, adv in held}
    dropped: Counter = Counter()
    well = [ev for ev in fetched if _shaped(ev, exact=False)]
    dropped["malformed"] = len(fetched) - len(well)
    fresh, served, start = [], set(), _clock()
    for ev in sorted(well, key=_order, reverse=True):
        adv = _adv(ev)
        if adv is not None and best.get(_key(adv), (-1, "")) >= _order(ev):
            continue  # held already, or older than what is held for its key
        if ev["created_at"] <= floor:
            why = "evicted"
        elif ev["created_at"] > now + pull.MAX_AHEAD_S:
            why = "future-dated"
        elif manifest.role_of(m, ev["pubkey"]) is None:
            why = "unknown-poster"
        elif not pull._bound(ev, (cid,)):
            why = "not-catalog-post"
        elif not pull._is_root(ev):
            why = "not-a-root"
        elif adv is None:
            why = "no-block"
        elif (d := _digest(ev)) in refused:
            served.add(d)
            why = "bad-signature"
        elif _clock() - start >= VERIFY_BUDGET:
            why = "deferred"
        elif not nostr.verify_event(ev):
            served.add(d)
            why = "bad-signature"
        else:
            best[_key(adv)] = _order(ev)
            fresh.append({k: copy.deepcopy(ev[k]) for k in EVENT_KEYS})
            continue
        dropped[why] += 1
    every = [ev for ev, _ in _newest([ev for ev, _ in held] + fresh, m, cid)]
    events = every[:MAX_ENTRIES]
    others = {k: v for k, v in _load(state).items() if k != root}
    while True:
        cut = every[len(events):]
        rec = {"at": int(now), "floor": max([floor] + [ev["created_at"] for ev in cut]),
               "told": sorted(told & {ev["id"] for ev in events}), "refused": sorted(served)[:MAX_REFUSED],
               "events": events}
        doc = {"v": VERSION, "roots": {**others, root: rec}}
        # measured with every entry told, so ``mark_told`` can never pass the cap
        full = {"v": VERSION, "roots": {**others, root: {**rec, "told": sorted(ev["id"] for ev in events)}}}
        if _size(full) <= MAX_BYTES or not (others or events or served):
            break
        if others:
            others = {}  # another root's catalog goes first: it is refetched under that root
        elif served:
            served = set()
        else:
            events = events[:len(events) * 9 // 10]  # the oldest tenth goes, until it fits
    write_json(state.dir / FILE, doc)
    return {"result": "ok", "entries": len(events), "dropped": {k: v for k, v in dropped.items() if v}}


def _product(ecosystem: str, name: str) -> tuple:
    """A product as the matcher knows it: a package name and its tool's name are one."""
    return ecosystem, (check.scope_name(name, ecosystem) or name).casefold()


def _spoken(state: State, m) -> dict:
    """product -> every id an alert thread that named the product has named. A thread
    is an applied alert root this reader recognises (a manifest key's root, bound to an
    alert channel, with a block that validates) and the applied replies to it that the
    alert reader takes as changes: an orphan reply, or an event that only mentions
    another, speaks for nothing, and neither does a reply the alert reader takes as no
    change: a relay-bot's on a curator's thread (discussion) and a translation (a
    ``lang:`` reply). A reply never gives the thread an ``id``: no thread accepts one
    from a patch; its aliases and products count. Read from those events themselves, the root's block and every reply's,
    never from the thread's current state: a patch that drops an alias or a product
    releases nothing, and a retracted or expired thread still speaks."""
    channels = pull.channel_ids()
    applied = state.applied_for(state.manifest_root)
    mine = [ev for ev in state.events.values()
            if manifest.role_of(m, ev["pubkey"]) is not None and pull._bound(ev, channels)
            and (applied is None or ev["id"] in applied)]
    threads = {ev["id"]: (set(), set(), manifest.role_of(m, ev["pubkey"])) for ev in mine
               if pull._is_root(ev) and schema.parse_post(ev["content"]) is not None}  # root -> (ids, products, its role)
    for ev in mine:
        is_root = pull._is_root(ev)
        ref = ev["id"] if is_root else pull._thread_ref(ev)
        if ref not in threads:
            continue
        block = pull._patch(ev["content"]) or {}
        ids, products, root_role = threads[ref]
        if not is_root:
            if ((manifest.role_of(m, ev["pubkey"]) != "curator" and root_role == "curator")
                    or pull._first_line(ev["content"]).startswith("lang:")):
                continue
            block = {k: v for k, v in block.items() if k != "id"}
        aliases = block.get("aliases")
        ids.update(i.casefold() for i in (block.get("id"), *(aliases if isinstance(aliases, list) else ()))
                   if isinstance(i, str))
        named = block.get("products")
        products.update(_product(p["ecosystem"], p["name"]) for p in (named if isinstance(named, list) else ())
                        if isinstance(p, dict) and isinstance(p.get("ecosystem"), str) and isinstance(p.get("name"), str))
    out: dict = {}
    for ids, products, _ in threads.values():
        for p in products:
            out.setdefault(p, set()).update(ids)
    return out


def current(state: State, root: str) -> list[Entry]:
    """The catalog entries to match, newest first: the newest stored root of each key
    under the effective manifest and the installed catalog channel id. Entries for one
    product that share an id (the first id or an alias, case-folded), directly or
    through other entries, are one advisory: a notice that a later fix group lists
    under another first id keeps its own key on the producer's side. Of one advisory
    the newest entry shows, and none shows when any of its ids

    - is in the manifest's ``retracted`` list: retracting the newest entry does not
      bring an older one back;
    - was named by an alert thread that named its product (``_spoken``): the thread
      governs.

    [] when the state was pulled under another trust root, with no manifest, and with
    no spec file or a bad one. Never raises."""
    try:
        cid, m = channel_id(), _manifest(_fresh(state), root)
        if cid is None or m is None or state.manifest_root != root:
            return []
        retracted = {i.casefold() for i in m.retracted}
        spoken = _spoken(state, m)
        groups: list = []  # [product, ids, newest (event, advisory)], newest first
        for ev, adv in _newest(_record(_load(state), root)[0], m, cid):
            p = adv.products[0]
            prod, ids = _product(p.ecosystem, p.name), {i.casefold() for i in (adv.id, *adv.aliases)}
            linked = [g for g in groups if g[0] == prod and g[1] & ids]
            if not linked:
                groups.append([prod, ids, (ev, adv)])
                continue
            linked[0][1] |= ids
            for g in linked[1:]:  # this entry joins advisories that were apart
                linked[0][1] |= g[1]
                groups.remove(g)
        return [Entry(ev["id"], ev["created_at"],
                      replace(adv, posted_by=manifest.role_of(m, ev["pubkey"]), expires_at=None))
                for prod, ids, (ev, adv) in groups if not (ids & retracted or ids & spoken.get(prod, set()))]
    except Exception:  # noqa: BLE001 - a damaged store or spec shows no catalog; the alerts stand
        return []


def unseen(state: State, root: str, event_ids) -> list[str]:
    """Those of ``event_ids`` (stored catalog roots) not yet recorded as told
    (``mark_told``), sorted. Reads only. Never raises."""
    try:
        events, _, told, _ = _record(_load(state), root)
        return sorted((set(event_ids) & {ev["id"] for ev in events}) - told)
    except Exception:  # noqa: BLE001
        return []


def mark_told(state: State, root: str, event_ids) -> bool:
    """Record the stored catalog roots ``event_ids`` as told. False, and nothing
    written, when the lock is busy or the store cannot be written: they stay unseen.
    Never raises."""
    try:
        with _locked(state) as mine:
            if not mine:
                return False
            roots = _load(state)
            rec = roots.get(root)
            events, _, told, _ = _record(roots, root)
            new = (set(event_ids) & {ev["id"] for ev in events}) - told
            if new:
                doc = {"v": VERSION, "roots": {**roots, root: {**rec, "told": sorted(told | new)}}}
                if _size(doc) > MAX_BYTES:  # another root's record took the room: it goes, as in a merge
                    doc = {"v": VERSION, "roots": {root: doc["roots"][root]}}
                if _size(doc) > MAX_BYTES:
                    return False
                write_json(state.dir / FILE, doc)
            return True
    except Exception:  # noqa: BLE001
        return False
