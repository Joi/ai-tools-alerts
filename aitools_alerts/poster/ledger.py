"""The poster's advisory ledger: what was posted, what is in flight, what needs a human.

Dedup discipline (as security_route.py in amplifier-bundle-joi): a run holds an
exclusive lock beside the ledger from load to last write; a ``pending`` entry is
on disk before a send, and blocks any resend of that advisory until it is
cleared after a known outcome or explicitly expired after 24 hours with a
logged reason. A missing ledger is empty; a malformed one is refused, because
sending without dedup could interrupt members twice. Writes are atomic.
"""

from __future__ import annotations

import fcntl
import json
import logging
import os
import tempfile
import unicodedata
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from pathlib import Path

from aitools_alerts import schema, wire

DEFAULT_PATH = Path.home() / ".local" / "state" / "aitools-alerts-poster" / "ledger.json"
PENDING_EXPIRY = 24 * 3600
MAX_REVIEW = 500
MAX_REVIEW_TEXT = 300
MAX_LEARNED = 20  # the schema's source cap
QUIET = 7 * 86400  # ny5g: a thread is lowered only after this long without a level change
_LISTS = ("entries", "pending", "expired", "review")
log = logging.getLogger(__name__)


class LedgerError(RuntimeError):
    """The ledger cannot be used safely; the caller must not send."""


@dataclass(frozen=True)
class Entry:
    root_event_id: str
    channel_ids: dict
    level: str
    aliases: list
    posted_at: int
    last_change: int
    scope: str
    exploited: bool
    advisory: dict
    replies: list
    source_title: str | None = None  # r7hr: the digest line's upstream title; never identity
    # 8ke5: when a digest lists the thread: its root, then a reply that changed the level,
    # the fixed version or the actions. Absent on entries written before; see ``listed``.
    listed_at: int | None = None
    # 8ke5: sources learned with no reply (a source-only change posts nothing); the next
    # reply with a real change publishes them. [{"url", "published_at"}].
    learned_sources: list | None = None
    # 9kgk: the fixed version the root stated, "" when it stated none. A reply that adds a
    # fix where the root had none is held by every reader (tyje), so only this one makes a
    # raise to critical complete. None: an entry written before, whose root is not known.
    root_fixed: str | None = None

    @property
    def fix_at_root(self) -> str | None:
        """The root's fixed version; for an entry written before root_fixed, the thread's
        when no reply has changed it."""
        if self.root_fixed is not None or self.replies:
            return self.root_fixed or None
        return ((self.advisory.get("products") or [{}])[0] or {}).get("fixed")

    @property
    def root_known(self) -> bool:
        """Whether the root's fix is known: recorded, or inferable while no reply changed it."""
        return self.root_fixed is not None or not self.replies
    # ny5g: the thread has had a lowering, so every later level change travels alone
    # (spec/wire.md rule 2); and when its level changed, within the last QUIET.
    lowered: bool | None = None
    changed: list | None = None
    # ny5g: the highest level readings of prose alone gave the thread when it was planned.
    # The recompute never lowers below it, held to what the product's class can carry now
    # (aqcf, recompute.floor); absent on entries written before. A record: never capped here.
    floor: str | None = None
    # gtw9: the standing claim, the text of the newest claim of a level sent for the thread
    # (a root's, a level change's or a renewal's). Only a thread whose root or copy was
    # sent with a claim has one; the poster renews it (``Run.renew``).
    claim: str | None = None
    # gtw9: the ids the thread's first root stated, its first id first. A renewal names one
    # of them only, so a reader that holds the root and the renewal counts it, whatever
    # replies it lacks (an alias a later reply brought is not one a renewal may rest on).
    root_ids: list | None = None
    # 65xv: the level the thread held when the poster stopped renewing it
    # (``main.RENEW_DAYS`` after its level last changed). It is then stepped down as its
    # life on readers runs out, and raised again only above this level; a recorded
    # raise removes the key. aqcf: a thread with no claim has it too, lowered once to notice.
    ended: str | None = None
    # aqcf: the highest level the thread has stated, its root's and every reply's, when
    # known: written from the first lowering on (before it, the level is the highest).
    # Absent on a thread lowered before this key: unknown, taken as critical. A reader
    # shows a thread at this level while a lowering waits (``recompute.below_widest``).
    widest: str | None = None
    # kk2q: the channels of the thread whose last level reply is the withdrawal (spec/wire.md
    # "A withdrawal"), sorted; the thread is in the state ``withdrawn`` while any is named.
    # ``level`` and ``advisory`` keep what the thread stood at, which released readers still
    # show. By channel, so that a channel the reply that ends the state never reached is
    # still known to lack it. Absent when no channel is.
    withdrawn: list | None = None
    # aqtf: the channels that have not acknowledged the thread's standing level reply (the
    # last the ledger recorded, from whichever channel took it first), each with the word
    # it stands at: a level, or ``withdrawn``. That may be the standing reply's own level,
    # held from an older event: the reply's date is what a reader counts the level from.
    # Absent when every channel holds the standing reply, which is how every run whose
    # sends were all acknowledged leaves it.
    lacks: dict | None = None
    # aqtf: {channel: level} for a root posted in a further channel that states a level the
    # thread did not stand at when it was recorded (a candidate's raise posts the copy
    # before the reply). The reply that brings the thread there finds the channel has it.
    # Removed by the next level reply recorded.
    copied: dict | None = None
    # aqtf: a reply sent again to a channel that lacked it was recorded (``Run.reconcile``).
    # That reply names the level alone, and the one the channel lost may have carried
    # aliases, so the channels are never again known to hold the same ids (``Run._stated``).
    uneven: bool | None = None

    @property
    def gone(self) -> bool:
        """The thread's standing reply is the withdrawal (aqtf): some channel that took it
        does not lack a later one. An entry kk2q wrote with some channels withdrawn and no
        ``lacks`` did not say which side stands; it reads as the recompute acted on it
        then, the level standing and those channels lacking it, which shows the alert."""
        held = set(self.withdrawn or ())
        if self.lacks is None:
            return bool(held) and held >= set(self.channel_ids)
        return bool(held - set(self.lacks))

    @property
    def standing(self) -> str:
        """The word of the thread's standing level reply: ``withdrawn``, or its level."""
        return wire.WITHDRAWN if self.gone else self.level

    def word(self, channel: str) -> str:
        """The word ``channel`` stands at: what its last acknowledged level reply, or its
        root, said."""
        if channel in (self.withdrawn or ()):
            return wire.WITHDRAWN
        return (self.lacks or {}).get(channel) or (self.copied or {}).get(channel) or self.level

    @property
    def lacking(self) -> dict:
        """{channel: its word} for each channel that lacks the standing reply (aqtf)."""
        if self.lacks is None and not self.gone:  # an entry kk2q wrote: see ``gone``
            return {ch: wire.WITHDRAWN for ch in self.withdrawn or () if ch in self.channel_ids}
        return {ch: self.word(ch) for ch in self.lacks or ()}
    # z360: the thread is hidden by a manifest retraction of one of its ids. Its other ids,
    # each judged once by its own advisory page: "released" (left this thread's identity,
    # to be posted anew) or "kept" (still this thread's). Absent until a run judged one.
    # yd1y: "released" also holds the members that left because the thread's first id no
    # longer supports its level (``Run.part``); the recompute no longer reads them as its ids.
    split: dict | None = None
    # btqg: the advisories a later run saw with this thread's fixed version, which joined it
    # with no root of their own: one list of case-folded ids each. They are never published,
    # so one that comes to support more than the thread leaves it (``unjoin``) and posts
    # its own root. Absent when none did.
    joined: list | None = None

    def member(self, ids) -> list | None:
        """The ids of the joined advisories these ids are of (btqg), or None: some id of
        one, and none of the thread's own ids (the ones that are no joined advisory's)."""
        keys = _keys(ids)
        mine = set().union(*map(set, self.joined or ()))
        hit = [g for g in self.joined or () if keys & set(g)]
        return sorted(set().union(*map(set, hit))) if hit and not keys & (_keys(self.aliases) - mine) else None

    @property
    def listed(self) -> int:
        """When a digest last had something new to list for this thread."""
        return self.listed_at if self.listed_at is not None else self.last_change


def _keys(ids) -> set[str]:
    return {i.casefold() for i in ids if isinstance(i, str) and i}


def _strs(v) -> bool:
    return isinstance(v, list) and all(isinstance(i, str) and i for i in v)


def _ids_map(v) -> bool:
    return isinstance(v, dict) and all(isinstance(k, str) and isinstance(i, str) for k, i in v.items())


def _entry_ok(e) -> bool:
    try:
        Entry(**e)
    except TypeError:
        return False
    return (isinstance(e["root_event_id"], str) and _ids_map(e["channel_ids"])
            and e["level"] in schema.LEVELS and _strs(e["aliases"]) and e["aliases"]
            and type(e["posted_at"]) is int and type(e["last_change"]) is int
            and isinstance(e["scope"], str) and type(e["exploited"]) is bool
            and isinstance(e["advisory"], dict)
            and isinstance(e["replies"], list) and all(_ids_map(r) for r in e["replies"])
            and (e.get("source_title") is None or isinstance(e["source_title"], str))
            and ("listed_at" not in e or type(e["listed_at"]) is int)
            and (e.get("root_fixed") is None or isinstance(e["root_fixed"], str))
            and ("learned_sources" not in e or (
                isinstance(e["learned_sources"], list) and len(e["learned_sources"]) <= MAX_LEARNED
                and all(isinstance(x, dict) and isinstance(x.get("url"), str) for x in e["learned_sources"])))
            and ("lowered" not in e or type(e["lowered"]) is bool)
            and ("floor" not in e or (isinstance(e["floor"], str) and e["floor"] in schema.LEVELS))
            and ("changed" not in e or (isinstance(e["changed"], list) and len(e["changed"]) <= 50
                                        and all(type(t) is int for t in e["changed"])))
            and ("claim" not in e or (isinstance(e["claim"], str) and bool(e["claim"])))
            and ("root_ids" not in e or (_strs(e["root_ids"]) and bool(e["root_ids"]) and "claim" in e))
            and ("ended" not in e or (isinstance(e["ended"], str) and e["ended"] in schema.LEVELS))
            and ("widest" not in e or (isinstance(e["widest"], str) and e["widest"] in schema.LEVELS))
            and ("withdrawn" not in e or (_strs(e["withdrawn"]) and bool(e["withdrawn"])
                                          and e["withdrawn"] == sorted(set(e["withdrawn"]))
                                          and set(e["withdrawn"]) <= set(e["channel_ids"])))
            and ("lacks" not in e or _lacks_ok(e))
            and ("copied" not in e or (isinstance(e["copied"], dict) and bool(e["copied"])
                                       and set(e["copied"]) <= set(e["channel_ids"])
                                       and all(w in schema.LEVELS for w in e["copied"].values())))
            and ("uneven" not in e or e["uneven"] is True)
            and ("joined" not in e or (isinstance(e["joined"], list) and bool(e["joined"])
                                       and all(_strs(g) and g and g == sorted({i.casefold() for i in g})
                                               for g in e["joined"])))
            and ("split" not in e or _split_ok(e["split"])))


def _split_ok(v) -> bool:
    return isinstance(v, dict) and set(v) == {"released", "kept"} \
        and all(isinstance(v[k], list) and all(isinstance(i, str) and i for i in v[k]) for k in v)


def _lacks_ok(e) -> bool:
    """``lacks`` names some of the thread's channels, never all (one took the standing
    reply), each with the word it stands at: ``withdrawn`` exactly for a channel the
    ``withdrawn`` list names, and never under a standing withdrawal (a withdrawn channel
    lacks no withdrawal)."""
    lacks, held = e["lacks"], set(e.get("withdrawn", ()))
    return (isinstance(lacks, dict) and bool(lacks) and set(lacks) < set(e["channel_ids"])
            and all(w in schema.LEVELS or w == wire.WITHDRAWN for w in lacks.values())
            and all((w == wire.WITHDRAWN) == (ch in held) for ch, w in lacks.items())
            and not (held - set(lacks) and held & set(lacks)))


def _pending_ok(p) -> bool:
    return (isinstance(p, dict) and isinstance(p.get("key"), str) and _strs(p.get("aliases"))
            and type(p.get("at")) is int)


def _review_ok(r) -> bool:
    return (isinstance(r, dict) and isinstance(r.get("text"), str)
            and all(type(r.get(k)) is int for k in ("first_seen", "last_seen", "count")))


class Ledger:
    def __init__(self, path=DEFAULT_PATH):
        self.path = Path(path)
        self._lock = None
        self._data = None

    # ------------------------------------------------------------ lifecycle

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        lock = self.path.with_name(self.path.name + ".lock")
        fh = open(lock, "a")
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            fh.close()
            raise LedgerError(f"another poster run holds {lock}") from None
        try:
            self._data = self._load()
            self._good = json.dumps(self._data)
        except Exception:
            fh.close()
            raise
        self._lock = fh
        return self

    def __exit__(self, *exc):
        self._data = None
        if self._lock:
            self._lock.close()
            self._lock = None

    def _load(self) -> dict:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"),
                              object_pairs_hook=schema._no_duplicates,
                              parse_constant=schema._reject_constant)
        except FileNotFoundError:
            return {"schema_version": 1, **{k: [] for k in _LISTS}}
        except (OSError, ValueError, RecursionError) as e:
            raise LedgerError(f"ledger {self.path} unreadable: {e}") from None
        if (not isinstance(data, dict) or data.get("schema_version") != 1
                or not all(isinstance(data.get(k), list) for k in _LISTS)
                or not all(_entry_ok(e) for e in data["entries"])
                or not all(_pending_ok(p) for p in data["pending"] + data["expired"])
                or not all(_review_ok(r) for r in data["review"])):
            raise LedgerError(f"ledger {self.path} malformed; refusing to send without dedup")
        return data

    def _state(self) -> dict:
        if self._data is None:
            raise LedgerError("ledger used outside its context (no lock held)")
        return self._data

    def _save(self) -> None:
        data = self._state()
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=f".{self.path.name}.")
        replaced = False
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=1, sort_keys=True)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path)
            replaced = True
            dfd = os.open(self.path.parent, os.O_RDONLY)  # the rename itself survives a crash
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except Exception as e:  # the unsaved change is undone, so no later save writes it
            try:
                os.unlink(tmp)
            except OSError:
                pass
            # Before the rename the disk holds the last good state: undo in memory too.
            # After it, disk and memory may disagree: refuse any further use until reopened.
            self._data = None if replaced else json.loads(self._good)
            raise LedgerError(f"cannot write ledger {self.path}: {e}") from None
        self._good = json.dumps(data)

    # ------------------------------------------------------------ advisories

    def lookup_all(self, aliases, scope: str | None = None) -> list[Entry]:
        """Every entry sharing any id (case-insensitive), oldest first; pass ``scope``
        to stay within one scope entry (a CVE can span several)."""
        want = _keys(aliases)
        hits = [e for e in self._state()["entries"]
                if _keys(e["aliases"]) & want and (scope is None or e["scope"] == scope)]
        return [Entry(**e) for e in sorted(hits, key=lambda e: e["posted_at"])]

    def thread(self, root_event_id: str) -> Entry | None:
        """The entry whose root is ``root_event_id``, or None."""
        for e in self._state()["entries"]:
            if e["root_event_id"] == root_event_id:
                return Entry(**e)
        return None

    def entries_since(self, t: int) -> list[Entry]:
        """Every entry listed after ``t`` (``Entry.listed``), oldest first (the digest)."""
        hits = [x for x in (Entry(**e) for e in self._state()["entries"]) if x.listed > t]
        return sorted(hits, key=lambda x: x.listed)

    def roots_since(self, t: int) -> list[Entry]:
        """Every entry whose root was posted after ``t``, oldest first: the daily digest
        lists a thread once, by its root (qwpw); a later change is a reply in it."""
        hits = [x for x in (Entry(**e) for e in self._state()["entries"]) if x.posted_at > t]
        return sorted(hits, key=lambda x: x.posted_at)

    def entries(self) -> list[Entry]:
        """Every entry, oldest first (the recompute, ny5g)."""
        return [Entry(**e) for e in sorted(self._state()["entries"], key=lambda e: e["posted_at"])]

    def lookup(self, aliases, scope: str | None = None) -> Entry | None:
        """The oldest entry sharing any id, optionally for one scope."""
        hits = self.lookup_all(aliases, scope)
        return hits[0] if hits else None

    def _entry(self, root_event_id: str) -> dict:
        for e in self._state()["entries"]:
            if e["root_event_id"] == root_event_id:
                return e
        raise LedgerError(f"no thread {root_event_id}")

    def record_root(self, adv: schema.Advisory, root_event_id: str, channel_ids: dict, *,
                    scope: str, exploited: bool, now: int, ids=(), source_title: str | None = None,
                    floor: str | None = None) -> Entry:
        """A new thread. ``ids`` is the full identity set (the advisory's aliases are
        capped at 50 for publication; the ledger keeps every id)."""
        if not isinstance(root_event_id, str) or not _ids_map(channel_ids):
            raise LedgerError("root_event_id and channel_ids must be strings")
        ids = _union([adv.id, *adv.aliases], ids)
        if self.lookup(ids, scope) is not None:
            raise LedgerError(f"{adv.id} already has a thread; post a reply instead")
        e = dict(root_event_id=root_event_id, channel_ids=dict(channel_ids), level=adv.level,
                 aliases=ids, posted_at=now, last_change=now, listed_at=now, scope=scope,
                 exploited=exploited is True, advisory=asdict(adv), replies=[],
                 **({"source_title": source_title} if source_title else {}),
                 root_fixed=(adv.products[0].fixed if adv.products else None) or "",
                 **({"floor": floor} if floor in schema.LEVELS else {}))
        self._state()["entries"].append(e)
        self._save()
        return Entry(**e)

    def add_channel(self, root_event_id: str, channel: str, event_id: str, level: str | None = None) -> Entry:
        """Record the root in one more channel (a critical posts to two, one at a time).
        ``level`` (aqtf): the level that root states, when the caller knows it."""
        if not (isinstance(channel, str) and isinstance(event_id, str)):
            raise LedgerError("channel and event_id must be strings")
        e = self._entry(root_event_id)
        said = level if level in schema.LEVELS else e["level"]
        if channel in e["channel_ids"]:
            pass
        elif Entry(**e).gone:
            # a copy journaled before the withdrawal: this channel lacks the withdrawal
            # (``copies`` plans none for a withdrawn thread)
            e["lacks"] = {**e.get("lacks", {}), channel: said}
        elif said != e["level"]:
            e["copied"] = {**e.get("copied", {}), channel: said}
        e["channel_ids"][channel] = event_id
        self._save()
        return Entry(**e)

    def set_claim(self, root_event_id: str, text: str, root_ids=None) -> Entry:
        """Keep ``text`` as the thread's standing claim (gtw9). ``root_ids``: given once,
        when the thread's first root is recorded with its claim; never replaced."""
        if not isinstance(text, str) or not text or (root_ids is not None and not (_strs(root_ids) and root_ids)):
            raise LedgerError("a standing claim is the text of a claim tag")
        e = self._entry(root_event_id)
        if root_ids is not None and "root_ids" not in e:
            e["root_ids"] = list(root_ids)
            e.pop("claim", None)  # saved below with the claim
        if e.get("claim") != text:
            e["claim"] = text
            self._save()
        return Entry(**e)

    def end(self, root_event_id: str, level: str) -> Entry:
        """The poster stops renewing this thread (65xv): keep ``level``, the level it
        holds now, as the level it ended at. Written once; a thread that has ended
        keeps the first. A thread whose root carries no claim, never renewed, ends by
        age too (ai-tools-alerts#aqcf)."""
        e = self._entry(root_event_id)
        if level not in schema.LEVELS:
            raise LedgerError("a thread ends at a level")
        if "ended" not in e:
            e["ended"] = level
            self._save()
        return Entry(**e)

    def add_ids(self, root_event_id: str, ids, joined: bool = False) -> Entry:
        """Learn more ids for a thread without a post (identity is not capped). ``joined``
        (btqg): ``ids`` are every id of an advisory that joined the thread by its fix; they
        go into the group of that advisory (one it shares an id with), else a new one."""
        e = self._entry(root_event_id)
        merged = _identity(e, ids)
        groups = [list(g) for g in e.get("joined", [])]
        if joined:
            keys = _keys(ids)
            near = [g for g in groups if keys & set(g)]
            groups = [g for g in groups if not keys & set(g)] + [sorted(keys.union(*map(set, near)))]
        if merged != e["aliases"] or groups != e.get("joined", []):
            e["aliases"] = merged
            if groups:
                e["joined"] = groups
            self._save()
        return Entry(**e)

    def release(self, root_event_id: str, released, kept, back=()) -> Entry:
        """z360: record the judgement of a retired thread's ids. ``released`` leave its
        identity (never its last id), so a candidate naming one finds no thread and starts
        its own; ``kept`` stay. Both are remembered in ``split``, so no id is judged twice.
        ``back`` (yd1y): ids the thread released earlier that are its own again (retracted
        since, and still in its root): they return to its identity and leave ``released``."""
        e = self._entry(root_event_id)
        out = _keys(released)
        old = e.get("split") or {"released": [], "kept": []}
        again = _keys(back) & _keys(old["released"]) - out
        rest = [a for a in _union(e["aliases"], (i for i in old["released"] if i.casefold() in again))
                if a.casefold() not in out]
        if not rest:
            raise LedgerError(f"{root_event_id}: a thread keeps at least one id")
        new = {"released": _union([i for i in old["released"] if i.casefold() not in again], released),
               "kept": _union(old["kept"], kept)}
        groups = [g for g in ([i for i in g if i not in out] for g in e.get("joined", [])) if g]  # btqg
        if rest != e["aliases"] or new != old or groups != e.get("joined", []):
            e["aliases"], e["split"] = rest, new
            e.pop("joined", None)
            if groups:
                e["joined"] = groups
            self._save()
        return Entry(**e)

    def released_ids(self) -> set[str]:
        """Every id a retired thread has released (z360), case-folded."""
        return {i.casefold() for e in self._state()["entries"] for i in (e.get("split") or {}).get("released", ())}

    def unjoin(self, root_event_id: str, ids) -> Entry:
        """btqg: the joined advisories of ``ids`` (``Entry.member``) leave the thread: their
        ids are no longer the thread's, so the sighting can post its own root."""
        e = self._entry(root_event_id)
        group = Entry(**e).member(ids)
        if group is None:
            raise LedgerError(f"{root_event_id}: no joined advisory of these ids")
        e["aliases"] = [a for a in e["aliases"] if a.casefold() not in group]
        e["joined"] = [g for g in e["joined"] if not set(g) & set(group)]
        if not e["joined"]:
            del e["joined"]
        self._save()
        return Entry(**e)

    def forget_unpublished(self) -> int:
        """Drop what threads learned from records nobody confirmed: every id that is not
        in the thread's published advisory, every learned source, and the source title
        (a digest line prints it, and it came from the record; the next confirmed
        sighting learns the vendor's). Run once by main's h340 gate. Returns how many
        threads changed."""
        changed = 0
        for e in self._state()["entries"]:
            adv = e.get("advisory") or {}
            public = _keys([adv.get("id"), *(adv.get("aliases") or [])])
            kept = [a for a in e["aliases"] if isinstance(a, str) and a.casefold() in public]
            if kept != e["aliases"] or e.get("learned_sources") or e.get("source_title"):
                e["aliases"] = kept
                e.pop("learned_sources", None)
                e.pop("source_title", None)
                e.pop("joined", None)  # btqg: a joined advisory's ids are never published
                changed += 1
        if changed:
            self._save()
        return changed

    def learn_title(self, root_event_id: str, title: str) -> None:
        """A source title learned after the root posted: kept for the digest, never posted."""
        e = self._entry(root_event_id)
        if not e.get("source_title") and isinstance(title, str) and title:
            e["source_title"] = title
            self._save()

    def learn_floor(self, root_event_id: str, level: str) -> None:
        """The level readings of prose alone support for this thread (ny5g). The caller
        passes the highest it has known; the recompute never lowers below it."""
        e = self._entry(root_event_id)
        if level in schema.LEVELS and e.get("floor") != level:
            e["floor"] = level
            self._save()

    def mark_exploited(self, root_event_id: str) -> None:
        """KEV lists a CVE of this thread for its product (3qyq): the recompute saw
        it, whether or not a level changed, and the rules about a later absence from
        the catalog govern the thread from then on, a lost recompute file or not."""
        e = self._entry(root_event_id)
        if e["exploited"] is not True:
            e["exploited"] = True
            self._save()

    def learn_sources(self, root_event_id: str, sources) -> None:
        """Sources a run saw and did not post (8ke5): kept for the next real reply."""
        e = self._entry(root_event_id)
        have = {s.get("url") for s in e["advisory"].get("sources", []) if isinstance(s, dict)}
        learned = list(e.get("learned_sources", []))
        have.update(x["url"] for x in learned)
        for s in sources:
            url = getattr(s, "url", None)
            if isinstance(url, str) and url not in have and len(learned) < MAX_LEARNED:
                have.add(url)
                learned.append({"url": url, "published_at": getattr(s, "published_at", None)})
        if learned != e.get("learned_sources", []):
            e["learned_sources"] = learned
            self._save()

    def record_reply(self, root_event_id: str, adv: schema.Advisory, reply_ids: dict, *,
                     now: int, exploited: bool = False, ids=(), changed_at: int | None = None,
                     withdrawn: bool | None = None, again: bool = False) -> Entry:
        """``withdrawn`` (kk2q): True for the withdrawal reply, which puts its channels
        (``reply_ids``) in the state and leaves ``adv`` (the caller passes the thread's
        own) as it was; False for a reply whose block names a level, which ends the state
        in its channels as it does on their readers; None for any other reply. Entering
        is a level change counted by the first channel's reply. Leaving is one too, also
        at an equal level, counted once for one time: a second channel's reply of the
        same run adds none, and one a later run had to send again adds its own (not one
        the reconciliation sent, ``again``: that reply changes no level of the thread, and
        the ledger's count of its life stays the lower one).

        aqtf: a reply whose word is not the thread's standing word is its standing reply
        from now on, and every other channel lacks it (``lacks``) until its own reply is
        recorded, whatever level it stands at: the reply's date is what a reader counts
        the level from. Two exceptions: a channel already withdrawn lacks no withdrawal,
        and a channel whose root states the level (``copied``) has it. A reply with the
        standing word is that reply reaching one more channel. ``again``: the
        reconciliation sent it (``uneven``)."""
        if not _ids_map(reply_ids):
            raise LedgerError("reply_ids must map channel to event id")
        e = self._entry(root_event_id)
        was, new = e["advisory"], asdict(adv)
        before = Entry(**e)
        words = {ch: before.word(ch) for ch in e["channel_ids"]}
        held = set(e.get("withdrawn", ()))
        stamp = min(now, changed_at or now)
        entered = withdrawn is True and not before.gone
        # aqtf: also when the channel that takes the reply first never took the withdrawal:
        # the thread leaves the state with it, whichever channel that is
        left = withdrawn is False and (before.gone or bool(held & set(reply_ids))) and not again \
            and stamp not in e.get("changed", [])[-1:]
        if "root_fixed" not in e and not e["replies"]:  # 9kgk: a legacy entry's root, kept before it changes
            e["root_fixed"] = Entry(**e).fix_at_root or ""
        if adv.level != e["level"] or entered or left:  # ny5g: counted once; a second channel's copy finds it equal
            # gtw9: ``changed_at``, no later than the reply is dated: a reader counts the level
            # from that date, and a replay after a stopped run records in a later run.
            e["changed"] = [t for t in e.get("changed", []) if now - t < QUIET][-49:] + [stamp]
            if "widest" in e or not e.get("lowered"):  # aqcf: known, or the level is the highest yet
                e["widest"] = max(e.get("widest", e["level"]), e["level"], adv.level, key=("notice", "high", "critical").index)
            if wire.is_lowering({"level": adv.level}, e["level"]) or withdrawn is True:
                e["lowered"] = True
            else:  # 65xv: a raise makes an ended thread an ordinary one; its clock starts from here
                e.pop("ended", None)
        if withdrawn is not None:
            said = wire.WITHDRAWN if withdrawn else adv.level
            if said != before.standing:
                has = {ch for ch, w in words.items() if w == said
                       and (withdrawn or e.get("copied", {}).get(ch) == said)}
                lack = set(words) - set(reply_ids) - has
            else:
                lack = set(before.lacking) - set(reply_ids)
            words.update({ch: said for ch in reply_ids if ch in words})
            for k in ("withdrawn", "lacks", "copied"):
                e.pop(k, None)
            if any(w == wire.WITHDRAWN for w in words.values()):
                e["withdrawn"] = sorted(ch for ch, w in words.items() if w == wire.WITHDRAWN)
            if lack:
                e["lacks"] = {ch: words[ch] for ch in sorted(lack)}
            if again:
                e["uneven"] = True
        if _listed_fields(was) != _listed_fields(new):
            e["listed_at"] = now  # a digest lists it again
        else:  # frozen, a legacy entry's too, before last_change moves
            e["listed_at"] = Entry(**e).listed
        urls = {s["url"] for s in new["sources"]}
        if any(x["url"] in urls for x in e.get("learned_sources", [])):
            e["learned_sources"] = [x for x in e["learned_sources"] if x["url"] not in urls]
        e["aliases"] = _identity(e, [adv.id, *adv.aliases, *ids])
        e.update(level=adv.level, advisory=asdict(adv), last_change=now,
                 exploited=e["exploited"] or exploited is True)
        e["replies"].append(dict(reply_ids))
        self._save()
        return Entry(**e)

    # ------------------------------------------------------------ in-flight sends

    def has_pending(self, key: str) -> bool:
        return any(p["key"] == key for p in self._state()["pending"])

    def has_event(self, event_id: str) -> bool:
        """True when any thread already records ``event_id`` (root, channel copy or reply)."""
        return any(event_id == e["root_event_id"] or event_id in e["channel_ids"].values()
                   or any(event_id in r.values() for r in e["replies"])
                   for e in self._state()["entries"])

    def event_ids(self) -> set:
        """Every event id any thread records: roots, channel copies and replies (m729)."""
        out = set()
        for e in self._state()["entries"]:
            out |= {e["root_event_id"], *e["channel_ids"].values()}
            out |= {i for r in e["replies"] for i in r.values()}
        return out

    def pending_entries(self) -> list[dict]:
        """Every send in flight (copies), oldest first: ``aitools-alerts-poster pending``."""
        return sorted((dict(p) for p in self._state()["pending"]), key=lambda p: p["at"])

    def pending_for(self, aliases) -> list[dict]:
        want = _keys(aliases)
        return [p for p in self._state()["pending"] if _keys(p["aliases"]) & want]

    def pending(self, key: str, aliases, *, now: int) -> None:
        """Record a send as in flight, on disk, before it happens. Refuses when the
        same key or any of the advisory's ids is already in flight."""
        st = self._state()
        aliases = [a for a in aliases if isinstance(a, str) and a]
        blocking = [p for p in st["pending"] if p["key"] == key] + self.pending_for(aliases)
        if blocking:
            for p in blocking:  # keep the ids learned now, so a later candidate under any of them is held too
                p["aliases"] = sorted(set(_union(p["aliases"], aliases)))
            self._save()
            raise LedgerError(f"{key}: a send is already in flight; never resent until cleared or expired")
        st["pending"].append({"key": key, "aliases": sorted(set(aliases)), "at": now})
        self._save()

    def _take(self, key: str) -> dict:
        st = self._state()
        for i, p in enumerate(st["pending"]):
            if p["key"] == key:
                return st["pending"].pop(i)
        raise LedgerError(f"{key}: nothing pending")

    def clear_pending(self, key: str) -> None:
        """Remove a pending entry once the send's outcome is known."""
        self._take(key)
        self._save()

    def expire_pending(self, key: str, reason: str, *, now: int) -> None:
        """Drop a pending entry at least 24 hours old, recording why."""
        if not isinstance(reason, str) or not reason.strip():
            raise LedgerError("expiring a pending send needs a reason")
        p = next((p for p in self._state()["pending"] if p["key"] == key), None)
        if p is None:
            raise LedgerError(f"{key}: nothing pending")
        if now - p["at"] < PENDING_EXPIRY:
            raise LedgerError(f"{key}: pending for under 24 hours; cannot expire yet")
        self._take(key)
        self._state()["expired"].append({**p, "expired_at": now, "reason": reason.strip()})
        log.warning("expired pending send %s after %ss: %s", key, now - p["at"], reason.strip())
        self._save()

    # ------------------------------------------------------------ review

    def add_review(self, texts, *, now: int) -> None:
        """Keep B2's unmatched tier-1 vendor texts, deduplicated, for a human."""
        review = self._state()["review"]
        by_text = {r.get("text"): r for r in review if isinstance(r, dict)}
        for t in texts:
            if not isinstance(t, str):
                continue
            t = "".join(ch for ch in t if unicodedata.category(ch)[0] != "C").strip()[:MAX_REVIEW_TEXT]
            if not t:
                continue
            r = by_text.get(t)
            if r is None:
                r = by_text[t] = {"text": t, "first_seen": now, "last_seen": now, "count": 0}
                review.append(r)
            r["count"] += 1
            r["last_seen"] = max(r["last_seen"], now)
        del review[:-MAX_REVIEW]
        self._save()


def _listed_fields(adv: dict):
    """What a digest re-lists a thread for: its level, fixed version and actions (8ke5)."""
    prods = adv.get("products") or [{}]
    return adv.get("level"), prods[0].get("fixed"), adv.get("actions")


# ---------------------------------------------------------------- alias merge


def _identity(e: dict, ids) -> list[str]:
    """The entry's ids with ``ids`` added, except those it released (z360): a released id
    belongs to the thread posted for it, never again to the hidden one."""
    gone = _keys((e.get("split") or {}).get("released", ()))
    return _union(e["aliases"], (i for i in ids if not (isinstance(i, str) and i.casefold() in gone)))


def _union(a, b) -> list[str]:
    out = list(a)
    seen = _keys(out)
    for i in b:
        if isinstance(i, str) and i and i.casefold() not in seen:
            seen.add(i.casefold())
            out.append(i)
    return out


def fix_key_of(fixed) -> str | None:
    """The fix key of a stated fixed version: the version as the schema states it, a
    leading v ignored; None for no fix or an unexpressible one."""
    fixed = fixed[1:] if isinstance(fixed, str) and fixed[:1] in ("v", "V") else fixed
    if not isinstance(fixed, str) or not schema._FIXED.fullmatch(fixed):
        return None
    return f"\0fix:{fixed}"  # NUL: never an id


def _fix_key(c) -> set[str]:
    """faxq: advisories of one product fixed by one release are one post. The key is
    the fixed version as the schema states it (``fix_key_of``); none for no fix, an
    unexpressible one, or a synthetic id (never grouped with a real advisory)."""
    key = fix_key_of(c.fixed)
    return set() if key is None or schema.is_synthetic(c.id) else {key}


def _components(items, keys_of) -> list[list]:
    """items grouped by any shared key (union-find), in first-seen order."""
    parent = list(range(len(items)))

    def root(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    seen: dict[str, int] = {}
    for i, it in enumerate(items):
        for k in keys_of(it):
            if k in seen:
                parent[root(i)] = root(seen[k])
            else:
                seen[k] = i
    comps: dict[int, list] = {}
    for i in range(len(items)):
        comps.setdefault(root(i), []).append(items[i])
    return list(comps.values())


def merge(pairs, ledger: Ledger | None = None, groups: dict | None = None, settled=frozenset(), loud=None) -> list:
    """Merge (Candidate, ScopeEntry) pairs that share an id or alias under the same
    scope entry, then (faxq) those that state the same fixed version: advisories of one
    product fixed by one release are one post. ``exploited`` crosses only within one
    scope: a candidate under another scope never inherits the KEV clause, even if it
    names the KEV CVE.

    A merged candidate that already has a thread in ``ledger`` (under the scope's name or
    a former one), or an id in ``settled`` (``scope|id`` keys journaled work holds), joins
    nothing by its fix: two threads never become one, a thread keeps its range, and an
    unresolved send never records another advisory's ids. A
    fix group's first member, whose id and primary source the post carries, is the one
    whose own evidence supports the highest level (``loud(candidate, scope)``, 3qyq: a
    member's check reads the post's first id, so the level the group posts at must be
    one that id's sources give), and among equals the one
    its primary source published last: the group is news if any member is. A fix group's range is
    one that covers every member's: theirs when they agree, none stated when one states
    none, else everything before the fix. ``groups``, when given, receives
    ``{(scope, id casefolded): [the id-merged members]}`` for every fix group, so a
    caller that defers the group can keep each member re-admittable on its own."""
    out = []
    by_scope: dict[str, list] = {}
    for c, s in pairs:
        by_scope.setdefault(s.name, []).append((c, s))
    for name, group in by_scope.items():
        by_id = [_merged(m, name, ledger) for m in _components(
            [c for c, _ in group], lambda c: _keys([c.id, *c.aliases]))]

        names = (name, *getattr(group[0][1], "formerly", ()))  # wa6n: a thread may hold an earlier name

        def fix_keys(c):
            keys = _keys([c.id, *c.aliases])
            if any(not settled.isdisjoint(f"{n}|{k}" for k in keys) for n in names):
                return set()
            if ledger is not None and any(ledger.lookup_all([c.id, *c.aliases], n) for n in names):
                return set()
            return _fix_key(c)

        def order(c, scope=group[0][1]):
            return (loud(c, scope) if loud is not None else 0, _published_key(c))

        for component in _components(by_id, fix_keys):
            for members in _chunks(sorted(component, key=order, reverse=True)):
                c = members[0] if len(members) == 1 else _fix_group(members, name, ledger)
                if len(members) > 1 and groups is not None:  # under former names too (Run._former)
                    groups.update({(n, c.id.casefold()): members for n in names})
                out.append((c, group[0][1]))
    return out


BLOCK_IDS = 51  # an id and at most 50 aliases: what one block names


def _chunks(members, cap: int = BLOCK_IDS) -> list[list]:
    """A fix group cut so each part's ids fit one block (an id and at most 50 aliases):
    a member left out of the block would be recorded as posted and never named."""
    out, ids = [], set()
    for m in members:
        mine = _keys([m.id, *m.aliases])
        if out and len(ids | mine) <= cap:
            out[-1].append(m)
            ids |= mine
        else:
            out.append([m])
            ids = set(mine)
    return out


def _published_key(c) -> float:
    """When the member's primary source was published, as a UTC instant; -inf when it
    does not say. The accepted forms (a space or a T, Z or an offset, a date alone) do
    not sort as strings."""
    src = next((s for s in c.sources if schema.is_primary(s.url)), None)
    pub = getattr(src, "published_at", None) if src is not None else None
    if not isinstance(pub, str):
        return float("-inf")
    raw = pub.strip().replace(" ", "T", 1).replace("Z", "+00:00").replace("z", "+00:00")
    try:
        t = datetime.fromisoformat(raw)
    except ValueError:
        return float("-inf")
    return (t if t.tzinfo else t.replace(tzinfo=timezone.utc)).timestamp()


def _fix_group(members, scope_name, ledger):
    c = _merged(members, scope_name, ledger)
    fixed = c.fixed[1:] if c.fixed[:1] in ("v", "V") else c.fixed
    ranges = {m.affected.strip() if isinstance(m.affected, str) and m.affected.strip() else None for m in members}
    affected = ranges.pop() if len(ranges) == 1 else None if None in ranges else f"<{fixed}"
    return replace(c, affected=affected, fix_per_range=False)  # 431b: a group's one fix covers its members


def _merged(members, scope_name, ledger):
    first = members[0]
    ids = _union([], (a for c in members for a in (c.id, *c.aliases)))
    sources, urls = [], set()
    for c in members:
        for s in c.sources:
            if s.url not in urls:
                urls.add(s.url)
                sources.append(s)
    exploited = any(c.exploited is True for c in members)
    if ledger is not None and not exploited:  # any stored entry of this scope, not only the oldest
        # ny5g: not from a thread that was lowered: the recompute then holds its KEV level,
        # and the mark would raise it again on the word of a catalog that dropped it.
        exploited = any(e.exploited is True and not e.lowered for e in ledger.lookup_all(ids, scope_name))
    # fixed and affected come from one member, preferring a fix the schema can publish.
    fix = next((c for c in members if schema._FIXED.fullmatch((c.fixed or "").lstrip("vV"))),
               next((c for c in members if c.fixed),
                    next((c for c in members if c.affected), first)))
    severities = [c.advisory_severity for c in members if isinstance(c.advisory_severity, str)]
    return replace(
        first, aliases=tuple(a for a in ids if a != first.id),
        exploited=exploited,
        source_title=next((c.source_title for c in members if getattr(c, "source_title", None)), None),
        trojanized=any(c.trojanized is True for c in members),
        injection_exec=any(c.injection_exec is True for c in members),
        fixed=fix.fixed, affected=fix.affected, fix_per_range=fix.fix_per_range,  # 431b: one read's three
        # every member's severity text, so B2's rule sees it whichever order (never published)
        advisory_severity="; ".join(dict.fromkeys(severities)) or None,
        # the pages' words only (dmmf); compose publishes the loudest
        severity_word="; ".join(dict.fromkeys(c.severity_word for c in members if c.severity_word)) or None,
        readings=tuple(dict.fromkeys(r for c in members for r in getattr(c, "readings", ()))),  # s6mt
        sources=tuple(sources))
