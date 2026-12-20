"""Local state: ~/.local/state/aitools-alerts/.

Five files, each written whole to a temp file and moved into place:
``events.json`` (per trust root a pull used: the last accepted manifest and
the verified events filtered under it, plus which root is current),
``checkpoint.json`` (per trust root: the accepted checkpoint key certificate,
the accepted checkpoint, and the ids of the events the reader applies; see
``pull``), ``seen.json`` (thread ids already notified), ``last_pull.json``
(the last pull attempt's outcome) and ``unverified.json`` (ai-tools-alerts#tavj:
since which checkpoint each relay-bot lowering this machine could not check has
been listed, and when it was last interrupted by an alert it could not verify,
per poster key; and, ai-tools-alerts#0z4e, when this machine last read a source
to support each product of each relay-bot thread and since when it has not; none
of it may be lost with the source check's cache, which is dropped whole when
damaged). The certificate and checkpoint are not in
``events.json`` because the released v0.1.4 reader refuses a record there
with a key it does not know; it ignores a file it does not know. A manifest and the events it authorises are one
file, so no reader and no crash ever pairs events with another manifest; and
one record per root means a test pull under another root never touches the
pinned root's floor or events.
A missing file is empty; a file that does not parse raises StateError,
because starting from empty would lower the floor and re-notify. ``locked``
serialises pulls and notifies so neither rolls the other back.
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from . import checkpoint, config, manifest, nostr
from .manifest import Manifest

__all__ = ["StateError", "State", "write_json"]

MAX_STATE_BYTES = 64 << 20


class StateError(ValueError):
    """A state file is unreadable or has the wrong shape."""


def write_json(path: Path, obj) -> None:
    """Atomically replace ``path`` with ``obj`` as JSON (mode 0600)."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix="." + path.name + ".", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _read(path: Path, default):
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_STATE_BYTES + 1)
    except FileNotFoundError:
        return default
    except OSError as e:
        raise StateError(f"{path}: {e.strerror}") from None
    if len(data) > MAX_STATE_BYTES:
        raise StateError(f"{path}: larger than {MAX_STATE_BYTES} bytes")
    try:
        return json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as e:
        raise StateError(f"{path}: not JSON ({e})") from None


EVENT_KEYS = ("id", "pubkey", "created_at", "kind", "tags", "content", "sig")


# Of each record. Every entry is keyed by a stored event's id (a lowering reply, a root)
# or stands for one stored root (a bucket), so none can pass what the store holds
# (pull.MAX_STORED_EVENTS; tests/test_unchecked_lowering.py checks the two are equal):
# no record the CLI writes is one this loader refuses.
MAX_UNVERIFIED_ENTRIES = 20000
_UNVERIFIED_KEYS = {"lowerings", "refused", "interrupts", "held", "reset_at"}  # and, since 0z4e, "supported"; since cftg, "probation"; since ha3b, "refusals"
_REFUSAL_LEVELS = ("notice", "high", "critical")  # what a source can support (spec/ruleset.json's levels)
MAX_PRODUCT_NAME = 400  # a result's key: ecosystem and name (verify.pkey)
MAX_STRIKES = 2  # kept per poster key: all the strike rule reads (cftg)
MAX_STRIKE_ROOTS = 64  # the roots (copies of one alert) kept with a strike


def no_support() -> dict:
    """The empty memory of support (see _load_unverified)."""
    return {"ruleset": None, "first": {}, "threads": {}}


def no_probation() -> dict:
    """No strike and no probation (see _load_unverified)."""
    return {"strikes": {}, "since": {}}


def _probation_ok(v, when, ident) -> bool:
    def strike(s):
        return (isinstance(s, list) and len(s) == 2 and when(s[0]) and isinstance(s[1], list)
                and 1 <= len(s[1]) <= MAX_STRIKE_ROOTS and all(ident(r) for r in s[1]))
    return (isinstance(v, dict) and set(v) == {"strikes", "since"}
            and isinstance(v["strikes"], dict) and len(v["strikes"]) <= MAX_UNVERIFIED_ENTRIES
            and all(ident(k) and isinstance(ss, list) and 1 <= len(ss) <= MAX_STRIKES and all(strike(s) for s in ss)
                    for k, ss in v["strikes"].items())
            and isinstance(v["since"], dict) and len(v["since"]) <= MAX_UNVERIFIED_ENTRIES
            and all(ident(k) and when(t) for k, t in v["since"].items()))


def _refusals_ok(v, when, ident) -> bool:
    return (isinstance(v, dict) and len(v) <= MAX_UNVERIFIED_ENTRIES
            and all(ident(r) and isinstance(e, list) and len(e) == 2 and isinstance(e[0], str)
                    and e[0] in _REFUSAL_LEVELS and when(e[1]) for r, e in v.items()))


def _support_ok(v, when, ident) -> bool:
    def entry(e):
        if not isinstance(e, list) or len(e) != 3 or not all(x is None or when(x) for x in e):
            return False
        last, gone, seen = e
        return (last is not None or gone is not None) and (seen is None) == (gone is None) \
            and (gone is None or seen >= gone)
    return (isinstance(v, dict) and set(v) == {"ruleset", "first", "threads"}
            and (v["ruleset"] is None or nostr._is_hex(v["ruleset"], 32))
            and isinstance(v["first"], dict) and len(v["first"]) <= MAX_UNVERIFIED_ENTRIES
            and all(ident(r) and when(t) for r, t in v["first"].items())
            and isinstance(v["threads"], dict) and len(v["threads"]) <= MAX_UNVERIFIED_ENTRIES
            and all(ident(r) and isinstance(names, dict) and len(names) <= MAX_UNVERIFIED_ENTRIES
                    and all(isinstance(n, str) and 1 <= len(n) <= MAX_PRODUCT_NAME and entry(e)
                            for n, e in names.items())
                    for r, names in v["threads"].items()))


def _load_unverified(where: Path) -> dict | None:
    """unverified.json, or None when it is present and unreadable or of another shape.
    Missing: empty, so every wait starts again and no interrupt is counted.

    ``lowerings``: {relay-bot lowering reply id: the checkpoint time it was first seen
    listed}. ``refused``: the root ids of the threads whose lowering this machine's source
    check has refused.
    ``interrupts``: {bucket: {root event id: local time}}, a bucket being a poster key or
    a hash of an advisory id and product. ``held``: {root event id: the local time the
    alert was first held for want of a slot}. ``reset_at``: None, or the local time the record was
    rebuilt after damage. ``supported`` (0z4e): {"ruleset": the digest the entries were judged
    under or None, "first": {root event id: when this machine first saw the thread},
    "threads": {root event id: {product name: [last, gone, seen]}}}, local times: the last
    read that found a source supporting the product, the first read not before it that
    found none, and the latest such read (``cli._support_step``). A record
    written before 0z4e has no such key: it is read as holding none. ``probation`` (cftg):
    {"strikes": {poster key: [[local time, [root event id, ...]], ...]}, "since": {poster
    key: the local time its probation began}}: the alerts of a key that this machine's
    source check found unsupported, MAX_STRIKES at most per key, and the keys on probation
    (``cli._probation_step``). A record written before cftg has no such key: none.
    ``refusals`` (ha3b): {root event id: [level, local time]}: the highest level this
    machine's source check has read a source support for a relay-bot thread while a
    lowering of it was published, and the time of the cached result that showed it
    (``cli._note_offers``). No lowering of the thread below that level waits or is
    confirmed by a result read no later than that time. A record written before ha3b has
    no such key: none, and a root id it holds in ``refused`` is moved here at the first run.

    Damage is not a StateError: nobody is there to mend the file, and the commands must
    go on. The caller rebuilds it on the safe side (``State.unverified_damaged``)."""
    def when(v):
        return type(v) is int and 0 <= v <= 2**53

    def ident(v):
        return nostr._is_hex(v, 32)
    try:
        rec = _read(where, {"lowerings": {}, "refused": [], "interrupts": {}, "held": {}, "reset_at": None})
        if isinstance(rec, dict) and set(rec) == _UNVERIFIED_KEYS:
            rec = {**rec, "supported": no_support()}
        if isinstance(rec, dict) and set(rec) == _UNVERIFIED_KEYS | {"supported"}:
            rec = {**rec, "probation": no_probation()}
        if isinstance(rec, dict) and set(rec) == _UNVERIFIED_KEYS | {"supported", "probation"}:
            rec = {**rec, "refusals": {}}
        ok = (isinstance(rec, dict) and set(rec) == _UNVERIFIED_KEYS | {"supported", "probation", "refusals"}
              and _refusals_ok(rec["refusals"], when, ident)
              and _support_ok(rec["supported"], when, ident) and _probation_ok(rec["probation"], when, ident)
              and isinstance(rec["lowerings"], dict) and isinstance(rec["refused"], list)
              and isinstance(rec["interrupts"], dict) and (rec["reset_at"] is None or when(rec["reset_at"]))
              and isinstance(rec["held"], dict)
              and all(len(rec[k]) <= MAX_UNVERIFIED_ENTRIES for k in ("lowerings", "refused", "interrupts", "held"))
              and all(ident(i) and when(t) for i, t in rec["lowerings"].items())
              and all(ident(i) and when(t) for i, t in rec["held"].items())
              and all(ident(i) for i in rec["refused"])
              and all(ident(k) and isinstance(slots, dict) and len(slots) <= MAX_UNVERIFIED_ENTRIES
                      and all(ident(r) and when(t) for r, t in slots.items())
                      for k, slots in rec["interrupts"].items()))
    except (StateError, TypeError, RecursionError):
        return None
    return rec if ok else None


def _load_trust(where: Path) -> dict:
    """checkpoint.json as {root: {"cert", "checkpoint", "applied"}}, each
    document parsed and its signature checked: the certificate under its
    root, the checkpoint as a well-formed signed event (which certificate
    vouches for it is decided at use, since certificates are replaced). A
    file that is present and wrong raises StateError: starting from empty
    would forget what may never be rolled back."""
    rec = _read(where, {})
    if not isinstance(rec, dict):
        raise StateError(f"{where}: not a checkpoint record")
    out = {}
    for root, r in rec.items():
        if (not nostr._is_hex(root, 32) or not isinstance(r, dict) or set(r) != {"cert", "checkpoint", "applied"}
                or not isinstance(r["applied"], list) or not all(nostr._is_hex(i, 32) for i in r["applied"])):
            raise StateError(f"{where}: bad record for root {root!r}")
        try:
            cert = checkpoint.cert_from_event(r["cert"])
            cp = None if r["checkpoint"] is None else checkpoint.checkpoint_from_event(r["checkpoint"])
        except checkpoint.CheckpointError as e:
            raise StateError(f"{where}: {e}") from None
        if not checkpoint.verify_cert(cert, root):
            raise StateError(f"{where}: certificate not signed by its recorded root")
        if cp is not None and not nostr.verify_event(cp.event):
            raise StateError(f"{where}: checkpoint signature does not verify")
        out[root] = {"cert": cert, "checkpoint": cp, "applied": set(r["applied"])}
    return out


@dataclass
class State:
    dir: Path
    roots: dict = field(default_factory=dict)  # root -> [Manifest, {id: event}]
    manifest_root: str | None = None
    seen: set = field(default_factory=set)
    last_pull: dict = field(default_factory=dict)
    trust: dict = field(default_factory=dict)  # root -> {"cert": Cert, "checkpoint": Checkpoint | None, "applied": set}
    # unverified.json (see _load_unverified); ``unverified_damaged``: the file was there and could not be used
    lowerings: dict = field(default_factory=dict)
    refused: set = field(default_factory=set)
    interrupts: dict = field(default_factory=dict)
    held: dict = field(default_factory=dict)
    reset_at: int | None = None
    supported: dict = field(default_factory=no_support)
    probation: dict = field(default_factory=no_probation)
    refusals: dict = field(default_factory=dict)  # ha3b: root id -> [level, local time] (see _load_unverified)
    unverified_damaged: bool = False

    @classmethod
    def load(cls, dir: Path | None = None) -> "State":
        d = Path(dir) if dir is not None else config.state_dir()
        where = d / "events.json"
        rec = _read(where, None)
        roots: dict = {}
        current = None
        if rec is not None:
            if (not isinstance(rec, dict) or set(rec) != {"current", "roots"}
                    or not isinstance(rec["roots"], dict) or rec["current"] not in rec["roots"]):
                raise StateError(f"{where}: not a state record")
            for root, r in rec["roots"].items():
                if (not nostr._is_hex(root, 32) or not isinstance(r, dict)
                        or set(r) != {"manifest", "events"} or not isinstance(r["events"], dict)):
                    raise StateError(f"{where}: bad record for root {root!r}")
                try:
                    m = manifest.load(json.dumps(r["manifest"]).encode("utf-8"))
                except manifest.ManifestError as e:
                    raise StateError(f"{where}: {e}") from None
                if not manifest.verify(m, root):
                    raise StateError(f"{where}: manifest not signed by its recorded root")
                evs = r["events"]
                if not all(isinstance(k, str) and isinstance(v, dict) and v.get("id") == k
                           and tuple(sorted(v)) == tuple(sorted(EVENT_KEYS))
                           for k, v in evs.items()):
                    raise StateError(f"{where}: not events by id")
                roots[root] = [m, evs]
            current = rec["current"]
        seen = _read(d / "seen.json", [])
        if not isinstance(seen, list) or not all(isinstance(s, str) for s in seen):
            raise StateError(f"{d / 'seen.json'}: not a list of ids")
        last = _read(d / "last_pull.json", {})
        if not isinstance(last, dict):
            raise StateError(f"{d / 'last_pull.json'}: not an object")
        u = _load_unverified(d / "unverified.json")
        return cls(dir=d, roots=roots, manifest_root=current, seen=set(seen), last_pull=last,
                   trust=_load_trust(d / "checkpoint.json"), unverified_damaged=u is None,
                   **({} if u is None else {"lowerings": u["lowerings"], "refused": set(u["refused"]),
                                            "interrupts": u["interrupts"], "held": u["held"],
                                            "reset_at": u["reset_at"], "supported": u["supported"],
                                            "probation": u["probation"], "refusals": u["refusals"]}))

    @property
    def manifest(self) -> Manifest | None:
        """The accepted manifest of the current root (the last pull's)."""
        r = self.roots.get(self.manifest_root)
        return r[0] if r else None

    @property
    def events(self) -> dict:
        """The verified events of the current root."""
        r = self.roots.get(self.manifest_root)
        return r[1] if r else {}

    def accepted(self, root: str) -> Manifest | None:
        r = self.roots.get(root)
        return r[0] if r else None

    def events_for(self, root: str) -> dict:
        r = self.roots.get(root)
        return r[1] if r else {}

    def accept(self, root: str, m: Manifest, events: dict) -> None:
        self.roots[root] = [m, events]
        self.manifest_root = root

    @contextlib.contextmanager
    def locked(self):
        """Hold an exclusive lock on the state directory and re-read it, so
        the caller decides on the latest saved state."""
        self.dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(self.dir / ".lock", os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            fresh = State.load(self.dir)
            self.roots, self.manifest_root = fresh.roots, fresh.manifest_root
            self.seen, self.last_pull, self.trust = fresh.seen, fresh.last_pull, fresh.trust
            self.lowerings, self.refused, self.interrupts = fresh.lowerings, fresh.refused, fresh.interrupts
            self.reset_at, self.unverified_damaged, self.held = fresh.reset_at, fresh.unverified_damaged, fresh.held
            self.supported, self.probation, self.refusals = fresh.supported, fresh.probation, fresh.refusals
            yield self
        finally:
            os.close(fd)

    def _record(self, roots: dict | None = None) -> dict:
        roots = self.roots if roots is None else roots
        return {"current": self.manifest_root,
                "roots": {r: {"manifest": m.event, "events": evs} for r, (m, evs) in roots.items()}}

    def size_with(self, root: str, m: Manifest, events: dict) -> int:
        """Bytes events.json would take with ``root`` holding ``events``."""
        rec = self._record({**self.roots, root: [m, events]})
        return len(json.dumps(rec, ensure_ascii=False, sort_keys=True).encode("utf-8"))

    def save_pull(self) -> None:
        """Write manifests and events (one file, one replace), then last_pull."""
        self.save_events()
        self.save_last_pull()

    def save_events(self) -> None:
        if self.manifest_root is not None:
            write_json(self.dir / "events.json", self._record())

    def cert_for(self, root: str):
        """The accepted checkpoint key certificate of ``root``, or None."""
        t = self.trust.get(root)
        return t["cert"] if t else None

    def checkpoint_for(self, root: str):
        """The accepted checkpoint of ``root``, or None."""
        t = self.trust.get(root)
        return t["checkpoint"] if t else None

    def applied_for(self, root: str):
        """The ids of the events the reader applies under ``root``. None (the
        stored events then all apply) until a first checkpoint was accepted,
        and whenever the last pull was made by a reader that knows no
        checkpoint (last_pull has no ``checkpoint_ok``): what that reader
        stored, a retraction for one, must not disappear from view. The same
        after a writer's pull (the curator command on this machine)."""
        t = self.trust.get(root)
        if (not t or t["checkpoint"] is None or "checkpoint_ok" not in self.last_pull
                or self.last_pull.get("writer") is True):
            return None
        return t["applied"]

    def set_trust(self, root: str, cert, cp, applied) -> None:
        self.trust[root] = {"cert": cert, "checkpoint": cp, "applied": set(applied)}

    def save_trust(self) -> None:
        """Write checkpoint.json: certificates, checkpoints and applied ids."""
        write_json(self.dir / "checkpoint.json", {
            root: {"cert": t["cert"].event, "checkpoint": t["checkpoint"].event if t["checkpoint"] else None,
                   "applied": sorted(t["applied"])} for root, t in self.trust.items()})

    def save_last_pull(self) -> None:
        write_json(self.dir / "last_pull.json", self.last_pull)

    def save_unverified(self) -> None:
        write_json(self.dir / "unverified.json", {"lowerings": self.lowerings, "refused": sorted(self.refused),
                                                   "interrupts": self.interrupts, "held": self.held,
                                                   "reset_at": self.reset_at, "supported": self.supported,
                                                   "probation": self.probation, "refusals": self.refusals})
        self.unverified_damaged = False

    def save_seen(self) -> None:
        write_json(self.dir / "seen.json", sorted(self.seen))
