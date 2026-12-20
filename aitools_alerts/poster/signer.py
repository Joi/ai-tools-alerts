"""Sign the feed checkpoint on the poster machine (ai-tools-alerts#nfm3).

The checkpoint (``aitools_alerts.checkpoint``) lists the events that exist,
so that the mirror, which the relay VM serves, cannot leave one out
unnoticed. It is signed here, with a key that never reaches that VM, at the
end of every poster run, and delivered over the poster's ssh route to a
command that only stores it; the exporter verifies it before publishing.
It is dated when it is signed, by the clock the posts of the run were stamped
with (ai-tools-alerts#p93w): a run's own posts are not dated after the
checkpoint that lists them, unless that clock was set back in between.

What it vouches for: every event in the poster's verified copy of the
mirror inside the window, and every event this poster sent and the relay
acknowledged (``owed``) until the poster has seen it on the mirror. A
thread whose root carries a claim decays on readers unless it is renewed
(ai-tools-alerts#gtw9), so its root is never listed without the renewals
that keep it standing: see ``renewals_of``, ``settle_gone``, ``settle_owed``,
``window`` and, for a level reply forgotten with a lost state file, ``answered``. A renewed
thread grows by a reply every few days, so a thread is listed without the renewals
another makes redundant (``slim``, ai-tools-alerts#65xv): a reader of the listed events
builds the thread a reader of all of them builds. It does not vouch for a curator's post the relay withheld before the poster ever saw
it.

Nor for a relay-bot event this poster did not sign (ai-tools-alerts#m729): the key
that signs alerts exists outside this machine, the checkpoint key does not. Each run
compares the relay-bot events of its copy with the record of what it signed
(``aitools_alerts.poster.sent``) and works on the copy without the foreign ones, so no
checkpoint lists one, nor a thread whose root is one.

One checkpoint key belongs to one poster with one ledger.
"""

from __future__ import annotations

import json
import os
import stat
import sys
from dataclasses import replace

from aitools_alerts import TRUST_ROOT_PUBKEY
from aitools_alerts import checkpoint as cpt
from aitools_alerts import manifest, nostr, pull
from aitools_alerts.poster import sent
from aitools_alerts.state import State, write_json

__all__ = ["run_checkpoint", "KeyFileError", "read_key", "keygen", "init_owed", "load_owed", "save_owed", "record_sent", "settle_owed", "renewals_of", "lapsed", "slim", "answered",
           "window", "next_seq", "MAX_LISTED", "MAX_LISTED_BYTES", "OWED_S", "MARGIN_S", "ENVELOPE"]

# One checkpoint lists at most this much. The exporter must be able to serve
# two checkpoints' events at once while it moves from one to the next, and
# twice this is inside one channel's caps (2,000 events, 4 MiB).
MAX_LISTED = 990
MAX_LISTED_BYTES = 2 << 20
OWED_S = 72 * 3600  # an acknowledged post never seen on the mirror is dropped after this
MARGIN_S = 2 * 86400  # below the reader's retention, so no listed thread ages out on a reader mid-interval
ENVELOPE = 600  # bytes allowed for an event's id, key, signature and tags around its text
MAX_KEY_BYTES = 200


class KeyFileError(ValueError):
    """The checkpoint key file cannot be used. The message never holds the key."""


def read_key(path) -> str:
    """The checkpoint secret key (64 hex) from ``path``: an nsec or 64 hex in
    a regular file owned by this user that no one else can read. The checks
    run on the open file, so the file checked is the file read."""
    path = os.fspath(path)
    if not os.path.isabs(path):
        raise KeyFileError(f"checkpoint key file {path}: not an absolute path")
    try:
        # O_NONBLOCK: a FIFO with no writer must fail the checks below, not hang the run
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
    except OSError as e:
        raise KeyFileError(f"checkpoint key file {path}: {e.strerror}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise KeyFileError(f"checkpoint key file {path}: not a regular file")
        if st.st_uid != os.geteuid():
            raise KeyFileError(f"checkpoint key file {path}: not owned by the user running the poster")
        if st.st_mode & 0o077:
            raise KeyFileError(f"checkpoint key file {path}: readable by others (chmod 600)")
        data = os.read(fd, MAX_KEY_BYTES + 1)
    finally:
        os.close(fd)
    if len(data) > MAX_KEY_BYTES:
        raise KeyFileError(f"checkpoint key file {path}: too long to be a key")
    try:
        text = data.decode("ascii").strip()
    except UnicodeDecodeError:
        text = ""
    if text.startswith("nsec1"):
        try:
            return nostr.nsec_to_hex(text)
        except ValueError:
            pass
    elif nostr._is_hex(text, 32) and 1 <= int(text, 16) < nostr.N:
        return text
    raise KeyFileError(f"checkpoint key file {path}: not a secret key (an nsec or 64 hex characters)")


def keygen(path) -> str:
    """Create the key file (mode 600, never replacing one) and return the npub."""
    path = os.fspath(path)
    if not os.path.isabs(path):
        raise KeyFileError(f"checkpoint key file {path}: not an absolute path")
    sec, pub = nostr.keygen()
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        raise KeyFileError(f"checkpoint key file {path}: exists; not replacing a key") from None
    except OSError as e:
        raise KeyFileError(f"checkpoint key file {path}: {e.strerror}") from None
    with os.fdopen(fd, "w", encoding="ascii") as f:
        os.fchmod(f.fileno(), 0o600)
        f.write(nostr.nsec(sec) + "\n")
    return nostr.npub(pub)


# ---------------------------------------------------------------- owed events

def _say(msg: str) -> None:
    print(f"aitools-alerts-poster: {msg}", file=sys.stderr)


def _times_ok(v) -> bool:
    return isinstance(v, list) and len(v) == 2 and all(type(t) is int for t in v)


def _entry_ok(o) -> bool:
    return (isinstance(o, dict) and set(o) - {"renewal"} == {"id", "bytes", "since", "root"} and nostr._is_hex(o["id"], 32)
            and type(o["bytes"]) is int and o["bytes"] >= 0 and type(o["since"]) is int
            and (o["root"] is None or nostr._is_hex(o["root"], 32))
            and ("renewal" not in o or (_times_ok(o["renewal"]) and o["root"] is not None)))


def init_owed(path) -> None:
    """Create the record for a new checkpoint key (checkpoint-keygen): nothing
    is owed and signing may start at once. Never replaces an existing one."""
    if not os.path.exists(path):
        save_owed(path, {"last_seq": 0, "owed": [], "hold_until": 0, "gone": {}})


def load_owed(path, now: int) -> dict:
    """``{"last_seq": int, "owed": [{"id", "bytes", "since", "root"}],
    "hold_until": int, "gone": {id: since}}``. ``gone``: events the poster
    holds that the mirror has stopped serving, and since when (settle_gone).

    The record is the only memory of what the relay acknowledged. If it is
    missing or unreadable, that memory is gone: the poster cannot know which
    posts it still owes, so it signs nothing for OWED_S (``hold_until``), the
    time after which any debt would have been given up anyway. Members read
    stale meanwhile, which is the truth. A new key starts with ``init_owed``
    and no hold."""
    try:
        with open(path, "rb") as f:
            rec = json.loads(f.read(8 << 20).decode("utf-8"))
        ok = (isinstance(rec, dict) and set(rec) == {"last_seq", "owed", "hold_until", "gone"}
              and type(rec["last_seq"]) is int and 0 <= rec["last_seq"] <= cpt.MAX_SEQ
              and type(rec["hold_until"]) is int and isinstance(rec["owed"], list)
              and all(_entry_ok(o) for o in rec["owed"]) and isinstance(rec["gone"], dict)
              and all(nostr._is_hex(k, 32) and type(v) is int for k, v in rec["gone"].items()))
    except FileNotFoundError:
        ok, why = False, "is missing"
    except (OSError, ValueError, RecursionError):
        ok, why = False, "is unreadable"
    else:
        why = "is malformed"
    if not ok:
        _say(f"checkpoint state {path} {why}: what the relay acknowledged is not known, "
             f"so no checkpoint is signed for {OWED_S // 3600} hours")
        return {"last_seq": 0, "owed": [], "hold_until": int(now) + OWED_S, "gone": {}}
    return rec


def save_owed(path, rec: dict) -> None:
    write_json(path, rec)


def record_sent(path, event_id, text_bytes: int, root, now: int, renewal=None) -> None:
    """Write down, at once, that the relay acknowledged ``event_id``: the
    poster owes it to every checkpoint until it has seen it on the mirror.
    Called from the send path, before the journal drops the item, so a run
    that then fails its pull or dies has still recorded it. ``root``: the
    thread root the post replied to, or None. ``renewal``: the
    (confirmed_at, checked_at) of the claim a reply carries when a reader
    takes it as a renewal of that thread (gtw9), else None. Raises OSError
    when the record cannot be written: the caller must then not sign a
    checkpoint."""
    if not nostr._is_hex(event_id, 32):
        return
    rec = load_owed(path, now)
    if all(o["id"] != event_id for o in rec["owed"]):
        root = root if nostr._is_hex(root, 32) else None
        rec["owed"].append({"id": event_id, "bytes": int(text_bytes) + ENVELOPE, "since": int(now), "root": root,
                            **({"renewal": [int(t) for t in renewal]} if renewal and root else {})})
    save_owed(path, rec)  # also when nothing was added: a hold that load_owed began must reach the disk


def renewals_of(ev: dict, m) -> list:
    """The (confirmed_at, checked_at) pairs a reader counts as renewals of its
    thread for one relay-bot reply (gtw9): its claim's, when the claim is well
    formed, of a level and checked no later than the event is dated
    (``pull._renewal``); and the event's own date twice when its block names a
    level (``pull.threads_from``). Empty for any other event."""
    if pull._thread_ref(ev) is None or manifest.role_of(m, ev["pubkey"]) != "relay-bot":
        return []
    rn = pull._renewal(ev, "relay-bot")
    out = [] if rn is None else [(rn[1], rn[2])]
    named = (pull._patch(ev["content"]) or {}).get("level")
    if isinstance(named, str) and named in pull._RANK:
        out.append((ev["created_at"], ev["created_at"]))
    return out


def _later(events, m) -> dict:
    """Thread root -> every renewal pair its replies among ``events`` carry."""
    out: dict[str, list] = {}
    for ev in events:
        for pair in renewals_of(ev, m):
            out.setdefault(pull._thread_ref(ev), []).append(pair)
    return out


def _redundant(pairs, root, later: dict) -> bool:
    """Each of ``pairs`` is matched by a renewal of the thread in ``later`` that
    confirms and checks no earlier: a reader that lacks them loses nothing."""
    return all(any(c >= p[0] and k >= p[1] for c, k in later.get(root, ())) for p in pairs)


def _frontier(replies, m) -> list:
    """The replies of one thread that carry a renewal no other of them makes
    redundant: what a checkpoint must list with the root (one event per pair)."""
    first: dict[tuple, dict] = {}
    for ev in sorted(replies, key=lambda e: e["id"]):
        for pair in renewals_of(ev, m):
            first.setdefault(pair, ev)
    top = [p for p in first if not any(q != p and q[0] >= p[0] and q[1] >= p[1] for q in first)]
    return list({first[p]["id"]: first[p] for p in top}.values())


def _alone(ev: dict, m) -> bool:
    """A relay-bot reply that is a renewal and gives a reader nothing else: it has no
    block and is no translation (``pull.threads_from`` takes its claim and reads no
    more of it)."""
    return (bool(renewals_of(ev, m)) and pull._patch(ev["content"]) is None
            and not pull._first_line(ev["content"]).startswith("lang:"))


def _tops(pairs) -> frozenset:
    """The (confirmed_at, checked_at) pairs no other of them is at least equal to in both."""
    pairs = set(pairs)
    return frozenset(p for p in pairs if not any(q != p and q[0] >= p[0] and q[1] >= p[1] for q in pairs))


def slim(events, m) -> list:
    """One thread's events as a checkpoint lists them (65xv): without each reply that
    is a renewal alone (``_alone``) and that another renewal of the thread makes
    redundant (``_frontier``). A renewed thread gains such a reply every few days for
    as long as it is renewed; listed whole, a year of threads would not fit.

    Always kept: the thread's newest event, whatever it is, because a reader's
    retention counts from the newest event it holds and a new reader holds only
    what is listed. And the reader's code is the judge: the kept events are returned
    only when ``pull.threads_from`` builds from them the thread it builds from all of
    them, equal in every field but ``renewals`` and with the same renewals that no
    other makes redundant. ``_frontier`` does not know which claims a reader counts
    (one that names an id the thread never held is none); when it chose wrongly the
    two threads differ and the thread is listed whole. So are events with no root
    among them."""
    events = list(events)
    if not any(pull._thread_ref(e) is None for e in events):
        return events
    keep = {e["id"] for e in _frontier([e for e in events if pull._thread_ref(e) is not None], m)}
    keep.add(max(events, key=lambda e: (e["created_at"], e["id"]))["id"])
    kept = [e for e in events if e["id"] in keep or not _alone(e, m)]
    if len(kept) == len(events):
        return events
    return kept if _reads_alike(kept, events, m) else events


def _reads_alike(some, events, m) -> bool:
    """Whether a reader builds from ``some`` the threads it builds from ``events``
    (``pull.threads_from``): equal in every field but ``renewals`` (its products and
    actions, what a source check is asked with, its translations), and with the same
    renewals that no other makes redundant. False when the reader's code raises."""
    def view(evs):
        return [replace(t, renewals=tuple(sorted(_tops((c, k) for c, k, _ in t.renewals))))
                for t in pull.threads_from(evs, m)]
    try:
        return view(some) == view(events)
    except Exception:  # noqa: BLE001 - whatever the events hold, they do not read alike
        return False


def _core(events, key, m, old: bool) -> list:
    """What a thread on the must-list is listed with at the least (65xv): its root,
    every curator reply, every relay-bot reply that names a level, and the renewals no
    other makes redundant; with its newest event when all of those are ``old`` (the
    reader's retention sees only listed events). Since gtw9 it was the root, the
    curator replies and the frontier, which left out a raise that a later renewal made
    redundant by its date: a new reader showed the level before it. And it left out
    every other relay-bot reply, a wider range or a translation among them. So this
    set is used only when a reader builds from it the very thread it builds from all
    the events (``_reads_alike``): what is left out is then replies a reader ignores
    and renewals another covers. Otherwise the set is ``slim``'s, all of which must
    fit, or nothing is signed."""
    replies = [e for e in events if e["id"] != key]
    core = {e["id"]: e for e in events if e["id"] == key}
    for e in replies:
        named = (pull._patch(e["content"]) or {}).get("level")
        if manifest.role_of(m, e["pubkey"]) == "curator" or (isinstance(named, str) and named in pull._RANK):
            core[e["id"]] = e
    core.update((e["id"], e) for e in _frontier(replies, m))
    if old(core.values()):
        newest = max(events, key=lambda e: (e["created_at"], e["id"]))
        core[newest["id"]] = newest
    if _reads_alike(list(core.values()), events, m):
        return list(core.values())
    # z3bp: a withdrawal names no level, and a reader keeps its reply as the first word of
    # the levels above it (``pull._Hold.word``). Taken only when the thread does not read
    # alike without them: a withdrawal a later raise made obsolete is still left out.
    # Then each is left out again where the thread still reads alike without it: one a raise
    # made obsolete, or one said again between the first and the newest, is not put on the
    # must-list beside those that count.
    gone = [e for e in replies if e["id"] not in core and manifest.role_of(m, e["pubkey"]) != "curator"
            and pull.wire.is_withdrawal(pull._patch(e["content"]) or {})]
    core.update((e["id"], e) for e in gone)
    if not gone or not _reads_alike(list(core.values()), events, m):
        return slim(events, m)
    for e in gone:
        rest = [x for x in core.values() if x["id"] != e["id"]]
        if _reads_alike(rest, events, m):
            del core[e["id"]]
    return list(core.values())


def lapsed(events, m, now: int, channels=None) -> set:
    """The roots, among ``events``, of threads a reader of exactly these events
    would decay at ``now`` although the poster never said so (gtw9). The
    threads are built and taken as they stand by the reader's own code
    (``pull.threads_from``, ``pull.standing``), so what counts as a renewal (a
    claim that names an id the thread has held, a level reply the reader
    accepts), and whether a curator's hold is in force, are the reader's
    answers. A thread is lapsed when it can decay (its root carries a claim,
    no hold, not retracted) and its renewals no longer keep standing the level
    the bot last published: the reader's level, or the lower one the bot has
    offered since. They are left out of the checkpoint, whatever the reason
    the renewal or the level reply is not there: a send that failed, a channel
    one reply never reached, a lost ledger or state file, a mirror that hid
    it. A thread the checkpoint does not list keeps its level on a reader. At
    notice the thread is listed and leaves readers: that is the one decay the
    poster intends (it posts every step above it before the level's life
    ends). So is a thread whose standing offer is the relay bot's withdrawal
    (kk2q): the poster renews and steps nothing there. Raises when the ruleset cannot be loaded: readers with a sound one
    would expire what this could not judge, so nothing is signed."""
    from aitools_alerts import ruleset
    channels = pull.channel_ids() if channels is None else channels
    rs = ruleset.load()
    usable = [ev for ev in events if manifest.role_of(m, ev["pubkey"]) is not None
              and pull._bound(ev, channels) and ev["created_at"] <= now]
    out = set()
    for t in pull.threads_from(usable, m):
        t = pull.standing(t, now)
        if t.retracted or t.enrolled_at is None or t.curated or t.adv.expires_at is not None:
            continue
        if t.offered == pull.WITHDRAWN:
            # kk2q: the bot's last word is the withdrawal, below notice. The poster renews
            # and steps nothing there, so the thread is listed and leaves readers, as one
            # at notice does. Unlisted, a member's wait for the reply would start over.
            continue
        level = t.adv.level
        if t.offered in pull._RANK and pull._RANK[t.offered] < pull._RANK[level]:
            level = t.offered
        if level != rs.levels[0] and rs.level_at(level, [(c, k) for c, k, _ in t.renewals], now) != level:
            out.add(t.root_id)
    return out


def answered(root, t: int, u: int, events, m, channels=None) -> bool:
    """Whether ``events`` hold what stands in for the level reply the ledger records for
    the thread under ``root`` (ai-tools-alerts#p93w). The state file that remembered the
    reply was lost; the ledger keeps ``t``, the start of the run that first attempted it,
    and ``u``, the start of the run that recorded it (a later run when it was sent again).
    The reply is dated from ``t`` on and was sent before any run after ``u`` began. So:
    a relay-bot reply to ``root`` whose block names a level (a reader counts it from its
    own date, ``renewals_of``) dated at or after ``t``: the reply, or a later one. Or
    ``root`` itself is a relay-bot event dated at or after ``t``: a copy the change made
    in another channel, which states the level in its own block and has no level reply
    under it. Or a renewal the reader counts for that thread, confirmed after ``u``: the reader that
    lacks the level reply loses no life by it. Which renewals count is the reader's
    answer (``pull.threads_from``): a claim about an id the thread never held is none.
    A renewal confirmed earlier, whatever it checked since, may be older than the reply
    and does not count. A reply dated before ``t`` (the clock was set back before it was
    sent) is not recognised: the root stays out, which is the safe side."""
    channels = pull.channel_ids() if channels is None else channels
    mine = [ev for ev in events if (ev["id"] == root or pull._thread_ref(ev) == root)
            and manifest.role_of(m, ev["pubkey"]) is not None and pull._bound(ev, channels)]
    for ev in mine:
        named = (pull._patch(ev["content"]) or {}).get("level")
        if (manifest.role_of(m, ev["pubkey"]) == "relay-bot" and ev["created_at"] >= t
                and (ev["id"] == root or (isinstance(named, str) and named in pull._RANK))):
            return True
    return any(c > u for th in pull.threads_from(mine, m) if th.root_id == root for c, _, _ in th.renewals)


def settle_owed(owed: list, present, now: int, later: dict | None = None) -> tuple[list, int, set]:
    """The owed list after looking at the mirror, how many entries were
    given up, and the thread roots to leave out of checkpoints. An entry
    stays until its id is in ``present`` (the ids the poster now holds from
    the mirror); it is given up only after OWED_S. Nothing is dropped for
    lack of room: ``window`` refuses instead.

    A renewal (an entry with ``renewal``) is not given up at OWED_S (gtw9):
    a checkpoint that lists the root without it would let every reader decay
    the alert, which is what a mirror hiding it wants. It stays owed, off the
    must-list, and its thread is left out of checkpoints (``suppress``) until
    the poster holds it or a renewal of the thread that makes it redundant
    (``later``: ``_later`` of the poster's copy)."""
    later = later or {}
    live = [o for o in owed if o["id"] not in present
            and not ("renewal" in o and _redundant([o["renewal"]], o["root"], later))]
    late = [o for o in live if o["since"] <= now - OWED_S]
    kept = sorted((o for o in live if o not in late or "renewal" in o), key=lambda o: (o["since"], o["id"]))
    return kept, len(late) - sum("renewal" in o for o in late), {o["root"] for o in late if "renewal" in o}


def settle_gone(gone: dict, held: dict, served, now: int, m) -> tuple[dict, set, set]:
    """Events the poster holds (``held``, id -> event) that the mirror no
    longer serves (``served``: ids of the validly signed events in the channel
    files just fetched): (since when each has been missing, the ids to give
    up, the thread roots to leave out of checkpoints).

    The poster keeps listing a missing event, so readers refuse the mirror and
    read stale: that is how a relay that drops a post is noticed. After OWED_S
    it must end, or a post that was truly deleted would keep every reader
    stale for as long as the poster remembers it. How it ends depends on what
    is missing. A root or an ordinary reply is given up: removed from the
    poster's copy. A curator reply is never given up, because a checkpoint
    with the root and without that reply would certify the alert as it stood
    before the correction, a retracted alert as live. Its whole thread is
    left out of checkpoints instead, for as long as the reply is missing:
    new members do not see the thread; members who hold the correction keep it.
    So is the thread of a relay-bot renewal (``renewals_of``, gtw9), in a
    thread whose root carries a claim, that no served renewal makes redundant: listed without it, the alert would decay
    on every reader. Once a later renewal is served it is given up like any reply."""
    missing = set(held) - set(served)
    since = {i: gone.get(i, int(now)) for i in missing}
    late = {i for i, t in since.items() if t <= now - OWED_S}
    later = _later((held[i] for i in held if i in served), m)

    def enrolled(root) -> bool:  # its root carries a claim: readers compute its life (pull.threads_from)
        ev = held.get(root)  # a root given up for missing may come back: its renewals are kept for it
        return ev is None or (manifest.role_of(m, ev["pubkey"]) == "relay-bot"
                              and pull._renewal(ev, "relay-bot") is not None)
    fixes = {i for i in late if pull._thread_ref(held[i]) is not None
             and (manifest.role_of(m, held[i]["pubkey"]) == "curator"
                  or (enrolled(pull._thread_ref(held[i])) and (rn := renewals_of(held[i], m))
                      and not _redundant(rn, pull._thread_ref(held[i]), later)))}
    drop = late - fixes
    suppress = {pull._thread_ref(held[i]) for i in fixes}
    return {i: t for i, t in since.items() if i not in drop}, drop, suppress


# ---------------------------------------------------------------- the window

def _size(ev: dict) -> int:
    """An event's bytes in a channel file, as the exporter measures them."""
    return len(json.dumps(ev, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) + 1


def window(events, m, owed: list, now: int, channels=None, suppress=frozenset()):
    """The ids one checkpoint lists, from ``events`` (the poster's verified
    copy of the mirror) and the owed entries, within MAX_LISTED events and
    MAX_LISTED_BYTES; or None when what MUST be listed does not fit, in which
    case no checkpoint may be signed.

    Must be listed: the owed ids; and, for every eligible thread that has a
    curator reply or an owed reply, what ``_core`` gives: its root, every
    curator reply (a curator reply is how an alert is retracted, lowered or
    corrected: no traffic a reader ignores may push one out), every reply
    that names a level and the renewals that keep it standing, when a reader
    builds the whole thread from those, else the thread as ``slim`` gives it.
    Then threads as ``slim``
    gives them (65xv: whole but for the renewals another makes redundant, a
    set the reader's code builds the whole thread from), newest first; a
    thread that does not fit so is skipped and the next is tried. A plain
    root with no correction is not in the must-list: a year of daily digests
    must not by itself fill it.

    Eligible: the thread's newest event is not older than the reader's
    retention less MARGIN_S. Events dated after ``now`` (the signing time) are never listed. A
    skipped thread whose listed events are all older than that line also has
    its newest event listed, so the reader's retention, which sees only
    listed events, keeps them. ``suppress``: thread roots to leave out whole
    (see settle_gone)."""
    channels = pull.channel_ids() if channels is None else channels
    usable = {ev["id"]: ev for ev in events if manifest.role_of(m, ev["pubkey"]) is not None
              and pull._bound(ev, channels) and ev["created_at"] <= now}
    threads: dict[str, list[dict]] = {}
    for ev in usable.values():
        key = pull._thread_ref(ev) or ev["id"]
        if key not in suppress:
            threads.setdefault(key, []).append(ev)
    cutoff = now - pull.RETENTION_S + MARGIN_S

    def newest(key):
        return max(threads[key], key=lambda e: (e["created_at"], e["id"]))
    # A thread an owed reply belongs to is listed whatever its age: the owed
    # reply, once members have it, keeps the thread inside their retention, so
    # its root must come with every curator reply the poster knows.
    owed_roots = {o["root"] for o in owed if o["root"] in threads}
    order = sorted((k for k in threads if newest(k)["created_at"] >= cutoff or k in owed_roots),
                   key=lambda k: (newest(k)["created_at"], newest(k)["id"]), reverse=True)
    out: dict[str, None] = {}  # insertion-ordered set of ids
    used = {"n": 0, "bytes": 0}

    def take(ids_sizes) -> bool:
        fresh = list({i: b for i, b in ids_sizes if i not in out}.items())  # an id once, however often named
        if used["n"] + len(fresh) > MAX_LISTED or used["bytes"] + sum(b for _, b in fresh) > MAX_LISTED_BYTES:
            return False
        used["n"] += len(fresh)
        used["bytes"] += sum(b for _, b in fresh)
        out.update((i, None) for i, _ in fresh)
        return True

    def sized(evs):
        return [(e["id"], _size(e)) for e in evs]
    must = [(o["id"], o["bytes"]) for o in owed]
    for key in order:
        fixes = [e for e in threads[key] if e["id"] != key and manifest.role_of(m, e["pubkey"]) == "curator"]
        if not fixes and key not in owed_roots:
            continue
        # Root and corrections may all be old while other replies keep the thread alive:
        # its newest event is then listed with them (``_core``), unless an owed reply will.
        core = _core(threads[key], key, m,
                     lambda evs, key=key: key not in owed_roots and all(e["created_at"] < cutoff for e in evs))
        must += sized(core)
    if not take(must):
        return None
    for key in order:
        take(sized(slim(threads[key], m)))  # or (too large) only what is already listed
    return list(out)


def next_seq(now: int, last_seq: int, published_seq: int = 0) -> int:
    """The signing time in seconds, or one more than the highest number known
    to be used (this poster's last, and the published checkpoint's when this
    key signed it) when that is not lower: never a number twice, also within
    one second, and also after the poster's own count was lost."""
    return max(int(now), int(last_seq) + 1, int(published_seq) + 1)


# ---------------------------------------------------------------- one run

FULL = "state limit reached: new events not stored"  # pull's error when the store is at its limit


def run_checkpoint(config, now: int, *, ssh=None, fetch=None, root: str = TRUST_ROOT_PUBKEY,
                   suppress=frozenset(), clock=None, changes=(), known=frozenset()) -> str:
    """Sign and deliver this run's checkpoint; returns the summary token:
    ``off`` (not configured), ``no-mirror`` (the pull failed), ``no-certificate``
    (no usable certificate names this key), ``too-large`` (what must be listed
    does not fit: nothing is signed), ``sent`` or ``failed``, with
    ``,owed_dropped=N`` appended when acknowledged posts were given up, and
    ``,foreign=N`` while N relay-bot events this poster did not sign are in its copy
    of the mirror (m729): they are in no checkpoint.
    ``suppress``: thread roots the caller will not vouch for in this checkpoint
    (gtw9: a renewal that was due could not be delivered). ``known``: the event ids
    the ledger and the journal record as this poster's; with the ids its own served
    checkpoint lists and the owed ones they start the sent record when it has not
    been started (``sent.check``), and are not used otherwise.

    ``now`` is when the run began. ``clock`` (p93w): the clock the run's posts were
    stamped with, read once here; the later of the two is the signing time, and from
    here on everything is judged by it and the checkpoint is dated with it: the hold
    after a lost state, the mirror pull, the certificate, what is given up after
    OWED_S, ``lapsed``, the window and the number. One thing keeps the run's start:
    what ``settle_owed`` may settle (the comment at its call says why). None: the signing time is ``now``.
    The date is never raised to a post's date: after a clock set back that would date
    the checkpoint ahead of the true time, which readers refuse.

    ``changes`` (p93w): ``(root, t, u)`` for each thread root whose level reply the
    ledger records from before the state file was lost (``Run.level_changes``). The
    root is left out until the poster's copy holds what ``answered`` asks for."""
    from aitools_alerts.poster import transport, translate
    if config.checkpoint_key_file is None or config.relay_put_wrapper is None or config.relay_ssh_host is None:
        return "off"
    start = int(now)
    now = start if clock is None else max(start, int(clock()))
    rec = load_owed(config.owed_state, now)
    if now < rec["hold_until"]:  # the record of what is owed was lost: see load_owed
        save_owed(config.owed_state, rec)
        return "held"
    sec = read_key(config.checkpoint_key_file)
    pub = nostr.pubkey_gen(bytes.fromhex(sec)).hex()
    get = fetch or pull.default_fetch
    base = config.translate_mirror_url if config.translate_mirror_url.endswith("/") \
        else config.translate_mirror_url + "/"
    st = State.load(config.mirror_dir)

    def read_mirror():
        """Everything read from the mirror, under one wall-clock bound: a mirror that
        drips bytes must not hold the run, and the ledger lock, past it."""
        seen = {}

        def keep(url, *a):
            seen[url.rsplit("/", 1)[1]] = body = get(url, *a)
            return body
        res = pull.fetch(base, st, fetch=keep, root_pubkey=root, now=now, checkpoint=False)
        docs = {name: seen.get(name) for name in pull.FILES}
        for name in ("checkpoint-key.json", "checkpoint.json"):
            try:
                docs[name] = get(base + name)
            except Exception:  # noqa: BLE001 - not served or unreachable: there is none
                docs[name] = None
        return res, docs
    try:
        res, docs = translate.bounded(read_mirror, 120)
    except (translate.CallError, ValueError, OSError):
        return "no-mirror"
    m = st.manifest
    if res.error == FULL and m is not None and st.manifest_root == root:
        # m729: foreign events kept from earlier pulls must not hold the store at its limit.
        # They are removed and the pull is made once more (one export alone cannot fill it).
        # A record not yet started is started here from the ledger and the owed list alone
        # (no served checkpoint has been read yet): the strict side, and the only way on.
        strays = sent.check(config.sent_state, st.events.values(), m, now,
                            adopt={o["id"] for o in rec["owed"]} | set(known))
        if strays:
            st.accept(root, m, {i: e for i, e in st.events.items() if i not in strays})
            st.save_events()
            try:
                res, docs = translate.bounded(read_mirror, 120)
            except (translate.CallError, ValueError, OSError):
                return "no-mirror"
            m = st.manifest
    if res.error is not None or m is None or st.manifest_root != root:
        return "no-mirror"

    def served(url):
        data = docs[url.rsplit("/", 1)[1]]
        if data is None:
            raise OSError("not served")
        return data
    cert = pull._choose_cert(m, root, now, None, [(served, base)])
    if cert is None or cpt.cert_problem(cert, m, now) is not None or cert.checkpoint_key != pub:
        return "no-certificate"
    published, listed = 0, set()
    try:  # the number of the checkpoint the mirror serves, when this key signed it: a floor for ours
        cp = cpt.load_checkpoint(served(base + "checkpoint.json"))
        if cpt.verify_checkpoint(cp, cert):
            published = cp.seq
            # m729: and what this poster last vouched for, to start the sent record from. Only
            # the checkpoint this poster signed last (none numbered below its own count), of
            # the current manifest and still fresh: an older one, served again after the record
            # was lost, must not bring back what later checkpoints left out.
            if (cp.seq >= rec["last_seq"] and cpt.checkpoint_problem(cp, m, now) is None
                    and now <= cpt.fresh_until(cp)):
                listed = set(cp.events)
    except (OSError, cpt.CheckpointError):  # none served or malformed: no floor from it
        pass
    # What the mirror serves right now: the events in the fetched files whose own signature
    # verifies. The stored copy is no evidence (the pull keeps a stored event when the mirror
    # sends a broken copy of it), and a bare id is not an event a reader could take.
    serving = set()
    for name in pull.FILES:
        try:
            serving |= {e["id"] for e in json.loads(docs[name])["events"] if nostr.verify_event(e)}
        except (TypeError, ValueError, KeyError, AttributeError, RecursionError):
            return "no-mirror"
    # m729: the relay-bot events this poster did not sign. Everything below reads the copy
    # without them (``mine``): none is listed, none makes a real renewal redundant, none
    # counts as a level reply or a renewal in ``lapsed``.
    foreign = sent.check(config.sent_state, st.events.values(), m, now,
                         adopt={o["id"] for o in rec["owed"]} | set(known) | listed)
    mine = {i: e for i, e in st.events.items() if i not in foreign}
    gone, give_up, hidden_gone = settle_gone(rec["gone"], mine, serving, now, m)
    suppress = set(suppress) | hidden_gone
    strays = foreign - serving  # no longer served: not kept, so they cannot fill the store
    if give_up or strays:  # missing for OWED_S: no longer the poster's to vouch for
        st.accept(root, m, {i: e for i, e in st.events.items() if i not in give_up and i not in strays})
        st.save_events()
        mine = {i: e for i, e in mine.items() if i not in give_up}
    rec = {**rec, "gone": gone}
    # An acknowledged post stays owed until the poster holds it dated before this run
    # began: a post of this run is owed, and so on the must-list, in this run's
    # checkpoint even when the mirror already shows it. Settled at once it would be an
    # ordinary thread, which ``window`` leaves out when it does not fit whole (p93w). The
    # same for the renewals that may replace an owed one: a level reply of this run, owed
    # with the run's time, is not made redundant by its own date.
    # gtw9: a renewal neither the mirror nor a later renewal has replaced keeps its thread out.
    # Strictly before: stamps are whole seconds, and a post sent in the run's first second
    # is a post of this run.
    before = [e for e in mine.values() if e["created_at"] < start]
    owed, dropped, hidden = settle_owed(rec["owed"], {e["id"] for e in before}, now, _later(before, m))
    suppress = suppress | hidden
    # p93w: and no root whose level reply was forgotten with a lost state file, until it is held.
    seen = [e for e in mine.values() if e["created_at"] <= now]
    suppress = suppress | {r for r, t, u in changes if r in mine and not answered(r, int(t), int(u), seen, m)}
    # m729: nor a reply still owed to a thread whose root is foreign (it stays owed until its time runs out)
    listable = [o for o in owed if not ("renewal" in o and o["since"] <= now - OWED_S) and o["root"] not in foreign]
    # gtw9: and no root a reader of the poster's own copy would decay unasked (``lapsed``).
    suppress = suppress | lapsed(mine.values(), m, now)
    tail = ((f",owed_dropped={dropped}" if dropped else "") + (f",gone_dropped={len(give_up)}" if give_up else "")
            + (f",threads_suppressed={len(suppress)}" if suppress else "") + (f",foreign={len(foreign)}" if foreign else ""))
    # a foreign id as a thread root: the thread is left out whole, a curator's reply to it too
    ids = window(mine.values(), m, listable, now, suppress=suppress | foreign)
    if ids is None:
        save_owed(config.owed_state, {**rec, "owed": owed})
        _say(f"checkpoint not signed: {len(owed)} owed posts and the curator replies do not fit one checkpoint")
        return "too-large" + tail
    seq = next_seq(now, rec["last_seq"], published)
    save_owed(config.owed_state, {**rec, "last_seq": seq, "owed": owed})  # the number is used up before it is sent
    event = cpt.build_checkpoint(sec, m, seq, ids, int(now))
    del sec
    ok, detail = transport.put("checkpoint", json.dumps(event, separators=(",", ":")).encode("utf-8"), ssh,
                               host=config.relay_ssh_host, wrapper=config.relay_put_wrapper)
    if not ok:
        _say(f"checkpoint not delivered ({detail})")
    return ("sent" if ok else "failed") + tail
