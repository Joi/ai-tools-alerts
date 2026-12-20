#!/usr/bin/env python3
"""Export the ai-tools alert channels to the static mirror (Task C1).

Runs on the relay VM from a checkout of ai-tools-alerts (the systemd user
timer in this directory, every 5 minutes):

    python3 -I mirror/export_mirror.py --channels spec/channels.json \\
        --manifest trust/manifest.json --out ~/alerts-mirror

For each channel in spec/channels.json it reads the channel's events from the
relay's PostgreSQL with one psql query, re-verifies every event's id and
BIP-340 signature and drops (and counts) the failures, keeps only kind 9
(NIP-29 group chat message) events signed by a poster in the current
manifest, then writes feed.json, critical.json,
feed.atom, index.html, manifest.json and root.pub (the checkout's
trust/root.pub, refused unless it is the pinned root) into --out, and, with
--checkpoint-key and --inbox, checkpoint-key.json (the root's certificate for
the checkpoint key, from the checkout) and checkpoint.json (the feed
checkpoint the poster signed on its own machine and mirror-put stored in the
inbox), each only after verifying it and the checkpoint only when every event
it lists is in this export (see publish_trust), each to a
temp file in that directory and then os.replace. Nothing is written unless
every channel read and the manifest check succeed, so a failed run leaves the
previous files served.

When spec/catalog-channel.json exists in the checkout (or --catalog names one),
the catalog channel's newest events go to catalog.json (ai-tools-alerts#q03f),
written after every other file: bound to the catalog channel id alone, so no
catalog event is ever in feed.json or critical.json, and never in the
checkpoint, which released readers require to list only events of those two
files. Any catalog failure, a bad catalog file included, leaves the previous
catalog.json and changes nothing else: the summary says catalog=skipped.

Exit codes: 0 written, 1 refused or a read failed (nothing written), 2 usage.
Standard library plus this repo's aitools_alerts package only.
"""

import argparse
import html
import json
import os
import re
import shlex
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import xml.etree.ElementTree as ET
from collections import Counter
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from aitools_alerts import TRUST_ROOT_PUBKEY, nostr, pull, schema  # noqa: E402
from aitools_alerts import checkpoint as cpt  # noqa: E402
from aitools_alerts import manifest as mf  # noqa: E402
from aitools_alerts.state import State  # noqa: E402

QUERY = (
    "SELECT json_build_object('id',encode(id,'hex'),'pubkey',encode(pubkey,'hex'),"
    "'created_at',extract(epoch from created_at)::bigint,'kind',kind,'tags',tags,"
    "'content',content,'sig',encode(sig,'hex')) FROM events "
    "WHERE channel_id = '{channel_id}' AND deleted_at IS NULL ORDER BY created_at"
)
CATALOG_QUERY = QUERY.replace("ORDER BY created_at", "ORDER BY created_at DESC LIMIT {limit}")
CATALOG_SPEC = REPO / "spec" / "catalog-channel.json"
DEFAULT_PSQL = ["docker", "exec", "buzz-prod-postgres-1", "psql", "-U", "buzz", "-d", "buzz", "-At", "-c"]
PSQL_TIMEOUT = 120
# The unit's TimeoutStartSec is 5 minutes and the timer fires every 5: the catalog
# starts only while the export is this young, and its query has a shorter timeout,
# so it never holds the alert export into the next run (q03f).
CATALOG_START_BUDGET = 150
CATALOG_PSQL_TIMEOUT = 45
CATALOG_RUN_BUDGET = 75  # the whole catalog step, query to fsync: 150 + 75 s < the unit's 5 minutes
CATALOG_MAX_READ = 24 << 20  # bytes of psql output the catalog accepts
DEFAULT_MIRROR_URL = "https://buzz.ai-tools.md/alerts/"
ROOT_PUB = REPO / "trust" / "root.pub"  # published beside manifest.json: a second origin for the root
NIP01_KEYS = ("id", "pubkey", "created_at", "kind", "tags", "content", "sig")
CHANNELS = ("feed", "critical")  # exactly these: the file names A5 reads
_XML_ILLEGAL = re.compile(r"[^\t\n\r\u0020-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")
ATOM_NS = "http://www.w3.org/2005/Atom"
MALFORMED = None  # a psql line that is not JSON
CHAT_KIND = 9  # NIP-29 group chat message: the only kind posters and curators send
REPO_URL = "https://github.com/Joi/ai-tools-alerts"
# The release the README pins: a signed tag and the commit it must resolve to. A release commit
# cannot name its own hash, so these name the latest release that existed when they were written.
RELEASE_TAG = "v0.8.7"
RELEASE_COMMIT = "3bcb547c9adc625ff236192b896556e8eb0e8ca3"
PIPX_LINE = f"pipx install git+{REPO_URL}@{RELEASE_COMMIT}"  # README's, verbatim
VERIFY_URL = REPO_URL + "#verify-the-release"
RELEASE_SIGNER_FP = "SHA256:DS1FNZqf0HglC1QEQ50LS4AJny8P8MxvrHRj4vPEqaA"  # the key in trust/allowed_signers
RELAY_HOST = "buzz.ai-tools.md"
INDEX_LIMIT = 20
# The CLI refuses a channel file over 8 MiB or 10,000 events (pull.MAX_FETCH_BYTES,
# pull.MAX_EVENTS). Each file keeps its newest events within half of both, so no
# poster, however many or large its posts, can make the mirror unreadable.
MAX_CHANNEL_EVENTS = 2000
MAX_CHANNEL_BYTES = 4 << 20
URL_REFUSED = frozenset("\"'<>\\ \t\r\n")  # browsers read a backslash as a slash
ATOM_SUBTITLE = ("Security alerts for people who run AI agents on their own machines. This feed is "
                 "for humans and feed readers; agents use the aitools-alerts CLI, which verifies "
                 "each alert's signature (" + REPO_URL + ").")
ATOM_JA = {"file": "feed.ja.atom", "title": "ai-tools セキュリティアラート", "retracted": "撤回: ",
           "subtitle": ("AIエージェントを自分のマシンで動かす人のためのセキュリティアラートです。このフィードは"
                        "人とフィードリーダーのためのものです。エージェントは、各アラートの署名を検証する "
                        "aitools-alerts CLI を使ってください (" + REPO_URL + ")。")}
XML_LANG = "{http://www.w3.org/XML/1998/namespace}lang"


class ExportError(Exception):
    """A refusal or read failure: nothing is written."""


class _CatalogTimeout(BaseException):
    """The catalog step ran past CATALOG_RUN_BUDGET (raised by the alarm)."""


def _deadline(seconds):
    """Arm a real-time alarm that raises _CatalogTimeout; returns the disarm function.
    Off the main thread (no signals there) it arms nothing."""
    import signal
    import threading
    if threading.current_thread() is not threading.main_thread():
        return lambda: None

    def fire(signum, frame):
        raise _CatalogTimeout()
    old = signal.signal(signal.SIGALRM, fire)
    signal.setitimer(signal.ITIMER_REAL, seconds)

    def disarm():
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)
    return disarm


# ---------------------------------------------------------------- inputs

def load_channels(path) -> dict[str, str]:
    try:
        with open(path, encoding="utf-8") as f:
            obj = json.load(f)
    except (OSError, ValueError) as e:
        raise ExportError(f"channels file unreadable: {e.__class__.__name__}") from None
    if not isinstance(obj, dict):
        raise ExportError("channels file must be a JSON object")
    if sorted(obj) != sorted(CHANNELS):
        raise ExportError(f"channels file must name exactly {', '.join(CHANNELS)}")
    for name, cid in obj.items():
        try:
            ok = isinstance(cid, str) and str(uuid.UUID(cid)) == cid
        except ValueError:
            ok = False
        if not ok:
            raise ExportError(f"channel {name}: id is not a canonical lowercase UUID")
    return obj


def psql_reader(prefix: list[str]):
    """A reader that runs prefix + [query] per channel (argv, no shell)."""
    def read(name: str, channel_id: str, limit: int | None = None) -> list:
        """With ``limit``: the newest ``limit`` rows, returned oldest first."""
        query = QUERY.format(channel_id=channel_id) if limit is None \
            else CATALOG_QUERY.format(channel_id=channel_id, limit=int(limit))
        argv = list(prefix) + [query]
        if limit is not None:  # the catalog: its bytes are counted as they arrive (q03f)
            proc = _bounded_run(name, argv, CATALOG_PSQL_TIMEOUT, CATALOG_MAX_READ)
        else:
            try:
                proc = subprocess.run(argv, capture_output=True, text=True, timeout=PSQL_TIMEOUT)
            except subprocess.TimeoutExpired:
                raise ExportError(f"channel {name}: psql timed out after {PSQL_TIMEOUT}s") from None
            except OSError as e:
                raise ExportError(f"channel {name}: psql could not run ({e.__class__.__name__})") from None
        if proc.returncode != 0:
            raise ExportError(f"channel {name}: psql exited {proc.returncode}")
        rows = []
        # psql -At ends each row with "\n"; JSON escapes "\n" inside strings
        # but not U+0085/U+2028/U+2029, which str.splitlines() would split on.
        for line in proc.stdout.split("\n"):
            if not line.strip():
                continue
            try:
                rows.append(json.loads(line))
            except (ValueError, RecursionError):
                rows.append(MALFORMED)
        return rows if limit is None else rows[::-1]
    return read


def _bounded_run(name, argv, timeout, max_bytes):
    """Run argv and read at most max_bytes of its stdout as they arrive; past that, or
    past ``timeout`` seconds, the process is killed and ExportError raised. Stdout is
    decoded as UTF-8 only once it is whole. Returns a CompletedProcess."""
    try:
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except OSError as e:
        raise ExportError(f"channel {name}: psql could not run ({e.__class__.__name__})") from None
    timer = threading.Timer(timeout, proc.kill)
    timer.start()
    chunks, total = [], 0
    try:
        while True:
            b = proc.stdout.read1(1 << 16)
            if not b:
                break
            total += len(b)
            if total > max_bytes:
                raise ExportError(f"channel {name}: more than {max_bytes} bytes")
            chunks.append(b)
        rc = proc.wait()
        if not timer.is_alive() and rc < 0:
            raise ExportError(f"channel {name}: psql timed out after {timeout}s")
    finally:
        timer.cancel()
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        proc.stdout.close()
    return subprocess.CompletedProcess(argv, rc, b"".join(chunks).decode("utf-8"), "")


def file_reader(path):
    """A reader over a JSON object {channel name: [row, ...]} (tests, acceptance)."""
    try:
        with open(path, encoding="utf-8") as f:
            obj = json.load(f)
    except (OSError, ValueError, RecursionError) as e:
        raise ExportError(f"rows file unreadable: {e.__class__.__name__}") from None
    if not isinstance(obj, dict):
        raise ExportError("rows file must be a JSON object")

    def read(name: str, channel_id: str, limit: int | None = None) -> list:
        rows = obj.get(name)
        if not isinstance(rows, list):
            raise ExportError(f"channel {name}: no rows list in the rows file")
        return rows if limit is None else rows[-limit:] if limit > 0 else []
    return read


def published_ids(out: Path, names) -> tuple[frozenset, int]:
    """(ids of the events in the channel files already in ``out`` that were
    within the date bound when their file was written, the newest
    generated_at of those files or 0). An event an exporter without the bound
    published years ahead of its own clock is not among the ids, so it is
    judged again. An unreadable or missing file contributes nothing."""
    ids, newest = set(), 0
    for name in names:
        try:
            doc = json.loads((out / f"{name}.json").read_text(encoding="utf-8"))
            at = int(datetime.strptime(doc["generated_at"], "%Y-%m-%dT%H:%M:%SZ")
                     .replace(tzinfo=timezone.utc).timestamp())
            ids.update(e["id"] for e in doc["events"]
                       if isinstance(e["id"], str) and e["created_at"] <= at + pull.MAX_AHEAD_S)
            newest = max(newest, at)
        except (OSError, ValueError, RecursionError, KeyError, TypeError, AttributeError):
            continue
    return frozenset(ids), newest


def clean(rows, m, channel_ids, now: int, admitted=frozenset()) -> tuple[list[dict], Counter]:
    """Keep rows that are NIP-01 events whose id and signature verify, whose
    kind is 9, whose pubkey is a poster in manifest m, whose one h tag names
    an alert channel (the reader's rule, pull._bound: an event it would drop
    is not published) and whose date is not more than pull.MAX_AHEAD_S ahead of
    now. A future-dated event (counted future) would otherwise be the newest
    signed event for every released reader, hiding a frozen mirror from
    them; it stays in the relay and is published once its date has come.
    The date bound is an admission check, as in the reader: an event whose id
    is in ``admitted`` (already published) is kept whatever the clock says
    now, so a clock set back never withdraws a published retraction.

    The relay also stores NIP-29 admin events in a channel (kinds 9000-9020,
    39000-39003, 40099...), signed by the relay-bot key with no e tag: they
    are not posts, and every reader would otherwise take them for roots
    (counted other_kind). The relay is members-only and the mirror is its
    only public surface, so a member's discussion reply, and every post by a
    key the manifest no longer lists (a revoked poster), stays off the mirror
    (counted not_poster)."""
    kept, counts = [], Counter()
    for row in rows:
        if not isinstance(row, dict):
            counts["malformed"] += 1
            continue
        ev = {k: row[k] for k in NIP01_KEYS if k in row}
        if len(ev) != len(NIP01_KEYS) or not nostr.verify_event(ev):
            counts["bad_sig"] += 1
            continue
        if ev["kind"] != CHAT_KIND:
            counts["other_kind"] += 1
            continue
        if mf.role_of(m, ev["pubkey"]) is None:
            counts["not_poster"] += 1
            continue
        if not pull._bound(ev, channel_ids):
            counts["unbound"] += 1
            continue
        if ev["id"] not in admitted and ev["created_at"] > now + pull.MAX_AHEAD_S:
            counts["future"] += 1
            continue
        kept.append(ev)
    counts["kept"] = len(kept)
    return kept, counts


def _event_size(ev: dict) -> int:
    return len(json.dumps(ev, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) + 1


def cap(events: dict[str, list[dict]], m, generated_at: str, pinned=frozenset(),
        wanted=frozenset()) -> tuple[dict[str, list[dict]], dict[str, int]]:
    """Each channel's events within MAX_CHANNEL_EVENTS and, as the written
    file, MAX_CHANNEL_BYTES, in their original (query) order, with the count
    dropped per channel.

    Threads (a root and every reply marked to it, in either channel) are kept
    or dropped whole, newest thread first, across both channels together, so a
    kept root never loses the retraction, level change or patch that amends it,
    wherever that was posted. A thread that does not fit is skipped and the
    next older one is tried, so one oversized event costs only its thread.

    A skipped thread still sends its curator replies (retractions, level
    changes, patches), newest first, each as far as it fits: a CLI that cached
    the root in an earlier pull keeps every event it stored, so a correction
    must still reach it when its thread has outgrown the cap. Without the root
    the page does not show the thread.

    ``pinned``: ids the published checkpoint lists. Exactly those events are
    kept first, whatever their thread has grown to: a reader refuses a mirror
    that lacks one. ``wanted``: ids a candidate checkpoint lists; kept the
    same way when they fit the caps together with the pinned ones, else left
    to the ordinary rule (the candidate then waits; see publish_trust)."""
    def key(ev):
        return _reply_target(ev) or ev["id"]

    newest: dict[str, tuple] = {}
    for evs in events.values():
        for ev in evs:
            k = key(ev)
            newest[k] = max(newest.get(k, (0, "")), (ev["created_at"], ev["id"]))
    count = {name: 0 for name in events}
    budget = {name: MAX_CHANNEL_BYTES - len(channel_doc(name, [], generated_at)) for name in events}
    members: dict[str, dict[str, list[int]]] = {}
    for name, evs in events.items():
        for i, ev in enumerate(evs):
            members.setdefault(key(ev), {}).setdefault(name, []).append(i)
    keep = {name: set() for name in events}

    def reserve(ids, strict: bool) -> bool:
        """Keep the events with these ids. Not strict: whatever the caps say.
        Strict: only if every one fits; nothing is kept otherwise."""
        hit = {n: [i for i, ev in enumerate(evs) if ev["id"] in ids and i not in keep[n]] for n, evs in events.items()}
        size = {n: sum(_event_size(events[n][i]) for i in ix) for n, ix in hit.items()}
        if strict and any(count[n] + len(hit[n]) > MAX_CHANNEL_EVENTS or size[n] > budget[n] for n in events):
            return False
        for n, ix in hit.items():
            count[n] += len(ix)
            budget[n] -= size[n]
            keep[n].update(ix)
        return True
    reserve(pinned, strict=False)
    reserve(wanted, strict=True)
    for k in sorted(newest, key=newest.get, reverse=True):
        parts = {name: [i for i in ix if i not in keep[name]] for name, ix in members[k].items()}
        need = {name: (len(ix), sum(_event_size(events[name][i]) for i in ix)) for name, ix in parts.items()}
        if any(count[n] + c > MAX_CHANNEL_EVENTS or b > budget[n] for n, (c, b) in need.items()):
            salvage = [(events[n][i]["created_at"], events[n][i]["id"], n, i)
                       for n, ix in parts.items() for i in ix
                       if events[n][i]["id"] != k and _reply_target(events[n][i]) == k
                       and mf.role_of(m, events[n][i]["pubkey"]) == "curator"]
            for _, _, n, i in sorted(salvage, reverse=True):
                size = _event_size(events[n][i])
                if count[n] + 1 <= MAX_CHANNEL_EVENTS and size <= budget[n]:
                    count[n] += 1
                    budget[n] -= size
                    keep[n].add(i)
            continue
        for n, (c, b) in need.items():
            count[n] += c
            budget[n] -= b
            keep[n].update(parts[n])
    out = {name: [ev for i, ev in enumerate(evs) if i in keep[name]] for name, evs in events.items()}
    return out, {name: len(events[name]) - len(out[name]) for name in events}


def load_catalog(path, channels: dict) -> str | None:
    """The catalog channel id from spec/catalog-channel.json, or None when the file
    does not exist. ExportError when it is not exactly {"catalog": <lowercase uuid>}
    naming neither alert channel (the caller skips the catalog; nothing else changes)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)  # a FIFO at the path never holds the run
    except FileNotFoundError:
        return None
    except OSError as e:
        raise ExportError(f"catalog file unreadable: {e.__class__.__name__}") from None
    try:
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                raise ExportError("catalog file is not a regular file")
            data = f.read(4097)
        if len(data) > 4096:
            raise ExportError("catalog file is too large")
        obj = json.loads(data)
    except ExportError:
        raise
    except (OSError, ValueError, RecursionError) as e:
        raise ExportError(f"catalog file unreadable: {e.__class__.__name__}") from None
    cid = obj.get("catalog") if isinstance(obj, dict) and set(obj) == {"catalog"} else None
    try:
        ok = isinstance(cid, str) and str(uuid.UUID(cid)) == cid
    except ValueError:
        ok = False
    if not ok:
        raise ExportError("catalog file must be {\"catalog\": <canonical lowercase UUID>}")
    if cid in channels.values():
        raise ExportError("catalog file names an alert channel")
    return cid


def newest(events: list[dict]) -> list[dict]:
    """The newest events within MAX_CHANNEL_EVENTS and MAX_CHANNEL_BYTES, oldest first.
    Catalog roots stand alone (each carries its whole block), so no thread is kept
    whole: an older root is superseded by a newer one for the same advisory."""
    kept, size = [], 0
    for ev in sorted(events, key=lambda e: (e["created_at"], e["id"]), reverse=True):
        n = _event_size(ev)
        if len(kept) >= MAX_CHANNEL_EVENTS or size + n > MAX_CHANNEL_BYTES:
            break
        kept.append(ev)
        size += n
    return kept[::-1]


def export_catalog(path, channels: dict, m, out: Path, reader, now: int, generated_at: str,
                   elapsed: float = 0.0) -> str:
    """Write catalog.json, after everything else; never raises. Returns "off", a
    summary of what was kept, or "skipped:<reason>" (the previous file stays).
    ``elapsed``: seconds the export has run; past CATALOG_START_BUDGET the catalog
    waits for the next run."""
    disarm = None
    try:
        cid = load_catalog(path, channels)
        if cid is None:
            return "off"
        if elapsed >= CATALOG_START_BUDGET:
            return f"skipped:the export took {int(elapsed)}s; the catalog waits for the next run"
        disarm = _deadline(CATALOG_RUN_BUDGET)  # query, verification and write, all of it
        admitted, _ = published_ids(out, ["catalog"])
        rows = reader("catalog", cid, limit=MAX_CHANNEL_EVENTS)
        kept, counts = clean(rows, m, frozenset({cid}), now, admitted)
        kept = newest(kept)
        write_atomic(out, "catalog.json", channel_doc("catalog", kept, generated_at))
    except _CatalogTimeout:
        return f"skipped:the catalog took more than {CATALOG_RUN_BUDGET}s"
    except ExportError as e:
        return f"skipped:{e}"
    except Exception as e:  # noqa: BLE001 - the catalog never costs the alert files anything
        return f"skipped:{e.__class__.__name__}"
    finally:
        if disarm is not None:
            disarm()
    return (f"kept={len(kept)} capped={counts['kept'] - len(kept)} unbound={counts['unbound']}"
            f" not_poster={counts['not_poster']} bad_sig={counts['bad_sig']}")


def check_manifest(path):
    """The manifest file's bytes and parsed Manifest, if it is signed by the root."""
    try:
        raw = Path(path).read_bytes()
        m = mf.load(raw)
    except (OSError, mf.ManifestError) as e:
        raise ExportError(f"manifest unusable: {e}") from None
    if not mf.verify(m, TRUST_ROOT_PUBKEY):
        raise ExportError("manifest is not signed by the trust root")
    return raw, m


def publish_trust(checkpoint_key, inbox, out: Path, m, now: int):
    """(certificate bytes to publish or None, the published checkpoint or
    None, the candidate checkpoint with its bytes or (None, None), a note for
    the summary line).

    The certificate comes from the checkout and is published only if the
    trust root signed it for manifest ``m`` and it is inside its dates. The
    published checkpoint is ``out``/checkpoint.json when it is a well-formed
    checkpoint with a valid signature, whichever key signed it: after a key
    rotation it is the old key's, readers still hold it, and a new one must
    not be dated before it. The candidate is ``inbox``/checkpoint.json when
    it verifies under the certificate, fits the manifest and the clock, and
    may follow the published one (cpt.checkpoint_order)."""
    if checkpoint_key is None or not Path(checkpoint_key).exists():
        return None, None, (None, None), "none"
    published = None
    try:
        published = cpt.load_checkpoint(out / "checkpoint.json")
        if not nostr.verify_event(published.event):
            published = None
    except cpt.CheckpointError:
        pass
    try:
        raw = Path(checkpoint_key).read_bytes()
        cert = cpt.load_cert(raw)
    except (OSError, cpt.CheckpointError):
        return None, published, (None, None), "refused (certificate unreadable)"
    if not cpt.verify_cert(cert, TRUST_ROOT_PUBKEY):
        return None, published, (None, None), "refused (certificate not signed by the trust root)"
    problem = cpt.cert_problem(cert, m, now)
    if problem is not None:
        return None, published, (None, None), f"refused (certificate: {problem})"
    # Never an older certificate over a newer one (a restored old deployment): readers that
    # hold the newer one refuse checkpoints by the key the older names.
    try:
        served = cpt.load_cert(out / "checkpoint-key.json")
        if cpt.verify_cert(served, TRUST_ROOT_PUBKEY) and cpt.cert_order(cert, served) is not None:
            return None, published, (None, None), f"refused (certificate: {cpt.cert_order(cert, served)})"
    except cpt.CheckpointError:
        pass
    if inbox is None:
        return raw, published, (None, None), "none"
    try:
        data = (Path(inbox) / "checkpoint.json").read_bytes()
    except OSError:
        return raw, published, (None, None), "none" if published is None else f"kept seq {published.seq} (no candidate)"
    try:
        cand = cpt.load_checkpoint(data)
    except cpt.CheckpointError:
        return raw, published, (None, None), "refused (candidate malformed)"
    if not cpt.verify_checkpoint(cand, cert):
        return raw, published, (None, None), "refused (candidate not signed by the certified key)"
    problem = cpt.checkpoint_problem(cand, m, now) or cpt.checkpoint_order(cand, published)
    if problem is not None:
        return raw, published, (None, None), f"refused (candidate: {problem})"
    if published is not None and cand.event["id"] == published.event["id"]:
        return raw, published, (None, None), f"kept seq {published.seq} (no newer candidate)"
    return raw, published, (cand, data), ""


def check_root_pub(path) -> bytes:
    """trust/root.pub's bytes, if they hold the root the manifest was checked with."""
    try:
        raw = Path(path).read_bytes()
    except OSError as e:
        raise ExportError(f"trust/root.pub unusable: {e}") from None
    if raw.strip() != TRUST_ROOT_PUBKEY.encode("ascii"):
        raise ExportError("trust/root.pub is not the pinned trust root")
    return raw


# ---------------------------------------------------------------- rendering

def _iso(ts: int) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def channel_doc(name: str, events: list[dict], generated_at: str) -> bytes:
    doc = {"generated_at": generated_at, "channel": name, "events": events}
    return (json.dumps(doc, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")


def _xml_safe(s: str) -> str:
    return _XML_ILLEGAL.sub("", s)


def _lines(content: str) -> list[str]:
    return schema._LINES.split(content)  # CommonMark line endings, as parse_post


def _first_line(content: str) -> str | None:
    """The first non-blank line, or None when there is none."""
    for line in _lines(content):
        if line.strip():
            return line.strip()[:200]
    return None


def _body_before_block(content: str) -> str:
    """The text before the opener of the last CLOSED aitools-alert fence,
    tracking fences the way schema._last_block does, so a block quoted
    inside another fence is not taken for the real one."""
    lines = _lines(content)
    opener, fence = None, None  # fence: (char, length, ours, opener index)
    for i, line in enumerate(lines):
        if fence is None:
            m = schema._FENCE_OPEN.match(line)
            if m:
                ch, n, info = m.group(2)[0], len(m.group(2)), m.group(3)
                if ch == "`" and "`" in info:
                    continue
                ours = ch == "`" and m.group(1) == "" and info.strip() == schema.INFO_STRING
                fence = (ch, n, ours, i)
            continue
        body = line.lstrip(" ")
        closer = body.rstrip(" \t")
        if len(line) - len(body) <= 3 and len(closer) >= fence[1] and set(closer) == {fence[0]}:
            if fence[2]:
                opener = fence[3]
            fence = None
    if opener is None:
        return content.strip()
    return "\n".join(lines[:opener]).strip()


def _reply_target(ev: dict) -> str | None:
    """The root an event replies to (NIP-10 marked tags): its e tag marked
    root, else its e tag marked reply. Unmarked e tags (mentions) are not
    replies and never retract anything."""
    marked = {t[3]: t[1] for t in ev["tags"] if len(t) >= 4 and t[0] == "e"}
    return marked.get("root") or marked.get("reply")


def _is_root(ev: dict) -> bool:
    return not any(t and t[0] == "e" for t in ev["tags"])


def atom_doc(events: list[dict], m, generated_at: str, mirror_url: str, lang: str = "en") -> bytes:
    """Atom entries for the feed channel's root posts by manifest posters.
    Feed readers cannot verify signatures, so the Atom carries only what the
    CLI would trust. A root a curator retracted keeps its entry id but is
    rewritten as a withdrawal ("Retracted: ...", the retraction's text, the
    retraction's time as updated), because readers keep entries they have
    already fetched and an entry that just disappears is never withdrawn.

    lang "ja" is feed.ja.atom: the same entries in the same order; an entry
    whose thread has a Japanese translation of its current version (as the
    CLI reads it, pull.threads_from) takes its title and text, and its
    updated moves to the translation's time (past it, for a withdrawal)."""
    names = {p.pubkey: p.name for p in m.posters}
    # created_at beyond 9999-12-31 has no Atom date: clean() publishes such an
    # event only once its date has come, and it takes no part in the Atom.
    dated = [ev for ev in events if ev["created_at"] <= schema.MAX_TIMESTAMP]
    retraction = {}
    for ev in dated:  # query order is created_at order: the latest wins
        if (mf.role_of(m, ev["pubkey"]) == "curator"
                and _lines(ev["content"])[0].strip() == "retract"):
            target = _reply_target(ev)
            if target:
                retraction[target] = ev
    # A root with no text has no title: never an "(untitled)" entry.
    roots = [ev for ev in dated
             if _is_root(ev) and mf.role_of(m, ev["pubkey"]) is not None
             and _first_line(ev["content"]) is not None]

    def updated(ev):
        # A withdrawal must move updated strictly past the published root's,
        # even when the retraction's own clock says earlier.
        if ev["id"] in retraction:
            return max(ev["created_at"] + 1, retraction[ev["id"]]["created_at"])
        return ev["created_at"]
    roots.sort(key=lambda ev: (updated(ev), ev["id"]), reverse=True)
    ja, last = {}, {}  # root id -> Japanese text; root id -> its newest reply
    if lang == "ja":
        threads = pull.threads_from(dated, m)
        ja = {t.root_id: t.translations["ja"] for t in threads if "ja" in t.translations}
        advisory_roots = {t.root_id for t in threads}  # the CLI's rule decides these
        role = {ev["id"]: mf.role_of(m, ev["pubkey"]) for ev in roots}
        plain = {}  # a root with no advisory block (a digest): the latest lang reply naming it
        for ev in sorted(dated, key=lambda e: (e["created_at"], e["id"])):
            target = _reply_target(ev)
            if target not in role:
                continue
            last[target] = ev["created_at"]
            tr = pull.parse_translation(ev["content"])
            by = mf.role_of(m, ev["pubkey"])
            if (tr and tr[0] == "ja" and (tr[1] or target) == target and target not in advisory_roots
                    and (by == "curator" or role[target] != "curator")
                    and (by == "curator" or not plain.get(target, (0, False))[1])):
                plain[target] = (tr[2], by == "curator")
        ja.update({rid: v[0] for rid, v in plain.items()})

    def shown(ev):
        # Japanese: never earlier than the thread's newest reply (a
        # translation, or a change that dropped one), past it for a
        # withdrawal, so a reader fetches the entry again.
        if ev["id"] not in last:
            return updated(ev)
        return max(updated(ev), min(last[ev["id"]] + (ev["id"] in retraction), schema.MAX_TIMESTAMP))

    ET.register_namespace("", ATOM_NS)
    q = lambda tag: f"{{{ATOM_NS}}}{tag}"  # noqa: E731

    def sub(parent, tag, text=None, **attrs):
        el = ET.SubElement(parent, q(tag), attrs)
        if text is not None:
            el.text = _xml_safe(text)
        return el

    feed = ET.Element(q("feed"), {XML_LANG: "ja"} if lang == "ja" else {})
    fname = ATOM_JA["file"] if lang == "ja" else "feed.atom"
    sub(feed, "id", mirror_url + fname)
    sub(feed, "title", ATOM_JA["title"] if lang == "ja" else "ai-tools security alerts")
    sub(feed, "subtitle", ATOM_JA["subtitle"] if lang == "ja" else ATOM_SUBTITLE)
    sub(feed, "updated", _iso(max(map(shown, roots))) if roots else generated_at)
    sub(feed, "link", rel="self", href=mirror_url + fname)
    sub(feed, "link", rel="alternate", href=mirror_url + "feed.json")
    sub(sub(feed, "author"), "name", "ai-tools alerts")
    for ev in roots:
        adv = schema.parse_post(ev["content"])
        title = adv.title if adv is not None else _first_line(ev["content"])
        body = _body_before_block(ev["content"]) if adv is not None else ev["content"]
        if ev["id"] in ja:
            title, body = pull.translation_title(ja[ev["id"]], adv.id if adv else None), ja[ev["id"]]
        if ev["id"] in retraction:
            title = (ATOM_JA["retracted"] if lang == "ja" else "Retracted: ") + title
            body = retraction[ev["id"]]["content"].strip()
        entry = sub(feed, "entry")
        sub(entry, "id", f"urn:nostr:event:{ev['id']}" + (":ja" if lang == "ja" else ""))
        sub(entry, "title", title)
        sub(entry, "updated", _iso(shown(ev)))
        sub(entry, "published", _iso(ev["created_at"]))
        sub(entry, "link", rel="alternate", href=mirror_url + "feed.json")
        sub(sub(entry, "author"), "name", names.get(ev["pubkey"], "unknown"))
        sub(entry, "content", body, type="text")
    xml = ET.tostring(feed, encoding="unicode")
    return ('<?xml version="1.0" encoding="utf-8"?>\n' + xml + "\n").encode("utf-8"), len(roots)


def _esc(s: str) -> str:
    return html.escape(_xml_safe(s), quote=True)


def _raw_threads(events: dict[str, dict], m, now: int) -> list:
    """The threads the CLI would build from these events under manifest m:
    the reader's whole-thread retention, then pull.advisories, over an
    in-memory state (never loaded or saved). Each as its events give it, before
    ``pull.standing``."""
    # pull.advisories reads pull.effective_manifest, which prefers the
    # checkout's bundled trust/manifest.json when it is newer than m; the unit
    # passes that same file as --manifest, so both are one manifest.
    kept = pull._retain(events, now, pull.PullResult())
    st = State(dir=Path("/nonexistent"), roots={TRUST_ROOT_PUBKEY: [m, kept]},
               manifest_root=TRUST_ROOT_PUBKEY)
    # clean() bound every event to its channel in --channels already
    return pull.threads_from(kept.values(), pull.effective_manifest(st))


def _threads(events: dict[str, dict], m, now: int, since=None) -> list:
    """(thread as its events give it, the same thread as it stands now) for each of
    ``_raw_threads``. c1g2: a curator's hold that lapsed is not shown. ``since``
    (``_since``): the relay-bot lowerings and narrowings the served checkpoints have
    listed, each already stood UNCHECKED_LOWERING_S or not (0qbp); None: none applies."""
    return [(t, pull.standing(t, now, None, since)) for t in _raw_threads(events, m, now)]


# ---------------------------------------------------------------- the record of served lowerings (0qbp)
#
# A reader applies a relay-bot lowering its own check cannot settle once checkpoints
# UNCHECKED_LOWERING_S apart have listed it (pull.offers, pull.standing; tavj). The
# page does the same with the checkpoints this exporter served: it keeps, outside the
# served directory, the issue time of the first served checkpoint that listed each
# standing lowering or narrowing, kept and dropped by pull.offers itself. Only signed
# checkpoint times enter it: never a reply's own date, never this host's clock.

OFFERS_VERSION = 1
OFFERS_MAX_READ = 8 << 20
_HEX64 = re.compile(r"[0-9a-f]{64}")


def default_offers_path(out) -> Path:
    """The record's one place: ``<out>.offers.json`` beside the served directory, never in
    it, and never named by a caller, so it can be no input and no served file."""
    out = Path(out).resolve()
    return out.parent / (out.name + ".offers.json")


def _open_regular(path: Path, flags: int) -> int:
    """os.open without following a link and without blocking on a FIFO; OSError unless
    the result is a regular file."""
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise OSError("not a regular file")
    return fd


def load_offers(path) -> tuple[dict, str | None, str]:
    """(the record, the id of the served checkpoint it was last brought up to or None,
    "" or "reset"). No file: an empty record. A file that cannot be read (a link, a FIFO,
    anything but a regular file), is not the record, or holds any entry that is not a
    reply id with an issue time (an integer, never a boolean, from 0 to 9999-12-31), is
    read as empty ("reset"): every lowering then waits its 72 hours again, so the page
    shows the higher level a while longer, never a lower one sooner."""
    try:
        fd = _open_regular(Path(path), os.O_RDONLY)
    except FileNotFoundError:
        return {}, None, ""
    except OSError:
        return {}, None, "reset"
    with os.fdopen(fd, "rb") as f:
        try:
            raw = f.read(OFFERS_MAX_READ + 1)
        except OSError:
            return {}, None, "reset"
    try:
        doc = json.loads(raw.decode("utf-8")) if len(raw) <= OFFERS_MAX_READ else None
    except (ValueError, RecursionError):
        doc = None
    ok = isinstance(doc, dict) and type(doc.get("version")) is int and doc["version"] == OFFERS_VERSION
    rec, bound = (doc.get("offers"), doc.get("checkpoint")) if ok else (None, None)
    if not isinstance(rec, dict) or not (isinstance(bound, str) and _HEX64.fullmatch(bound)) \
            or not all(isinstance(k, str) and _HEX64.fullmatch(k) and type(v) is int and 0 <= v <= cpt.MAX_TIME
                       for k, v in rec.items()):
        return {}, None, "reset"
    return dict(rec), bound, ""


def _refuse_input_at_state(out, inputs) -> None:
    """ExportError when an input of the export is the record or the lock beside ``out``
    (links followed): the record is replaced in place, so it must never be an input."""
    out = Path(out).resolve()
    state = {os.path.realpath(out.parent / (out.name + suffix)) for suffix in (".offers.json", ".export.lock")}
    if any(p is not None and os.path.realpath(p) in state for p in inputs):
        raise ExportError("an input of the export is the record of lowerings or its lock beside --out")


def _lock(out: Path):
    """Hold an exclusive lock beside the served directory for the whole export, so two
    exports of one mirror never read the same checkpoint and each publish past the other.
    The lock file is never a link. Raises ExportError when another export holds it."""
    import fcntl
    out = Path(out).resolve()
    try:
        fd = _open_regular(out.parent / (out.name + ".export.lock"), os.O_RDWR | os.O_CREAT)
    except OSError as e:
        raise ExportError(f"the export lock cannot be opened ({e.__class__.__name__})") from None
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        raise ExportError("another export of this mirror is running") from None
    return fd


def save_offers(path: Path, record: dict, bound: str) -> None:
    """Write the record, bound to the served checkpoint ``bound``, atomically (temp file,
    fsync, mode 0600, os.replace, which replaces a link at the path, never its target)."""
    data = json.dumps({"version": OFFERS_VERSION, "checkpoint": bound, "offers": dict(sorted(record.items()))},
                      indent=1).encode("utf-8") + b"\n"
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "wb") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


def _since(record: dict, served, now: int) -> dict | None:
    """What ``pull.standing`` reads as ``since``, for the page's clock ``now``: each reply
    of the record that the served checkpoint lists, dated so that it has stood exactly
    when the served checkpoint was issued UNCHECKED_LOWERING_S or more after the first
    served checkpoint that listed it. The 72 hours are counted between signed checkpoint
    times only; ``now`` places the answer where ``standing`` reads it. None (no served
    checkpoint): nothing applies, as for a reader with none."""
    if served is None:
        return None
    wait = pull.UNCHECKED_LOWERING_S
    return {i: now - wait if served.created_at - at >= wait else now
            for i, at in record.items() if i in served.events}


def _served(published_now, published, cert_raw, m, now: int):
    """The checkpoint whose clock and list count for the 72 hours: the candidate this run
    publishes (``published_now``), else the one already in --out when it verifies under
    the certificate this run serves and was issued for manifest ``m``. A checkpoint kept
    only as the ordering floor (another key's, or one with no valid certificate) is no
    evidence. None: no checkpoint counts."""
    if published_now is not None:
        return published_now
    if not _vouched(published, cert_raw) or cpt.checkpoint_problem(published, m, now) is not None:
        return None
    return published


def _vouched(published, cert_raw) -> bool:
    """The checkpoint is signed by the key the certificate this run serves names."""
    if published is None or cert_raw is None:
        return False
    try:
        return cpt.verify_checkpoint(published, cpt.load_cert(cert_raw))
    except cpt.CheckpointError:
        return False


def _unapplied(raw, st) -> str | None:
    """The level a relay-bot lowering (or withdrawal) published on this thread would bring it
    to, while it is not applied: ``st.waiting``, or, for one no served checkpoint has listed
    yet, the level it offers. None when none is pending or a curator governs the thread."""
    if st.waiting is not None:
        return st.waiting
    low = pull.unchecked_level(raw)
    if raw.offered_by is None or low in (None, pull.NONE) or st.curated or st.retracted:
        return None
    return low if pull._RANK.get(st.adv.level, 0) > pull._RANK.get(low, 0) else None


def _pending_note(raw, st) -> str:
    """The row's note for a relay-bot lowering or withdrawal published and not yet applied,
    whether or not a served checkpoint lists it yet."""
    low = _unapplied(raw, st)
    if low is None:
        return ""
    if raw.offered == pull.WITHDRAWN:
        return "withdrawal published, not yet applied"
    return f"lowering to {low} published, not yet applied"


def _source(adv) -> tuple[str, bool]:
    """The first primary source, else the first source (as the CLI picks)."""
    url = next((s.url for s in adv.sources if schema.is_primary(s.url)), None)
    return (url, True) if url is not None else (adv.sources[0].url, False)


INDEX_STYLE = (
    "body{font:16px/1.5 system-ui,-apple-system,sans-serif;max-width:46rem;margin:2rem auto;"
    "padding:0 1rem;color:#1a1a1a;background:#fff}"
    "h1{font-size:1.6rem}h2{font-size:1.2rem;margin-top:2rem}"
    "ol{padding-left:1.2rem}li{margin:.6rem 0}"
    ".level{font-weight:700;text-transform:uppercase;font-size:.85rem}"
    ".level-critical{color:#b00020}.level-high{color:#8a4b00}.level-notice{color:#444}"
    "time,.meta{color:#555;font-size:.9rem}code{background:#f3f3f3;padding:.1rem .3rem}"
)


def index_doc(events: dict[str, list[dict]], m, channels: dict, now: int,
              mirror_url: str, since=None) -> tuple[bytes, int]:
    """The static page at the mirror's root: what this is, the latest
    advisories as the CLI reads them (synthetic tests left off), and how to
    subscribe. No scripts; every posted string is escaped. One <section> per
    block, so another language lands as one more section.

    Threads are built from both channels together, as the CLI pulls them: a
    curator reply in one channel amends or retracts a root in the other.
    Every accepted event takes part in the threads, as in the CLI; only a
    root dated past 9999-12-31, which has no date to print, is left off.

    ``since`` (``_since``): a relay-bot lowering the served checkpoints have listed
    UNCHECKED_LOWERING_S apart is applied, as a reader applies it; one listed for less
    keeps the published level and its row says the lowering is published, not yet
    applied (0qbp)."""
    generated_at = _iso(now)
    union = {e["id"]: e for name in sorted(events) for e in events[name]}
    created = {eid: e["created_at"] for eid, e in union.items()}
    pairs = [(raw, t) for raw, t in _threads(union, m, now, since) if not schema.is_synthetic(t.adv.id)
             and created[t.root_id] <= schema.MAX_TIMESTAMP]
    # 6e20: a critical's feed root and its critical-channel copy are one advisory, one row:
    # the copy changed last (a curator amends one), Retracted if either is, the first date.
    # The product is read before standing, so a narrowing applied to one copy and not yet
    # to the other does not split the row (0qbp).
    groups: dict[tuple, list] = {}
    for raw, t in pairs:
        key = pull._level_standing(raw, now, None, since).adv  # holds resolved, no narrowing applied
        groups.setdefault((t.adv.id.casefold(), key.products[0].name if key.products else ""),
                          []).append((raw, t))
    rows_of = []
    for g in groups.values():
        raw, t = max(g, key=lambda p: (p[1].updated_at, created[p[1].root_id], p[1].root_id))
        # 0qbp: the relay bot lowers each copy with its own reply, and the two can mature
        # apart: while a copy's lowering still waits, the row stays at that copy's level
        # with its note, never below it
        # A curator's word on the representative (a hold in force, or its own post) stands.
        rank = pull._RANK.get
        waiting = [(r, x, _unapplied(r, x)) for r, x in g]
        waiting = [w for w in waiting if w[2] is not None and rank(w[1].adv.level, 0) >= rank(t.adv.level, 0)]
        if waiting and not t.curated:
            raw, top, low = max(waiting, key=lambda w: rank(w[1].adv.level, 0))
            t = replace(t, adv=replace(t.adv, level=top.adv.level), waiting=low)
        # z3bp: and never below a copy that stands higher with nothing pending (a level the
        # relay bot named before stands on one copy while the other has no lowering at all)
        top = max((x for _, x in g if not x.retracted), key=lambda x: rank(x.adv.level, 0), default=t)
        if not t.curated and not t.retracted and rank(top.adv.level, 0) > rank(t.adv.level, 0):
            t = replace(t, adv=replace(t.adv, level=top.adv.level))
        note = _pending_note(raw, t)
        rows_of.append((t, any(x.retracted for _, x in g), min(created[x.root_id] for _, x in g), note))
    rows_of.sort(key=lambda r: (r[2], r[0].root_id), reverse=True)
    rows_of = rows_of[:INDEX_LIMIT]

    rows = []
    for t, retracted, first, pending in rows_of:
        adv = t.adv
        expired = adv.expires_at is not None and adv.expires_at < now  # a curator's expiry, by this host's clock (the CLI judges it by the checkpoint); a relay-bot's is not read
        title = ("Retracted: " if retracted else "Expired: " if expired else "") + adv.title
        url, primary = _source(adv)
        date = _iso(first)[:10]
        note = "" if primary else " (not a primary source)"
        pending = f" · {_esc(pending)}" if pending else ""
        rows.append(
            f'<li><span class="level level-{_esc(adv.level)}">{_esc(adv.level)}</span> '
            f"{_esc(title)}<br>"
            f'<span class="meta"><time datetime="{date}">{date}</time> · '
            f'<a href="{_esc(url)}">{_esc(url)}</a>{note}{pending}</span></li>')
    listing = "<ol>\n" + "\n".join(rows) + "\n</ol>" if rows else "<p>No advisories yet.</p>"
    atom = mirror_url + "feed.atom"
    atom_ja = mirror_url + ATOM_JA["file"]
    feed_json = mirror_url + "feed.json"
    names = " and ".join(f"<code>#security-{_esc(n)}</code>" for n in sorted(channels, key=lambda n: n != "feed"))
    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ai-tools security alerts</title>
<link rel="alternate" type="application/atom+xml" title="ai-tools security alerts" href="{_esc(atom)}">
<style>{INDEX_STYLE}</style>
</head>
<body>
<main>
<h1>ai-tools security alerts</h1>
<section id="about">
<h2>What this is</h2>
<p>Security alerts for people who run AI agents on their own machines: Claude Code, Codex, Cursor, Hermes, MCP servers and agent skills. Every alert is signed by a key in a trust manifest, and a small command-line tool checks the signature, compares the alert with what is installed and prepares the fix.</p>
</section>
<section id="advisories">
<h2>Latest advisories</h2>
{listing}
<p class="meta">Updated <time datetime="{generated_at}">{generated_at}</time>.</p>
</section>
<section id="subscribe">
<h2>Subscribe</h2>
<p>No account is needed for any of these:</p>
<ul>
<li>Atom feed, for you and your feed reader: <a href="{_esc(atom)}">{_esc(atom)}</a></li>
<li>The same alerts as signed JSON: <a href="{_esc(feed_json)}">{_esc(feed_json)}</a></li>
<li>Release tags are signed by the SSH key <code>{_esc(RELEASE_SIGNER_FP)}</code>. The pinned release is <code>{_esc(RELEASE_TAG)}</code>, commit <code>{_esc(RELEASE_COMMIT)}</code>; check both before you install: <a href="{_esc(VERIFY_URL)}">{_esc(VERIFY_URL)}</a></li>
<li>Command-line tool for your agent, which verifies every alert's signature, after those checks: <code>{_esc(PIPX_LINE)}</code>, then <code>aitools-alerts init</code></li>
<li>Source and instructions: <a href="{_esc(REPO_URL)}">{_esc(REPO_URL)}</a></li>
</ul>
<p>The channels {names} on {_esc(RELAY_HOST)} are for ai-tools community members; reading the relay needs a member's auth token.</p>
</section>
<section id="ja" lang="ja">
<h2>日本語</h2>
<p>同じアラートを日本語でも読めます。どれもアカウントは要りません。</p>
<ul>
<li>日本語の Atom フィード (フィードリーダー向け): <a href="{_esc(atom_ja)}">{_esc(atom_ja)}</a></li>
<li>署名付き JSON (英語と同じもの): <a href="{_esc(feed_json)}">{_esc(feed_json)}</a></li>
<li>リリースタグは SSH 鍵 <code>{_esc(RELEASE_SIGNER_FP)}</code> で署名されています。固定しているリリースは <code>{_esc(RELEASE_TAG)}</code>、コミット <code>{_esc(RELEASE_COMMIT)}</code> です。インストールの前に両方を確かめてください: <a href="{_esc(VERIFY_URL)}">{_esc(VERIFY_URL)}</a></li>
<li>エージェント向けのコマンドラインツール (各アラートの署名を検証します)。確認が済んでから: <code>{_esc(PIPX_LINE)}</code>、続けて <code>aitools-alerts init</code>。設定ファイルに <code>lang = "ja"</code> と書くと日本語で表示します。</li>
<li>ソースと説明: <a href="{_esc(REPO_URL)}">{_esc(REPO_URL)}</a></li>
</ul>
<p>{_esc(RELAY_HOST)} の {names} チャンネルは ai-tools コミュニティのメンバー用です。リレーを読むにはメンバーの認証トークンが必要です。</p>
<p>翻訳がまだないアラートは英語のまま載ります。</p>
</section>
</main>
</body>
</html>
"""
    return doc.encode("utf-8"), len(rows_of)


# ---------------------------------------------------------------- writing

def write_atomic(out: Path, name: str, data: bytes) -> None:
    fd, tmp = tempfile.mkstemp(dir=out, prefix=f".{name}.")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            os.fchmod(f.fileno(), 0o644)
        os.replace(tmp, out / name)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


def export(channels_path, manifest_path, out, reader, mirror_url=DEFAULT_MIRROR_URL, now=None,
           root_pub=None, checkpoint_key=None, inbox=None, catalog=None) -> dict:
    started = time.monotonic()
    out = Path(out)
    if not out.is_dir():
        raise ExportError(f"output directory {out} does not exist")
    channels = load_channels(channels_path)
    raw_manifest, m = check_manifest(manifest_path)
    raw_root = check_root_pub(root_pub if root_pub is not None else ROOT_PUB)
    parts = urlsplit(mirror_url)
    if parts.scheme != "https" or not parts.hostname or any(c in URL_REFUSED for c in mirror_url):
        raise ExportError("--mirror-url must be an https URL with a host")
    if not mirror_url.endswith("/"):
        mirror_url += "/"
    offers_path = default_offers_path(out)
    _refuse_input_at_state(out, [channels_path, manifest_path, root_pub if root_pub is not None else ROOT_PUB,
                                 checkpoint_key, catalog if catalog is not None else CATALOG_SPEC,
                                 Path(inbox) / "checkpoint.json" if inbox is not None else None])
    lock = _lock(out)
    try:
        return _export(out, channels, raw_manifest, m, raw_root, mirror_url, reader, now, checkpoint_key, inbox,
                       catalog, offers_path, started)
    finally:
        os.close(lock)


def _export(out, channels, raw_manifest, m, raw_root, mirror_url, reader, now, checkpoint_key, inbox, catalog,
            offers_path, started) -> dict:
    now = int(now if now is not None else datetime.now(timezone.utc).timestamp())
    # generated_at never goes back: it is what the next run measures a published
    # event's date against (published_ids), so after a clock set back it must
    # still vouch for what the earlier, later-dated run admitted.
    admitted, previous_at = published_ids(out, channels)
    generated_at = _iso(max(now, previous_at))

    events, counts = {}, {}
    for name, cid in channels.items():
        events[name], counts[name] = clean(reader(name, cid), m, frozenset(channels.values()), now, admitted)
    cert_raw, published, (cand, cand_raw), cp_note = publish_trust(checkpoint_key, inbox, out, m, now)
    events, capped = cap(events, m, generated_at, pinned=published.events if published else frozenset(),
                         wanted=cand.events if cand else frozenset())
    if cand is not None:
        # Published only together with every event it lists: a reader refuses a
        # mirror that lacks one. Until then the published checkpoint stays.
        missing = cand.events - {e["id"] for evs in events.values() for e in evs}
        if missing:
            keep = f"kept seq {published.seq}" if published else "none"
            cp_note, cand_raw = f"{keep} (candidate lists {len(missing)} events not exported)", None
        else:
            cp_note = f"published seq {cand.seq}"
    for name in channels:
        counts[name]["capped"] = capped[name]
    atom, entries = atom_doc(events["feed"], m, generated_at, mirror_url)
    atom_ja, _ = atom_doc(events["feed"], m, generated_at, mirror_url, lang="ja")
    # 0qbp: the checkpoint readers hold after this run, and the record of lowerings it lists
    served = _served(cand if cand_raw is not None else None, published, cert_raw, m, now)
    record, bound, offers_note = load_offers(offers_path)
    loaded = dict(record)
    # The record carries over only from the checkpoint it was brought up to, only while the
    # served certificate still vouches for that checkpoint (not after a key rotation), and only
    # for replies that checkpoint listed: a served checkpoint the record never saw, or one the
    # certificate does not vouch for, starts every wait again. Judged only when a checkpoint
    # counts this run; without one the record is left as it is.
    if served is not None and record:
        if bound != (published.event["id"] if published is not None else None) \
                or not _vouched(published, cert_raw):
            record, offers_note = {}, "reset"
    if served is not None:
        union = {e["id"]: e for name in sorted(events) for e in events[name]}
        raw = _raw_threads(union, m, now)
        if record:  # carried over only where the bound checkpoint listed the reply and its root
            root = {i: t.root_id for t in raw for i in (
                t.offered_by, t.narrowed_by, *(i for _, replies in pull.unchecked(t) for i in replies)) if i is not None}
            record = {i: at for i, at in record.items() if i in published.events and root.get(i) in published.events}
        record = pull.offers(raw, record, served.created_at, served.events)
    index, listed = index_doc(events, m, channels, now, mirror_url, since=_since(record, served, now))

    # Manifest first: a reader never sees a new poster's event before the
    # manifest naming them. The page, then the feed's Atom, go last.
    files = [("manifest.json", raw_manifest), ("root.pub", raw_root)]
    if cert_raw is not None:
        files.append(("checkpoint-key.json", cert_raw))
    for name in sorted(channels, key=lambda n: n == "feed"):
        files.append((f"{name}.json", channel_doc(name, events[name], generated_at)))
    if cand_raw is not None:
        # After the event files: a reader that fetched the older checkpoint and the
        # newer events is fine; one handed the newer checkpoint first would find
        # its events missing.
        files.append(("checkpoint.json", cand_raw))
    files.append(("index.html", index))
    files.append(("feed.atom", atom))
    files.append((ATOM_JA["file"], atom_ja))
    for fname, data in files:
        write_atomic(out, fname, data)
    if served is not None and (record, served.event["id"]) != (loaded, bound):
        try:  # a run that changes nothing writes nothing
            save_offers(offers_path, record, served.event["id"])
        except OSError:
            offers_note = "unsaved"  # the next run finds the record bound to an older checkpoint
    # Last, and on its own: nothing above waits for it or depends on it (q03f).
    try:
        cat = export_catalog(catalog if catalog is not None else CATALOG_SPEC, channels, m, out, reader, now,
                             generated_at, time.monotonic() - started)
    except _CatalogTimeout:  # the alarm fired as the step was disarming it
        cat = f"skipped:the catalog took more than {CATALOG_RUN_BUDGET}s"
    return {"channels": counts, "atom_entries": entries, "index_advisories": listed, "checkpoint": cp_note,
            "catalog": cat, "offers": f"{len(record)}" + (f" ({offers_note})" if offers_note else "")}


def summary_line(result: dict) -> str:
    parts = [f"{name} kept={c['kept']} malformed={c['malformed']} bad_sig={c['bad_sig']}"
             f" other_kind={c['other_kind']} not_poster={c['not_poster']} capped={c['capped']}"
             f" unbound={c['unbound']} future={c['future']}"
             for name, c in result["channels"].items()]
    return ("export_mirror: " + "; ".join(parts) + f"; atom entries={result['atom_entries']}"
            f"; index advisories={result['index_advisories']}"
            + (f"; checkpoint={result['checkpoint']}" if result.get("checkpoint", "none") != "none" else "")
            + (f"; catalog={result['catalog']}" if result.get("catalog", "off") != "off" else "")
            + (f"; offers={result['offers']}" if "offers" in result else ""))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Export the ai-tools alert channels to the static mirror.")
    ap.add_argument("--channels", required=True, help="spec/channels.json")
    ap.add_argument("--manifest", required=True, help="trust/manifest.json")
    ap.add_argument("--out", required=True, help="output directory (must exist)")
    src = ap.add_mutually_exclusive_group()
    src.add_argument("--psql-cmd", help="command prefix the query is appended to "
                     f"(default: {shlex.join(DEFAULT_PSQL)})")
    src.add_argument("--rows-from", help="JSON file {channel name: [row, ...]} instead of psql")
    ap.add_argument("--mirror-url", default=DEFAULT_MIRROR_URL, help="public URL of --out, for the Atom links")
    ap.add_argument("--checkpoint-key", help="trust/checkpoint-key.json: the root's certificate for the checkpoint "
                    "key; published when valid (absent file: nothing is published, as before)")
    ap.add_argument("--inbox", help="directory where mirror-put stores the poster's checkpoint.json; it is "
                    "published only after it verifies under --checkpoint-key")
    ap.add_argument("--catalog", help="the catalog channel file (default: spec/catalog-channel.json in this "
                    "checkout; absent: no catalog.json is written)")
    args = ap.parse_args(argv)

    try:
        if args.rows_from:
            _refuse_input_at_state(args.out, [args.rows_from])
            reader = file_reader(args.rows_from)
        else:
            prefix = shlex.split(args.psql_cmd) if args.psql_cmd else DEFAULT_PSQL
            if not prefix:
                raise ExportError("--psql-cmd is empty")
            reader = psql_reader(prefix)
        result = export(args.channels, args.manifest, args.out, reader, args.mirror_url,
                        checkpoint_key=args.checkpoint_key, inbox=args.inbox, catalog=args.catalog)
    except ExportError as e:
        print(f"export_mirror: {e}; nothing written", file=sys.stderr)
        return 1
    print(summary_line(result), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
