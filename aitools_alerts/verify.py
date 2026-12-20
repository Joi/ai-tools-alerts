"""The member's own check of an alert against its primary source (fv4g).

Four endpoints, fixed here, and no other URL: the CISA KEV file,
``api.github.com/advisories/<GHSA id>``, ``api.osv.dev/v1/vulns/<id>`` and, for a
GHSA first id the second answered 404 for, the vendor's own advisory at
``api.github.com/repos/<owner>/<repo>/security-advisories/<GHSA id>``
(ai-tools-alerts#19tb; the repository is the scope file's, ``_Run.repos``). The same
address is asked for a GHSA alias of a CVE first id that the second answered 404 for
(ai-tools-alerts#92pz, ``repo_asks``): the vendor's entry that names that CVE counts
for the thread, as support only (``run``).
The id comes from the thread's advisory id and aliases and enters a URL only
after ``norm_id`` accepted it (``ruleset.source_of`` names its source). No
URL, title or other text of an event is ever requested.

Every product of a relay-bot thread gets one of three results. ``confirmed``
and ``contradicted`` rest only on bodies that came with status 200, arrived
whole, parsed strictly and passed ``Ruleset.read``. If any read a thread
needs fails (a timeout, a redirect, 403, 404, 429, 5xx, a body cut short, a
parse error, a size overrun), every product of it is ``unknown``. Which reads a
thread needs: its first id's, always; for an alias listed beside a CVE first id,
``_Run._aliases`` (nx25: a 404 for an alias never read as support is an answer, and
an answer this reader refuses stops counting after a day). This module
changes no level: it reports. ``lowering`` is the answer the reader applies to a
published lowering or retraction (ai-tools-alerts#c1g2, ``pull.standing``), and
``claimed`` tells a level that rests on the first id's fields from one that may rest
on a reading (ai-tools-alerts#tavj). ``narrowing`` is the answer to a published narrowing of
products, range or fixed version (ai-tools-alerts#swfe), and ``fixed_stated`` says whether
a source states the fixed version an entry shows (ai-tools-alerts#53fy).

Nothing a response says is printed. What is stored from one: levels and
booleans the ruleset computed, an ETag of an ETag's shape, the ids the
response names, each only in the exact form of a CVE, GHSA or MAL id, and the
version ranges and first patched versions a GitHub advisory states for a scope
product, each only when ``versions`` reads it (``_pair``). A run makes at most MAX_FETCHES
requests in at most RUN_SECONDS, each bounded as a whole by a worker thread; then, in what
is left of those seconds, at most MAX_REPO_FETCHES for vendors' repository advisories,
which take none of the first and of which nothing but the result is stored.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import re
import socket
import threading
import time
from dataclasses import dataclass, fields
from pathlib import Path
from urllib.parse import quote, urlsplit

from . import check, ruleset, schema, versions, wire
from .state import write_json

__all__ = ["KEV_URL", "HOSTS", "LIMITS", "TIMEOUT", "MAX_FETCHES", "MAX_REPO_FETCHES", "MAX_REPOS", "RUN_SECONDS", "FILE",
           "BOT", "norm_id", "released_id", "url_of", "repo_url", "repo_asks", "default_fetch", "state_key", "judge", "summary", "load", "run",
           "result_for", "at_level", "lowering", "support", "allowed_at", "claimed", "Asked", "Unsaved", "TooLarge", "pkey", "scope_of",
           "narrowing", "fixed_stated"]

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_GHSA_URL = "https://api.github.com/advisories/"
_OSV_URL = "https://api.osv.dev/v1/vulns/"
_REPO_API = "https://api.github.com/repos/"  # 19tb: a vendor's own advisory, where the database has none
HOSTS = frozenset({"www.cisa.gov", "api.github.com", "api.osv.dev"})
LIMITS = {"kev": 8 << 20, "ghsa": 256 << 10, "osv": 256 << 10}
TIMEOUT = 10.0  # one request, from the call to the last byte
MAX_FETCHES = 10  # per run
MAX_REPO_FETCHES = 5  # 19tb: per run, after those and beside them: the requests for a vendor's repository advisory
MAX_REPOS = 3  # 19tb: the repositories one thread's first id is asked of; with more, none
RUN_SECONDS = 30.0
MAX_ALIASES = 3  # aliases of one thread that are read in one run
MAX_LISTED = 8  # nx25: aliases of a CVE first id that count: the first this machine saw listed
ALIAS_WAIT_S = 86400  # nx25: how long an alias whose answer this reader refuses holds a CVE first id unread
MAX_NAMES = 50  # ids one response may name; more is a failed read
MAX_CACHE_BYTES = 16 << 20
# The most version ranges one product of one thread can have: a thread counts its first id
# and at most MAX_LISTED more, and one reading holds at most ruleset.MAX_PACKAGES entries.
# Nothing is ever cut to it: it is only what a cache this reader wrote cannot pass.
MAX_PAIRS = (MAX_LISTED + 1) * ruleset.MAX_PACKAGES
FILE = "verify.json"
VERSION = 7  # of the cache: raised whenever a stored value changes meaning, so nothing older is reused
BOT = "relay-bot"
CONFIRMED, CONTRADICTED, UNKNOWN = "confirmed", "contradicted", "unknown"
_WHYS = {CONFIRMED: ("match", "withdrawn"), CONTRADICTED: ("unsupported", "above-source", "below-source"),
         UNKNOWN: ("unread", "unauthoritative", "silent", "reading", "no-source", "off")}
_ANSWERS = ("record", "absent", "refused", "none")  # nx25: what the last request for an alias met (``_Run._get``)
_LEVELS = (ruleset.NONE, "notice", "high", "critical")
_RANK = {name: i for i, name in enumerate(_LEVELS)}
_ETAG = re.compile(r'(?:W/)?"[\x21\x23-\x7e]{1,128}"')
_HEX = re.compile(r"[0-9a-f]{64}")
_REPO_URL = re.compile(r"https://api\.github\.com/repos/([A-Za-z0-9._-]{1,100})/([A-Za-z0-9._-]{1,100})"
                       r"/security-advisories/(GHSA(?:-[0-9a-z]{4}){3})")
# xm9j: _RELEASED_KEY is the thread key as every release from v0.1.8 to v0.6.0 reads it,
# kept so the poster can hold a new id to it (``released_id``); it must never change.
# _LEDGER_KEY also takes the key fourteen threads of 2026-11-07 to 11-11 carry, whose slug
# is a repository path: one "/" and a second part. Only the id before the colon is used.
_RELEASED_KEY = re.compile(r"((?:CVE-[0-9]{4}-[0-9]{4,19}|GHSA(?:-[0-9A-Za-z]{4}){3})):[A-Za-z0-9][A-Za-z0-9._-]{0,63}",
                           re.IGNORECASE)
_LEDGER_KEY = re.compile(_RELEASED_KEY.pattern + r"(?:/[A-Za-z0-9][A-Za-z0-9._-]{0,63})?", re.IGNORECASE)
_REPO = re.compile(r"[a-z0-9][a-z0-9._-]{0,99}/[a-z0-9._-]{1,100}")  # owner/repo as spec/scope.json writes it
RETRY_S = 86400  # a result that is not "confirmed" is read again after a day
FRESH_S = 2 * RETRY_S  # c1g2: a result older than this confirms no lowering
_CONNECTION = http.client.HTTPSConnection  # tests replace it


# ------------------------------------------------------------------ ids and URLs

def norm_id(text) -> str | None:
    """The id as a lookup uses it, or None: ``CVE-`` in upper case, ``GHSA-``
    then lower case (as the poster writes it), kept only when
    ``ruleset.source_of`` names its source and it is not a synthetic id. A
    thread key of the poster's, ``<CVE or GHSA id>:<scope slug>``, is read as
    its id. Of OSV's ids only ``MAL-`` ones are looked up: the ruleset gives
    no other OSV entry any authority, and an internal key (``LEAD-...``,
    ``AITA-...``) has the same loose shape and must never be sent anywhere."""
    return _norm(text, _LEDGER_KEY)


def released_id(text) -> str | None:
    """``norm_id`` as the releases v0.1.8 to v0.6.0 have it (xm9j): what a member who has
    not upgraded reads. Nothing in the reader calls it. The poster names no new thread by
    an id this returns None for (``poster.recompute.publishable``), and
    ``tests/test_wire_compat.py`` holds it to each release's own ``norm_id``."""
    return _norm(text, _RELEASED_KEY)


def _norm(text, pattern) -> str | None:
    if not isinstance(text, str) or len(text) > 128:
        return None
    key = pattern.fullmatch(text)
    if key is not None:
        text = key.group(1)
    head = text[:5].upper()
    if head.startswith("CVE-"):
        text = text.upper()
    elif head == "GHSA-":
        text = "GHSA-" + text[5:].lower()
    source = ruleset.source_of(text)
    if source is None or schema.is_synthetic(text) or source == "osv" and not text.startswith("MAL-"):
        return None
    return text


def url_of(lookup_id: str) -> str:
    """The one URL an id is read from. ValueError unless ``norm_id`` returned it."""
    if norm_id(lookup_id) != lookup_id:
        raise ValueError("not a lookup id")
    source = ruleset.source_of(lookup_id)
    if source == "kev":
        return KEV_URL
    return (_GHSA_URL if source == "ghsa" else _OSV_URL) + quote(lookup_id, safe="")


def repo_url(lookup_id: str, repo: str) -> str:
    """The address of a vendor's own advisory (ai-tools-alerts#19tb): GitHub's entry for
    the repository advisory ``lookup_id`` of ``repo``. ValueError unless the id is a GHSA
    id as ``norm_id`` returns it and ``repo`` is ``owner/repo`` in lowercase with no part
    that is ``.`` or ``..``. ``repo`` is never text of an event: ``_Run.repos`` takes it
    from the scope file."""
    if norm_id(lookup_id) != lookup_id or ruleset.source_of(lookup_id) != "ghsa":
        raise ValueError("not a GHSA lookup id")
    if not isinstance(repo, str) or not _REPO.fullmatch(repo) or repo.split("/")[1] in (".", ".."):
        raise ValueError("not a repository")
    return f"{_REPO_API}{repo}/security-advisories/{quote(lookup_id, safe='')}"


def repo_asks(first, aliases, repos) -> tuple:
    """The ids of a thread that its product's repositories ``repos`` may be asked for,
    each only where the database answers 404 for it. ``first``, ``aliases``: its first
    id and its published aliases, as ``norm_id`` writes them. The poster and a member's
    check both go by this, from the thread alone, never from what a machine read before.

    A GHSA first id: that id (ai-tools-alerts#19tb). A CVE first id (ai-tools-alerts#92pz):
    its GHSA aliases, when it lists at most MAX_ALIASES advisory aliases and one run's
    MAX_REPO_FETCHES can ask every repository for each of them; with more, none. No
    other first id, and none with no repository."""
    if not repos or not isinstance(first, str):
        return ()
    if ruleset.source_of(first) == "ghsa":
        return (first,)
    if ruleset.source_of(first) != "kev":
        return ()
    others = [a for a in dict.fromkeys(aliases) if isinstance(a, str) and a != first and ruleset.source_of(a) != "kev"]
    asks = tuple(a for a in others if ruleset.source_of(a) == "ghsa")
    return asks if len(others) <= MAX_ALIASES and len(asks) * len(repos) <= MAX_REPO_FETCHES else ()


# ------------------------------------------------------------------ the request

def _request(host: str, path: str, etag: str | None, limit: int, timeout: float, held: list, cancelled):
    """One GET inside one deadline. The deadline is checked between the
    phases and before every read, and the socket's timeout is what is left of
    it, so no phase restarts the clock. ``cancelled`` is set by the caller
    when its wait is over: nothing is sent after that."""
    deadline = time.monotonic() + timeout

    def left() -> float:
        rest = deadline - time.monotonic()
        if rest <= 0 or cancelled.is_set():
            raise OSError("out of time")
        if len(held) > 1:
            held[1].settimeout(rest)
        return rest

    conn = _CONNECTION(host, timeout=timeout)
    held.append(conn)
    try:
        headers = {"User-Agent": "aitools-alerts", "Accept": "application/json", "Accept-Encoding": "identity"}
        if etag is not None:
            headers["If-None-Match"] = etag
        conn.connect()  # name lookup, TCP and TLS; the one phase nothing can cut short
        if getattr(conn, "sock", None) is not None:
            # Kept here: http.client forgets the socket (conn.sock is None) once a response
            # that closes the connection takes it over, and the body is still to be read.
            held.append(conn.sock)
        left()  # a lookup that outlived the wait sends nothing
        conn.request("GET", path, headers=headers)
        left()
        r = conn.getresponse()
        left()
        if r.status != 200:
            return r.status, None, b""
        if (r.getheader("Content-Encoding") or "identity").strip().lower() != "identity":
            raise OSError("encoded body")
        chunked = (r.getheader("Transfer-Encoding") or "").strip().lower() == "chunked"
        length = (r.getheader("Content-Length") or "").strip()
        if not chunked and (not length.isascii() or not length.isdigit()):
            raise OSError("no usable length")  # nothing says where the body ends
        if not chunked and int(length) > limit:
            raise TooLarge()
        body = bytearray()
        while piece := r.read(65536):  # a chunk cut short raises in http.client
            body += piece
            if len(body) > limit:
                raise TooLarge()
            left()
        if not chunked and len(body) != int(length):
            raise OSError("body cut short")  # read(n) returns early at EOF without raising
        return 200, r.getheader("ETag"), bytes(body)
    finally:
        conn.close()


def default_fetch(url: str, etag: str | None, limit: int, timeout: float):
    """(status, ETag header or None, body) of one GET, or OSError. Only
    https to one of the three hosts, no port, no userinfo. No redirect is
    followed (http.client has none) and no proxy variable is read. The whole
    request, name lookup and TLS included, gets ``timeout`` seconds: it runs
    in a daemon thread; when the time is up the thread is told to stop, its
    connection is shut, and it is not waited for (a name lookup cannot be
    interrupted, but nothing is sent once it returns). A 200 body is returned
    only when it arrived whole (see ``_request``). The error never carries
    text from the response. ``TooLarge`` when a 200 states or sends more than
    ``limit``: the source answered, with what this reader does not take (nx25)."""
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.netloc not in HOSTS or parts.query or parts.fragment:
        raise OSError("refused URL")
    box: list = []
    held: list = []
    cancelled = threading.Event()

    def go():
        try:
            box.append(_request(parts.netloc, parts.path, etag, limit, timeout, held, cancelled))
        except TooLarge:
            box.append(TooLarge)
        except Exception:  # network, TLS, protocol, framing: a failed read
            box.append(None)

    worker = threading.Thread(target=go, name="aitools-alerts-verify", daemon=True)
    worker.start()
    worker.join(timeout)
    if worker.is_alive():
        cancelled.set()
        for thing in reversed(list(held)):  # the socket, then the connection: wake a blocked read
            try:
                if thing is not held[0]:
                    thing.shutdown(socket.SHUT_RDWR)
                thing.close()
            except Exception:
                pass
        raise OSError("fetch failed")
    if not box or box[0] is None:
        raise OSError("fetch failed")
    if box[0] is TooLarge:
        raise TooLarge()
    return box[0]


# ------------------------------------------------------------------ typed fields

class Unsaved(OSError):
    """``run`` read the sources and could not write the cache. ``cache``: what it read, so
    the caller can still act on it (0z4e: a read that ends a demotion is not lost to a
    full disk)."""

    def __init__(self, cache: dict):
        super().__init__("the source check's cache could not be written")
        self.cache = cache


class TooLarge(OSError):
    """A 200 whose body is past the limit of its source."""

    def __init__(self):
        super().__init__("too large")


class _Bad(ValueError):
    """A response that is not what the endpoint's format says."""


def _is(v, kind, nullable=False):
    if v is None and nullable:
        return v
    if type(v) is not kind:
        raise _Bad("wrong type")
    return v


def _strict(body: bytes):
    return json.loads(body.decode("utf-8"), object_pairs_hook=schema._no_duplicates,
                      parse_constant=schema._reject_constant)


def _kev_catalog(catalog) -> dict:
    """{CVE id: [entry, ...]} of a catalog that is whole: a version, and as
    many entries as it says it has, each with its id."""
    _is(catalog, dict)
    _is(catalog.get("catalogVersion"), str)
    items = _is(catalog.get("vulnerabilities"), list)
    if _is(catalog.get("count"), int) != len(items):
        raise _Bad("count")
    out: dict = {}
    for it in items:
        out.setdefault(_is(_is(it, dict).get("cveID"), str), []).append(it)
    return out


def _kev_readings(entries: dict, cve: str) -> list:
    """The readings of one CVE id: one per catalog entry; name null when the
    catalog does not list it."""
    return [{"cve_id": cve, "name": " ".join(x for x in (_is(e.get("vendorProject"), str).strip(),
                                                         _is(e.get("product"), str).strip()) if x)}
            for e in entries.get(cve, [])] or [{"cve_id": cve, "name": None}]


def _rating(obj) -> tuple:
    """(severity word or None, CVSS vector or None) of a GitHub advisory entry, the
    database's or a repository's: "unknown" is no word; the vector is the first of
    version 3's, version 4's and the older ``cvss`` field's."""
    severity = _is(obj.get("severity"), str, True)
    vector = None
    by_version = _is(obj.get("cvss_severities"), dict, True) or {}
    for holder in (by_version.get("cvss_v3"), by_version.get("cvss_v4"), obj.get("cvss")):
        text = _is(_is(holder, dict, True) or {}, dict).get("vector_string")
        if _is(text, str, True) and vector is None:
            vector = text
    return None if severity == "unknown" else severity, vector


def _patched(text) -> str | None:
    """A repository advisory's ``patched_versions`` as a first patched version, or None
    when it states no fix (null, empty, or the word "none"). The vendor types the field
    freely, so it is taken only when it is one version ``versions`` reads; any other
    text refuses the response (``_Bad``): a rule row that asks for a patch must not be
    met by a sentence, nor a stop_using row because a real fix was unreadable."""
    if text is None:
        return None
    text = _is(text, str).strip()
    if not text or text.lower() == "none":
        return None
    if versions.parse(text) is None:
        raise _Bad("patched_versions")
    return text


def _repo_reading(obj, lookup_id: str, repo: str) -> dict:
    """The ``ghsa`` fields of an api.github.com/repos/<repo>/security-advisories response
    (ai-tools-alerts#19tb). The response must say it is this advisory of this repository
    (``ghsa_id``, ``url``) and that it is published, or withdrawn: a draft is not read.
    ``type`` is null, since only the database states one, and ``repository`` is ``repo``,
    so the ruleset reads it as the vendor's own for a product whose authority lists that
    repository and as a source anyone can write for any other. The ids it names are not
    returned: nothing is read on from a vendor's word."""
    if _is(obj, dict).get("ghsa_id") != lookup_id:
        raise _Bad("another advisory")
    m = _REPO_URL.fullmatch(_is(obj.get("url"), str))
    if m is None or f"{m.group(1)}/{m.group(2)}".lower() != repo or m.group(3) != lookup_id:
        raise _Bad("url")
    withdrawn = _is(obj.get("withdrawn_at"), str, True)
    if _is(obj.get("state"), str) != "published" and withdrawn is None:
        raise _Bad("state")
    severity, vector = _rating(obj)
    packages = []
    for v in _is(obj.get("vulnerabilities"), list, True) or []:
        pkg = _is(_is(v, dict).get("package"), dict)
        packages.append({"ecosystem": _is(pkg.get("ecosystem"), str).lower(), "name": _is(pkg.get("name"), str),
                         "range": _is(v.get("vulnerable_version_range"), str, True) or None,
                         "first_patched": _patched(v.get("patched_versions"))})
    cwes = {_is(c, str) for c in _is(obj.get("cwe_ids"), list, True) or []}
    cwes |= {_is(_is(c, dict).get("cwe_id"), str) for c in _is(obj.get("cwes"), list, True) or []}
    return {"ghsa_id": lookup_id, "type": None, "withdrawn_at": withdrawn, "repository": repo, "severity": severity,
            "cvss_vector": vector, "cwes": sorted(cwes), "packages": ruleset.ordered(packages)}


def _repo_names(obj) -> list:
    """The CVE ids a repository advisory response states for itself (ai-tools-alerts#92pz):
    its ``cve_id`` and the CVEs among its ``identifiers``. The vendor's word about which
    CVE its own advisory is; no other id it names is kept or read on. Anything else in
    those two fields is passed over and refuses nothing: the reading of a GHSA first id
    (19tb) is what it was."""
    listed = obj.get("identifiers") if isinstance(obj, dict) else None
    named = [obj.get("cve_id")] if isinstance(obj, dict) else []
    named += [i.get("value") for i in (listed if isinstance(listed, list) else []) if isinstance(i, dict)]
    found = sorted({norm_id(n) for n in named if isinstance(n, str) and ruleset.source_of(norm_id(n)) == "kev"})
    return found if len(found) <= MAX_NAMES else []  # more than a record may name: it ties nothing, and is read


def _ghsa_reading(obj, lookup_id: str):
    """(fields, the ids the response names) of an api.github.com/advisories response."""
    if _is(obj, dict).get("ghsa_id") != lookup_id:
        raise _Bad("another advisory")
    repo = _is(obj.get("repository_advisory_url"), str, True)
    if repo is not None:
        m = _REPO_URL.fullmatch(repo)
        if m is None or m.group(3) != lookup_id:
            raise _Bad("repository_advisory_url")
        repo = f"{m.group(1)}/{m.group(2)}".lower()
    severity, vector = _rating(obj)
    packages = []
    for v in _is(obj.get("vulnerabilities"), list, True) or []:
        pkg = _is(_is(v, dict).get("package"), dict)
        packages.append({"ecosystem": _is(pkg.get("ecosystem"), str).lower(), "name": _is(pkg.get("name"), str),
                         "range": _is(v.get("vulnerable_version_range"), str, True) or None,
                         "first_patched": _is(v.get("first_patched_version"), str, True) or None})
    fields = {"ghsa_id": lookup_id, "type": _is(obj.get("type"), str, True),
              "withdrawn_at": _is(obj.get("withdrawn_at"), str, True), "repository": repo,
              "severity": severity, "cvss_vector": vector,
              "cwes": sorted({_is(_is(c, dict).get("cwe_id"), str) for c in _is(obj.get("cwes"), list, True) or []}),
              "packages": ruleset.ordered(packages)}
    named = [obj.get("cve_id")] + [i.get("value") for i in _is(obj.get("identifiers"), list, True) or []
                                   if isinstance(i, dict)]
    return fields, named


def _osv_reading(obj, lookup_id: str):
    """(fields, the ids the response names) of an api.osv.dev/v1/vulns response."""
    if _is(obj, dict).get("id") != lookup_id:
        raise _Bad("another entry")
    packages = []
    for a in _is(obj.get("affected"), list, True) or []:
        pkg = _is(_is(a, dict).get("package"), dict, True)
        if pkg is not None:
            packages.append({"ecosystem": _is(pkg.get("ecosystem"), str).lower(), "name": _is(pkg.get("name"), str),
                             "range": None, "first_patched": None})
    fields = {"osv_id": lookup_id, "withdrawn": _is(obj.get("withdrawn"), str, True),
              "packages": ruleset.ordered(packages)}
    return fields, _is(obj.get("aliases"), list, True) or []


def _pair(rng, first_patched) -> list | None:
    """[range, first patched version] as a GitHub advisory states them, the range without
    its spaces, or None when ``versions`` cannot read them: only text of the version
    grammar is ever kept. A missing range states nothing to compare with: None."""
    if not isinstance(rng, str) or not (first_patched is None or isinstance(first_patched, str)):
        return None
    rng = "".join(rng.split())
    ok = len(rng) <= 128 and versions.check("0", rng, first_patched) is not None
    return [rng, first_patched] if ok else None


def _record(rs, source: str, readings: list, named, etag, now: int) -> dict:
    """What is kept of one id's good read: per scope product the level and
    whether the class may lower; the reading's own ``lowers`` (its authority
    about a product it does not name, and about which other ids are the same
    advisory); the ids it names, each only in the exact form ``norm_id``
    returns; the ETag when it has an ETag's shape. No other text of the source.

    ``ranges`` (swfe): per scope product, one item for each package entry of a GitHub
    advisory that binds to it: its ``_pair``, or None when it cannot be read (the
    readable ones still count). [None] for a product an OSV entry names: its ranges are
    not read. The catalog states no version: a KEV record has none.

    KEV not listing a CVE is no authority: the catalog holds what is known to
    be exploited, and says nothing about the rest."""
    support: dict = {}
    ranges: dict = {}
    lowers = True
    for fields in readings:
        found = rs.read(source, fields)
        for name, s in found.items():
            if name not in support or _RANK[s.level] > _RANK[support[name][0]]:
                support[name] = [s.level, s.lowers, s.stop_using]  # 9kgk: stop_using completes this level
        if source == "osv":
            ranges.update((name, [None]) for name in found)
        for pkg in fields["packages"] if source == "ghsa" else ():
            pair = _pair(pkg["range"], pkg["first_patched"])
            for name in rs.read(source, {**fields, "packages": [pkg]}):  # the products this package binds to
                held = ranges.setdefault(name, [])
                if pair not in held:
                    held.append(pair)
        lowers = lowers and rs.lowers(source, fields) and not (source == "kev" and fields["name"] is None)
    if not isinstance(named, list) or len(named) > MAX_NAMES:
        raise _Bad("names")  # cut short, a tied id could silently become untied
    names = sorted({n for n in (norm_id(x) for x in named) if n is not None})
    return {"etag": etag if isinstance(etag, str) and _ETAG.fullmatch(etag) else None, "at": now,
            "lowers": lowers, "support": support, "names": names, "ranges": ranges}


# ------------------------------------------------------------------ results

def judge(level: str, product: str | None, records, complete: bool, rs, actions=(), fixed=None) -> dict:
    """One product's result. ``product``: its scope name, None for a posted product that
    is none (``scope_of``). ``records``: what was kept of each counted id. A former name
    (aabw) is judged as every scope product it stands for (``Ruleset.stands_for``): the
    highest support any of them has is its support, and a record may lower only when
    its support for each of them may. And silence proves nothing for it: the name was
    a wider entry once ("MCP servers and clients" matched any MCP server), so a thread
    under it may be about a product that is none of those. When no source that may
    lower names one of them, the result is ``unknown``, why ``unauthoritative``, never
    ``unsupported``; a withdrawn advisory still names its package.
    Support from a source its subject's attacker can write (``lowers`` false)
    confirms nothing and contradicts nothing: it only makes the result unknown.
    The source's level is what a post with the thread's ``actions`` and ``fixed``
    version may carry (9kgk, ``Ruleset.action_level``): a KEV listing with no fix
    known supports high, not critical.

    ``level`` may be ``none``, a retraction (c1g2). That is confirmed only when a
    source that may lower names this product and supports nothing for it (a withdrawn
    advisory): a source that is silent about the product confirms no retraction.

    At ``notice``, the lowest level a post carries, the same finding is ``confirmed``,
    why ``withdrawn`` (tavj): the relay bot has no retraction, so an alert whose advisory
    was withdrawn stands at notice, and that is not "the source never supported it"."""
    def out(result, why, source):
        return {"result": result, "why": why, "source": source}
    names = sorted(rs.stands_for(product))
    if not names:
        return out(UNKNOWN, "no-source", None)  # not in this reader's scope file: it cannot judge
    s, may_lower = ruleset.NONE, True  # s: the highest level a source that may set one gives
    stop = False  # a source gives s through a stop_using row
    named = False  # a source that may lower states something about this product
    for r in records:
        owns = [r["support"][n] for n in names if n in r["support"]]
        for own in owns:
            named = named or own[1]
            if own[1] and _RANK[own[0]] > _RANK[s]:
                s, stop = own[0], False
            if own[1] and own[0] == s:
                stop = stop or own[2]
        may_lower = may_lower and (all(own[1] for own in owns) if owns else r["lowers"])
    s = rs.action_level(s, actions, product, fixed, stop_using=stop)
    if _RANK[s] > _RANK[level]:
        return out(CONTRADICTED, "below-source", s)  # rests on bodies that were read: a missing one could only add
    if not complete:
        # One read missing: the source's level is only a lower bound. It is reported as one
        # (0z4e): support that arrived whole is support, whatever else could not be read.
        return out(UNKNOWN, "unread", s if s != ruleset.NONE else None)
    if s == level and (level != ruleset.NONE or (named and may_lower)):
        return out(CONFIRMED, "match", s)
    if not named and product not in rs.products():
        return out(UNKNOWN, "unauthoritative", s)  # a former name its sources do not name: not theirs to deny
    if not may_lower or level == ruleset.NONE:
        # y484: asked at "none", whole reads of authorities that do not name the product are
        # ``silent``: no withdrawal (nothing is confirmed), and no support either, which is
        # what ends a remembered refusal of a withdrawal (``lowering(whole=True)``).
        return out(UNKNOWN, "silent" if may_lower and s == ruleset.NONE else "unauthoritative", s)
    if s == ruleset.NONE and named and level == _LEVELS[1]:
        return out(CONFIRMED, "withdrawn", s)
    if s == ruleset.NONE:
        return out(CONTRADICTED, "unsupported", s)
    if level == "critical":
        return out(CONTRADICTED, "above-source", s)
    return out(UNKNOWN, "reading", s)


def summary(products: dict) -> tuple[str, str]:
    """A thread's (result, why): the worst any of its products has. One
    supported product never confirms another."""
    for result in (CONTRADICTED, UNKNOWN, CONFIRMED):
        for why in _WHYS[result]:
            if any(p["result"] == result and p["why"] == why for p in products.values()):
                return result, why
    return UNKNOWN, "unread"


def pkey(product) -> str:
    """The key of one product's result: its ecosystem and its name as posted (2mgd).
    Two entries with one name under two ecosystems are two products: neither's result
    stands for the other's. A line feed is in neither field (``schema.validate``)."""
    return f"{product.ecosystem}\n{product.name}"


def _resolved(name, ecosystem) -> str | None:
    """The name a posted name is judged as under ``ecosystem``: the scope product it is
    (``check.scope_name``), else the former product name it is (``check.former_name``,
    aabw: a thread keeps the name it was posted under), else None."""
    return check.scope_name(name, ecosystem) or check.former_name(name, ecosystem)


def scope_of(product) -> str | None:
    """The scope product a posted product is judged as, or a former product name, which
    stands for the scope products that list it (``Ruleset.stands_for``); or None."""
    return _resolved(product.name, product.ecosystem)


class _Target:
    """What a thread's published state asks of the sources. ``products``: the keys
    (``pkey``) of its products; ``scope``: per key the scope product it is judged as,
    None for one that is no scope product by the rule an installation is matched with."""

    def __init__(self, adv):
        self.first = norm_id(adv.id)
        seen = {self.first}
        self.aliases = [a for a in (norm_id(x) for x in adv.aliases) if a is not None
                        and not (a in seen or seen.add(a))]
        self.level = adv.level
        self.products = sorted({pkey(p) for p in adv.products})
        self.scope = {pkey(p): scope_of(p) for p in adv.products}
        self.eco = {pkey(p): p.ecosystem for p in adv.products}
        # 9kgk: what the post can be acted on with; the source's level is held to it
        self.fixed = {pkey(p): p.fixed for p in adv.products}
        self.actions = [(a.verb, a.target, a.value) for a in adv.actions]
        # tavj: an asked state whose higher levels are all claimed from the first id's fields
        self.claimed = getattr(adv, "claimed", False) is True
        # nx25: a lowering or retraction is asked about (``at_level``). Every listed alias then
        # counts, and the state has its own key: a post's result never answers for a lowering.
        self.asked = isinstance(adv, Asked)
        self.others = [a for a in self.aliases if ruleset.source_of(a) != "kev"]  # its GHSA and MAL aliases
        self.key = hashlib.sha256(json.dumps(
            {"id": self.first, "aliases": sorted(self.aliases), "level": self.level, "products": self.products,
             "fixed": self.fixed, "actions": sorted(self.actions, key=repr),
             **({"claimed": True} if self.claimed else {}), **({"asked": True} if self.asked else {})},
            sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()

    def ids(self) -> list:
        return [self.first, *self.aliases]

    def judge(self, key, records, complete, rs) -> dict:
        """The result of the product with this key, judged as its scope product. An
        action whose target is that product in another spelling counts as naming it."""
        name = self.scope[key]
        actions = [(v, name if name is not None and _resolved(t, self.eco[key]) == name else t, x)
                   if type(t) is str else (v, t, x) for v, t, x in self.actions]
        return judge(self.level, name, records, complete, rs, actions, self.fixed.get(key))


@dataclass(frozen=True)
class Asked(schema.Advisory):
    """A thread's widest state at a published lower level: what the sources are asked
    about. ``claimed``: every level the thread stated above it rests on the first id's
    fields (``claimed``); part of the state's key, because it changes how the catalog's
    silence is read (``_Run.thread``)."""
    claimed: bool = False


def at_level(adv, level: str, claimed: bool = False):
    """``adv`` as a published lowering or retraction would leave it: what the sources
    are asked about (c1g2). ``level`` may be ``none`` (retracted), which no post carries,
    or ``withdrawn`` (y484, a relay bot's withdrawal), which asks about the same state."""
    level = ruleset.NONE if level == wire.WITHDRAWN else level
    return Asked(**{**{f.name: getattr(adv, f.name) for f in fields(schema.Advisory)}, "level": level},
                 claimed=claimed is True)


def claimed(adv, level: str, stated, rs=None, pin=None) -> bool:
    """Whether every level above ``level`` that the thread of ``adv`` has stated rests on
    its first id's fields (tavj). ``stated``: ``pull.Thread.stated``, (level, the event's
    claim or None) for the root and each reply that names a level.

    True only when each such statement carries a claim that is well formed, names the
    thread's first id (``norm_id`` of both), that this reader's ruleset reproduces for
    every product of ``adv`` (``ruleset.check_claim`` gives ``ok``, under ``pin``), and
    whose level is at least the stated one. A statement with no claim, a curator's, one
    whose claim names another id (support this reader does not read as the thread's) or
    whose fields give this reader another level, may rest on a reading of prose: False.
    False too with no statement at all, with no product, and for an id that names no
    source. A claim is the relay-bot key's word and proves nothing alone: it decides
    only whether a result this machine read from the source itself may confirm a
    lowering below the ruleset's ``reading_cap``, or read the catalog's silence. Never
    raises."""
    try:
        rs = rs or ruleset.load()
        first = norm_id(adv.id)
        names = [p.name for p in adv.products]
        gone = level == wire.WITHDRAWN  # y484: below every level, so every statement needs its claim
        if first is None or not stated or not names or not (gone or level in rs.levels):
            return False  # and never for a retraction ("none"), which no result confirms
        for said, claim in stated:
            if said not in rs.levels:
                return False
            if not gone and rs.rank(said) <= rs.rank(level):
                continue
            if claim is None or norm_id(ruleset.parse_claim(claim)["id"]) != first \
                    or rs.rank(claim["level"]) < rs.rank(said) \
                    or any(ruleset.check_claim(claim, n, pin, rs) != "ok" for n in names):
                return False
        return True
    except Exception:  # a hostile claim, a damaged ruleset: nothing is claimed
        return False


def lowering(adv, level: str, cache: dict | None, now: float, rs=None, stated=None, pin=None, *,
             whole: bool = False) -> bool | None:
    """What the cached results say about lowering ``adv`` to ``level`` (c1g2; the
    ``check`` of ``pull.standing``). ``adv`` is ``pull.widest`` of the thread and
    ``stated`` its ``stated``.

    False: a source supports more for some product (``below-source``). It stays False
    however old the result is: too high is the safe side.

    True: every product's sources were read whole, every one of them an authority, none
    gives more than ``level`` (``match``, ``withdrawn``, ``reading``, ``unsupported``),
    and they were read no more than FRESH_S ago by this machine's clock (``run`` reads
    such a state again every day, and a failed read is ``unread`` at once). And either
    ``level`` is not below the ruleset's ``reading_cap``, or the state is ``claimed``
    (tavj): a reading of prose may hold an alert at up to ``reading_cap`` and this reader
    cannot see readings, so fields that give less prove nothing below it unless the
    thread's signed claims say every higher level rested on those fields. A retraction
    (``none``) is never True.

    ``level`` may be ``withdrawn`` (y484, a relay bot's withdrawal): one question, asked
    of the state at ``none``, that also settles the notice an unconfirmed withdrawal is
    read as. False when a source supports more than notice for some product, at any age.
    True only when the state is claimed (every level the thread stated), was read no
    more than FRESH_S ago, and every product's result is ``confirmed`` at ``none``: whole
    reads of authorities that name the product and support nothing for it. None for
    anything else, a source that supports exactly notice among them: the reader then
    takes the withdrawal as a lowering to notice nobody has checked. ``whole``, for
    ending a refusal: True when fresh whole reads of authorities give no product more than
    notice (withdrawn, supported at exactly notice, or no longer named: ``silent``).

    None: anything else, and ``verify = "off"`` (``cache`` None).

    ``whole`` asks a weaker question, for ending a refusal this machine remembers
    (``cli._note_offers``): True whenever the fresh results rest on whole reads of
    authorities that give no more than ``level``, claimed or not."""
    if cache is None:
        return None
    rs = rs or ruleset.load()
    said = claimed(adv, level, stated, rs, pin)
    asked = at_level(adv, level, said)
    products = result_for(asked, cache)
    if not products:
        return None
    whys = {p["why"] for p in products.values()}
    held = cache["results"].get(_Target(asked).key)
    if level == wire.WITHDRAWN:
        # y484: asked at "none", where ``judge`` confirms only whole reads of authorities
        # that name the product and support nothing for it, which only a withdrawn
        # advisory gives. Support of exactly notice contradicts the hiding and not the
        # notice the withdrawal is read as, so it settles nothing; more than notice refuses.
        over = [p for p in products.values() if p["why"] == "below-source"]
        if any(p["source"] != "notice" for p in over):
            return False
        fresh = held is not None and 0 <= now - held["at"] <= FRESH_S
        done = all(p["result"] == CONFIRMED and p["why"] == "match" for p in products.values())
        if whole:
            return True if fresh and held.get("whole") is True and all(
                p in over or p["why"] in ("match", "silent") for p in products.values()) else None
        return True if said and fresh and done else None
    if "below-source" in whys:
        return False
    if not whys <= {"match", "withdrawn", "reading", "unsupported"} or level not in rs.levels \
            or held is None or not 0 <= now - held["at"] <= FRESH_S:
        return None
    return True if whole or said or rs.rank(level) >= rs.rank(rs.reading_cap) else None


def support(adv, level: str, cache: dict | None, rs=None, stated=None, pin=None, floor: str = "notice", also=()):
    """(the highest level a source supports, the time of the result that shows it) among
    what this machine has read against lowering ``adv`` to ``level``, or None (ha3b).
    ``adv`` is ``pull.widest`` of the thread, ``level`` its published offer (a level, or
    ``withdrawn``) and ``floor`` the level the offer brings the thread to (notice for a
    withdrawal).

    The cached results read: the lowering's own question (``at_level``, as ``lowering``
    reads it), and those of ``also``, the thread's states as this reader shows and judges
    them (``cli._evidence``). They pick aliases by different rules, so one can hold
    support another does not. A product's ``below-source`` result counts, at any age (it
    rests on bodies that were read), when it names a level above ``floor`` and the result
    is of the state's own products. The time is the newest among every result that shows
    support above ``floor``, whatever level it shows: a come-down must rest on a read
    made after all of them."""
    if cache is None:
        return None
    rs = rs or ruleset.load()
    top = at = None
    for state in (at_level(adv, level, claimed(adv, level, stated, rs, pin)), *also):
        t = _Target(state)
        held = cache["results"].get(t.key)
        if held is None or set(held["products"]) != set(t.products):
            continue
        for p in held["products"].values():
            if p["why"] == "below-source" and _RANK.get(p["source"], 0) > _RANK[floor]:
                top = _RANK[p["source"]] if top is None else max(top, _RANK[p["source"]])
                at = held["at"] if at is None else max(at, held["at"])
    return None if top is None else (_LEVELS[top], at)


def allowed_at(adv, level: str, cache: dict | None, now: float, rs=None, stated=None, pin=None) -> int | None:
    """When the result was read by which the sources allow lowering ``adv`` to ``level``
    (ha3b): a fresh result that confirms it (``lowering``) or that rests on whole reads of
    authorities giving no more (``whole``). None when the cache holds no such result. The
    time is the start of the run that read it, by this machine's clock."""
    if cache is None:
        return None
    rs = rs or ruleset.load()
    if lowering(adv, level, cache, now, rs, stated, pin) is not True \
            and lowering(adv, level, cache, now, rs, stated, pin, whole=True) is not True:
        return None
    held = cache["results"].get(_Target(at_level(adv, level, claimed(adv, level, stated, rs, pin))).key)
    return None if held is None else held["at"]


def _states(q, rng, first_patched) -> bool:
    """Product entry ``q`` states what the source does: it matches every version the
    source's range does, and its ``fixed`` is absent or the source's first patched
    version. ``fixed`` is the version an upgrade is sent to (``check.plan``): too low
    hides installations the source calls vulnerable, too high names a version the
    source did not call the fix."""
    return versions.covers(rng, first_patched, q.affected, q.fixed) and (
        q.fixed is None or (first_patched is not None and versions.parse(q.fixed) == versions.parse(first_patched)))


def narrowing(adv, products, cache: dict | None, now: float, shown=None, *, whole: bool = False) -> bool | None:
    """What the cached results say about showing ``products`` in place of the products a
    thread shows (swfe; ``check.narrowing`` of ``pull.standing``). ``adv`` is
    ``pull.widest`` of the thread, the state the sources were asked about; ``products`` its
    ``narrowed``; ``shown`` the entries it shows now (``Thread.wide``'s; default: those of
    ``adv``). Never ``adv``'s where they differ: ``widest`` fills an entry that states no
    ``fixed`` with the first one the thread stated, which the thread's own signer chose,
    and a list equal to that filled state is not "nothing changed".

    Per product, by the matcher's own rule (2mgd, ``scope_of``): entries that are one
    scope product are taken together, whatever their spelling; an entry that is no scope
    product is its own product, by its ecosystem and its name in lower case. Two names
    the matcher tells apart are two products here, so no confirmed list names an
    installation otherwise than the matcher will read it. A product whose entries are the same in
    ``shown`` and ``products``, spelling included, is not asked about. For any other, with
    the version ranges the thread's authorities state for that scope product (``ranges``
    of the result; a None item is one this reader cannot compare; an entry that is no
    scope product has none):

    1. Every readable range must be stated (``_states``), in every ecosystem ``shown``
       holds for the product, by an entry of ``products`` for it in that ecosystem. If one
       is not: False. A shorter range, another ``fixed``, a product dropped that the source
       states versions for, an entry moved to another ecosystem. It rests on bodies that
       arrived whole, so it holds on a partial read and at any age.
    2. Every entry of ``products`` for it that ``shown`` does not hold must be in an
       ecosystem ``shown`` holds for the product and state one of the ranges: a correct
       entry never carries a wrong one through, and neither does a new name. If one
       does not: False when the reads were whole and every range of the product was
       readable; else not settled.
    3. No range, or one that cannot be compared: not settled.

    True: every changed product is settled, the thread's reads were whole, and they were
    made no more than FRESH_S ago by this machine's clock. None: anything else, a failed
    read and ``verify = "off"`` among them.

    ``whole`` asks a weaker question, for a thread one of whose narrowings this machine
    has refused (``cli._note_offers``): True whenever fresh whole reads do not contradict
    the list, settled or not."""
    if cache is None or adv.posted_by != BOT:
        return None
    t = _Target(adv)
    held = cache["results"].get(t.key) if t.first is not None else None
    if held is None or "ranges" not in held:
        return None
    def which(p):
        name = scope_of(p)
        return (None, p.ecosystem, p.name.lower()) if name is None else name

    mine: dict = {}
    theirs: dict = {}
    for p in adv.products if shown is None else shown:
        mine.setdefault(which(p), []).append(p)
    for q in products:
        theirs.setdefault(which(q), []).append(q)
    settled = True
    for name in {*mine, *theirs}:
        own, new = mine.get(name, []), theirs.get(name, [])
        if set(own) == set(new):
            continue
        items = held["ranges"].get(name, []) if type(name) is str else []
        pairs = [x for x in items if x is not None]
        ecosystems = {p.ecosystem for p in own}
        if not all(any(q.ecosystem == e and _states(q, r, f) for q in new) for e in ecosystems for r, f in pairs):
            return False  # rule 1
        comparable = bool(pairs) and len(pairs) == len(items)
        if not all(q in own or (q.ecosystem in ecosystems and any(_states(q, r, f) for r, f in pairs)) for q in new):
            if comparable and held["whole"]:
                return False  # rule 2
            settled = False
        settled = settled and comparable  # rule 3
    return True if (settled or whole) and held["whole"] and 0 <= now - held["at"] <= FRESH_S else None


def fixed_stated(adv, product, cache: dict | None) -> bool | None:
    """Whether a source states the ``fixed`` version of ``product``, an entry of thread state
    ``adv`` as it is shown, as a first patched version (ai-tools-alerts#53fy). From the
    cached result only. A relay-bot reply that raises ``fixed`` is joined at once (a
    widening fails open), and ``check.plan`` sends the upgrade to it: False here is what
    takes the version out of that upgrade.

    False: the thread's reads were whole, its authorities state at least one version
    range for the product's scope product, this reader can compare every one of them,
    and none gives ``fixed`` as its first patched version (``versions.parse`` of both,
    as ``_states`` compares them). True: one does, on whatever read.

    None, nothing known: no cache (``verify = "off"``), a post no relay bot signed, an
    entry with no ``fixed``, a product that is no scope product, a state with no result
    (a reply that changes ``fixed`` is a new state: ``_Target.key``), a read that was
    not whole (an unread alias may be the advisory that states it; a failed read leaves
    ``whole`` False, ``_entry``), no range (the catalog states none), and a range this
    reader cannot compare (an OSV entry's), and a product the sources support at no
    level (a withdrawn advisory). No age limit: the result of a relay-bot
    match is read again daily (``cli._source_check``)."""
    if cache is None or adv.posted_by != BOT or product.fixed is None:
        return None
    t = _Target(adv)
    held = cache["results"].get(t.key) if t.first is not None else None
    name = scope_of(product)
    if held is None or "ranges" not in held or name is None:
        return None
    items = held["ranges"].get(name, [])
    want = versions.parse(product.fixed)
    if want is not None and any(x is not None and x[1] is not None and versions.parse(x[1]) == want for x in items):
        return True
    # only a source that supports the product contradicts its ``fixed``: a withdrawn advisory
    # still lists its ranges, and what it no longer supports is 0z4e's question, not this one
    r = held["products"].get(pkey(product))
    if r is None or r["source"] in (None, ruleset.NONE):
        return None
    return False if items and None not in items and held["whole"] is True else None


def state_key(adv) -> str:
    """The published state a result was computed for: the first id, the
    aliases, the level and the products (ecosystem and name)."""
    return _Target(adv).key


# ------------------------------------------------------------------ the cache

def _empty(digest: str) -> dict:
    return {"version": VERSION, "ruleset": digest, "kev": None, "sources": {}, "results": {}, "tried": {}, "since": {},
            "counted": {}}


def _well_formed(c, digest: str) -> bool:
    try:
        return _shape_ok(c, digest)
    except (TypeError, ValueError, KeyError, AttributeError, RecursionError):  # e.g. a list where a word belongs
        return False


def _shape_ok(c, digest: str) -> bool:
    if not isinstance(c, dict) or set(c) != set(_empty(digest)) or c["version"] != VERSION or c["ruleset"] != digest:
        return False

    def tag(v):
        return v is None or isinstance(v, str) and _ETAG.fullmatch(v) is not None

    def when(v):
        return type(v) is int and 0 <= v <= schema.MAX_TIMESTAMP

    def stated(v):
        return isinstance(v, dict) and all(
            isinstance(n, str) and isinstance(r, list) and len(r) <= MAX_PAIRS and all(
                x is None or isinstance(x, list) and len(x) == 2 and _pair(*x) == x for x in r) for n, r in v.items())

    k = c["kev"]
    if k is not None and not (isinstance(k, dict) and set(k) == {"etag", "at"} and tag(k["etag"]) and when(k["at"])):
        return False
    if not isinstance(c["sources"], dict) or not isinstance(c["results"], dict):
        return False
    for i, r in c["sources"].items():
        if norm_id(i) != i or not isinstance(r, dict) or set(r) != {"etag", "at", "lowers", "support", "names", "ranges"} \
                or not stated(r["ranges"]) or not tag(r["etag"]) or not when(r["at"]) or type(r["lowers"]) is not bool \
                or not isinstance(r["support"], dict) or not isinstance(r["names"], list) \
                or len(r["names"]) > MAX_NAMES or not all(isinstance(n, str) and norm_id(n) == n for n in r["names"]) \
                or not all(isinstance(n, str) and isinstance(s, list) and len(s) == 3 and type(s[0]) is str and s[0] in _LEVELS
                           and type(s[1]) is bool and type(s[2]) is bool for n, s in r["support"].items()):
            return False
    # nx25: per alias id [when a request for it was last made, what it met]; per CVE first
    # id, when a run first left one of its aliases unknown, and the aliases that count
    def cve(i):
        return norm_id(i) == i and ruleset.source_of(i) == "kev"
    if not isinstance(c["tried"], dict) or not isinstance(c["since"], dict) or not isinstance(c["counted"], dict) \
            or not all(norm_id(i) == i and isinstance(v, list) and len(v) == 2 and when(v[0])
                       and type(v[1]) is str and v[1] in _ANSWERS for i, v in c["tried"].items()) \
            or not all(cve(i) and when(v) for i, v in c["since"].items()) \
            or not all(cve(i) and isinstance(v, list) and len(v) <= MAX_LISTED and len(set(map(str, v))) == len(v)
                       and all(isinstance(a, str) and norm_id(a) == a and not cve(a) for a in v)
                       for i, v in c["counted"].items()):
        return False
    for key, r in c["results"].items():
        if not (isinstance(key, str) and _HEX.fullmatch(key)) or not isinstance(r, dict) \
                or set(r) - {"ranges", "whole"} != {"at", "products"} or not when(r["at"]) \
                or not isinstance(r["products"], dict) or ("ranges" in r) != ("whole" in r) \
                or "ranges" in r and not (stated(r["ranges"]) and type(r["whole"]) is bool):
            return False
        for name, p in r["products"].items():
            if not isinstance(name, str) or not isinstance(p, dict) or set(p) != {"result", "why", "source"} \
                    or type(p["result"]) is not str or type(p["why"]) is not str \
                    or p["result"] not in _WHYS or p["why"] not in _WHYS[p["result"]] \
                    or not (p["source"] is None or type(p["source"]) is str and p["source"] in _LEVELS):
                return False
    return True


def load(state_dir, rs=None) -> dict:
    """The cache in ``state_dir``, or an empty one when the file is missing,
    unreadable, of another shape, or was written under another ruleset
    digest: nothing computed under other rules is used, ETags included."""
    digest = (rs or ruleset.load()).digest
    try:
        with open(Path(state_dir) / FILE, "rb") as f:
            data = f.read(MAX_CACHE_BYTES + 1)
        cache = _strict(data) if len(data) <= MAX_CACHE_BYTES else None
    except (OSError, ValueError, RecursionError):
        cache = None
    return cache if _well_formed(cache, digest) else _empty(digest)


def result_for(adv, cache: dict | None) -> dict | None:
    """{product key (``pkey``): {result, why, source}} for a thread, from the cache
    only. None for a thread no relay bot posted. ``cache`` None is
    ``verify = "off"``: every product is unknown, and no file was read."""
    if adv.posted_by != BOT:
        return None
    t = _Target(adv)

    def every(why):
        return {p: {"result": UNKNOWN, "why": why, "source": None} for p in t.products}
    if cache is None:
        return every("off")
    if t.first is None:
        return every("no-source")
    held = cache["results"].get(t.key)
    return dict(held["products"]) if held is not None and set(held["products"]) == set(t.products) else every("unread")


# ------------------------------------------------------------------ a run

class _Run:
    def __init__(self, cache, rs, fetch, now, clock, start):
        self.cache, self.rs, self.fetch, self.now, self.clock, self.start = cache, rs, fetch, now, clock, start
        self.requests = 0
        self.exhausted = False
        self.memo: dict = {}  # id -> record or None, for this run
        self.kev: dict | None = None  # the catalog this run read: {CVE id: entries}
        self.kev_asked = self.kev_unchanged = False
        self.stated: dict | None = None  # swfe: ``ranges`` and ``whole`` of the thread last judged
        self.how = "none"  # nx25: what the last ``_get`` met: see there
        self.missed: set = set()  # nx25: the GHSA and MAL ids whose read the budget did not make
        # 19tb: the GHSA ids the database answered 404 for in this run; the second pass's own
        # count; and what a repository answered, (id, repo) -> record or None. None of it is
        # stored, and none is in ``memo``: an alias is judged by the database's answer alone.
        self.absent: set = set()
        self.repo_requests = 0
        self.repo_memo: dict = {}
        self.repo_open: set = set()  # 92pz: the (id, repo) a request was not made for, or met no answer for

    def spent(self) -> bool:
        """The run's 30 seconds are over."""
        if self.clock() - self.start >= RUN_SECONDS:
            self.exhausted = True
        return self.exhausted

    def _spend(self) -> float | None:
        """Count one request and give its timeout, or None when the run's
        requests or seconds are used up."""
        left = RUN_SECONDS - (self.clock() - self.start)
        if self.requests >= MAX_FETCHES or left <= 0:
            self.exhausted = True
            return None
        self.requests += 1
        return min(TIMEOUT, left)

    def _spend_repo(self) -> float | None:
        """Count one repository request (19tb) and give its timeout, or None when the
        second pass's requests or the run's seconds are used up. It takes none of the
        first pass's requests and ends no thread's turn."""
        left = RUN_SECONDS - (self.clock() - self.start)
        if self.repo_requests >= MAX_REPO_FETCHES or left <= 0:
            return None
        self.repo_requests += 1
        return min(TIMEOUT, left)

    def repos(self, t) -> tuple:
        """The repositories a thread's ids are asked of (19tb): those ``spec/scope.json``
        lists as an advisory location of a product the thread is judged as
        (``Ruleset.repositories``), sorted. Never a repository an event names. With more
        than MAX_REPOS none: which ones a member reads depends on the thread alone."""
        found = sorted({r for name in t.scope.values() if name is not None for r in self.rs.repositories(name)})
        return tuple(found) if len(found) <= MAX_REPOS else ()

    def asks(self, t) -> tuple:
        """The ids of thread ``t`` its repositories are asked for in this run: those of
        ``repo_asks`` that the database answered 404 for and, beside a CVE first id, that
        count for it on this machine (``_aliases``, nx25): another thread's request for
        the same id makes it no alias of this one."""
        counted = self.cache["counted"].get(t.first, ())
        return tuple(i for i in repo_asks(t.first, t.aliases, self.repos(t))
                     if i in self.absent and (i == t.first or i in counted))

    def vendor(self, t, i: str | None = None, ask: bool = True) -> dict | None:
        """The record of the vendor's own advisory ``i`` (the thread's first id when not
        given, 19tb; an alias beside a CVE first id, 92pz), which the database answered
        404 for in this run, or None: no such answer, no repository, no request left, or
        no 200 that arrived whole, parsed strictly and is a reading the ruleset accepts.
        Its repositories are asked in order and the first record ends the read; an answer
        is kept for the run per (id, repository). Nothing is stored and no ETag is sent:
        each read asks for the body. The record's ``names`` are the CVE ids the entry
        states for itself (``_repo_names``); its ``lowers`` is false, so nothing is read
        on from them. ``repo_open`` takes (id, repository) when that request was not made
        or met no answer: what the entry would say is then not known (``pending``).
        Not ``ask``: no request is made, and an answer this run already has is still used."""
        i = t.first if i is None else i
        if i not in self.absent:
            return None
        for repo in self.repos(t):
            key = (i, repo)
            if key not in self.repo_memo:
                try:
                    url = repo_url(i, repo)
                except ValueError:  # a scope file with a repository this reader does not ask: none is read
                    return None
                if not ask:
                    self.repo_open.add(key)
                    return None
                got = self._get(url, None, "ghsa", self._spend_repo)
                if self.how in ("cut", "none"):
                    self.repo_open.add(key)
                if self.how == "cut":
                    return None  # no request was made: nothing is known, and nothing kept
                rec = None
                if got is not None:
                    try:
                        rec = _record(self.rs, "ghsa", [_repo_reading(got[2], i, repo)], _repo_names(got[2]), None,
                                      self.now)
                    except (_Bad, ruleset.RulesetError, TypeError, AttributeError):
                        rec = None
                self.repo_memo[key] = rec
            if self.repo_memo[key] is not None:
                return self.repo_memo[key]
        return None

    def pending(self, t, i: str) -> bool:
        """Whether a repository of thread ``t`` that was to be asked for ``i`` was not, or
        gave no answer (92pz): one of its own, whatever another product's answered."""
        return any((i, repo) in self.repo_open for repo in self.repos(t))

    def _get(self, url, etag, source, spend=None):
        """(status, etag, decoded body or None) or None on any failure.

        ``how`` (nx25) says what was met. ``cut``: no request was made, the run's budget
        is spent. ``record``: a 200 that arrived whole and parsed, or a 304 to the ETag
        sent. ``absent``: a 404, the source has no such entry. ``refused``: the source
        answered and this reader does not take the answer: a 200 that is too large or
        does not parse, or a 4xx other than 403, 404, 408 and 429. ``none``: no answer
        (a timeout, a network or TLS error, a redirect, 403, 408, 429, 5xx). Whoever
        chooses an id can arrange ``absent`` and ``refused``, never ``none``."""
        timeout = (spend or self._spend)()
        self.how = "cut" if timeout is None else "none"
        if timeout is None:
            return None
        try:
            status, tag, body = self.fetch(url, etag, LIMITS[source], timeout)
        except TooLarge:
            self.how = "refused"
            return None
        except Exception:  # nothing of the failure is kept or shown: its text may quote the response
            return None
        try:
            if status == 304:
                if etag is None:
                    return None
                self.how = "record"
                return 304, None, None
            if status != 200:
                if status == 404:
                    self.how = "absent"
                elif type(status) is int and 400 <= status < 500 and status not in (403, 408, 429):
                    self.how = "refused"
                return None
            self.how = "refused"  # a 200: what is wrong with it from here on is the answer's
            if type(body) is not bytes or len(body) > LIMITS[source]:
                return None
            got = 200, tag, _strict(body)
            self.how = "record"
            return got
        except Exception:
            return None

    def _ask_kev(self, known: set) -> None:
        """The one request for the catalog. It carries the stored ETag only
        when every CVE id known to be wanted has a record read at that ETag."""
        self.kev_asked = True
        sources, held = self.cache["sources"], self.cache["kev"]
        etag = held["etag"] if held else None
        if etag is None or any(sources.get(i, {}).get("etag") != etag for i in known):
            etag = None  # an id not read at that ETag needs the body
        got = self._get(KEV_URL, etag, "kev")
        if got is None:
            return
        if got[0] == 304:
            self.kev_unchanged = True
            return
        try:
            self.kev = _kev_catalog(got[2])
        except _Bad:
            return
        tag = got[1] if isinstance(got[1], str) and _ETAG.fullmatch(got[1]) else None
        self.cache["kev"] = {"etag": tag, "at": self.now}

    def read(self, lookup_id: str, known_cves=frozenset()) -> dict | None:
        """What is kept of this id's read, asked for at most once a run. None:
        the read failed or was not made. A stored record is never a fallback
        for a failed read; a 304 to its own ETag is the one way it is used.

        nx25: for a GHSA or MAL id the request is remembered in ``tried``: when it was
        made and what it met (``_get``; a body the ruleset or the endpoint's format
        refuses is ``refused``). A 404 gives no record here, like any failed read; what
        it means for an alias is ``_aliases``'s to say. A read the budget did not make
        is not remembered."""
        if lookup_id in self.memo:
            return self.memo[lookup_id]
        source, sources = ruleset.source_of(lookup_id), self.cache["sources"]
        held, rec = sources.get(lookup_id), None
        if source == "kev":
            if not self.kev_asked:
                self._ask_kev(set(known_cves) | {lookup_id})
            if self.kev is not None:
                try:
                    tag = self.cache["kev"]["etag"]
                    rec = _record(self.rs, "kev", _kev_readings(self.kev, lookup_id), [], tag, self.now)
                except (_Bad, ruleset.RulesetError, TypeError, AttributeError):
                    rec = None
            elif self.kev_unchanged and held is not None and held["etag"] == self.cache["kev"]["etag"]:
                rec = held
        else:
            got = self._get(url_of(lookup_id), held["etag"] if held else None, source)
            how = self.how
            if got is not None and got[0] == 304:
                rec = held
            elif got is not None:
                try:
                    fields, named = (_ghsa_reading if source == "ghsa" else _osv_reading)(got[2], lookup_id)
                    rec = _record(self.rs, source, [fields], named, got[1], self.now)
                except (_Bad, ruleset.RulesetError, TypeError, AttributeError):
                    rec, how = None, "refused"
            if how == "cut":
                self.missed.add(lookup_id)
            else:
                self.cache["tried"][lookup_id] = [self.now, how]
            if how == "absent" and source == "ghsa":
                self.absent.add(lookup_id)  # 19tb: ``vendor`` may ask its repository, after every read of this pass
        if rec is not None:
            sources[lookup_id] = rec
        self.memo[lookup_id] = rec
        return rec

    def thread(self, t: _Target, known_cves, first: dict | None = None, tied=None, short: bool = False) -> dict:
        """{product key: result} for one thread.

        Which other ids are the same advisory is the source's word, never the
        bot's. When the first id is a GHSA or MAL id and its response is an
        authority (``lowers``), the ids that response names are read, whether
        or not the thread lists them: dropping an alias takes nothing away.
        When the first id is a CVE (KEV names no other id), each GHSA or MAL
        alias the thread lists is read, and counts only when its own response
        is an authority and names that CVE. Anything else adds nothing.

        The catalog not listing a CVE is no authority, with one exception (tavj): for a
        claimed state (``claimed``) it is. The thread's signed claims then say the
        catalog listed this CVE for this product, this machine's whole read says it
        does not, and nothing the thread stated rests on anything else.

        Which aliases of a CVE first id are read, and when the read is complete, is
        ``_aliases``'s rule (nx25), except for a state asked about as a lowering
        (``_Target.asked``): there every listed alias counts, at most MAX_ALIASES of
        them, each read with a record in this run, and a 404 is a failed read.

        ``tied`` (92pz): beside a CVE first id, {alias: the record of the vendor's own
        entry for it} for aliases the database lacks (``vendor``) whose entry names that
        CVE. The vendor says, in its own repository, that its advisory is this CVE: the
        record counts like one the database ties, and stands for the read of an alias
        the database once tied and has no entry for now. It makes no read whole, and a
        state asked about as a lowering is never given any. What it may conclude is
        ``run``'s to hold to support. ``short``: such an entry could not be asked for or
        gave no answer, so the read is not complete."""
        self.stated = None
        # 19tb: ``first`` given is the vendor's own advisory (``vendor``), for a GHSA first id
        # the database lacks. It is no authority about other ids, so nothing else is read.
        first = first if first is not None else self.read(t.first, known_cves)
        if first is None:
            return {p: t.judge(p, [], False, self.rs) for p in t.products}
        from_kev = ruleset.source_of(t.first) == "kev"
        if t.claimed and from_kev and not first["lowers"] and not first["support"]:
            first = dict(first, lowers=True)  # judged so, stored as it was read
        records = [first]
        held = self.cache["sources"]

        def weight(alias) -> int:
            """What this machine last read ``alias`` to support for the thread's products,
            as a rank; 0 when it did not count. Read first: only MAX_ALIASES are read,
            and a reply that puts other aliases in front must not push out the one
            whose support refused a lowering."""
            r = held.get(alias)
            if r is None or not r["lowers"] or t.first not in r["names"]:
                return 0
            return max((_RANK[r["support"][p][0]] for name in t.scope.values() for p in self.rs.stands_for(name)
                        if p in r["support"] and r["support"][p][1]), default=0)
        if from_kev:
            related = sorted((a for a in t.aliases if ruleset.source_of(a) != "kev"), key=lambda a: -weight(a))
        else:
            related = [n for n in first["names"] if n != t.first] if first["lowers"] else []
        if from_kev and not t.asked:
            complete, whole = self._aliases(t, records, known_cves, tied or {})
            complete = complete and not short
        else:
            whole = len(related) <= MAX_ALIASES
            for a in related[:MAX_ALIASES]:
                rec = self.read(a, known_cves)
                if rec is None:
                    whole = False
                elif not from_kev or (rec["lowers"] and t.first in rec["names"]):
                    records.append(rec)
            complete = whole

        def pairs(p):
            """The version ranges the counted authorities state for scope product ``p``,
            each once; a None item is one this reader cannot compare."""
            out: list = []
            for r in records:
                if p in r["support"] and r["support"][p][1]:  # only a source that may lower
                    out += [x for x in r["ranges"].get(p, []) if x not in out]
            return out
        self.stated = {"ranges": {p: pairs(p) for p in sorted({n for n in t.scope.values() if n is not None})},
                       "whole": whole}
        return {p: t.judge(p, records, complete, self.rs) for p in t.products}

    def _aliases(self, t: _Target, records: list, known_cves, vendor=()) -> tuple:
        """Read aliases of a CVE first id and add the records that count to ``records``;
        returns (the read is complete, it is whole) (nx25).

        The aliases that count are at most MAX_LISTED per first id: the first this machine
        saw a thread of it list (``counted``, filled in the thread's order and kept while a
        current thread lists them). Later signed events cannot displace one, whatever date
        they carry, so a signer who adds aliases cannot keep one untried for good, and
        cannot push out one this machine already counts.

        An alias is, by what the cache holds for its id: tied (its stored record is an
        authority that names the first id; it stays tied whatever a later read answers),
        answered (its last request met a 404, the source has no such entry, or a record
        that does not tie it: neither supports, lowers or ties anything), or unknown: the
        last request met no answer or an answer this reader refused, or none was made.
        ALIAS_WAIT_S after a run first left an alias of this first id unknown (``since``,
        kept per first id: a signed change of the thread restarts nothing), an unknown
        alias whose last request met a refused answer is waived. One that met no answer
        never is: a signer can choose an id whose entry this reader refuses, and cannot
        make a member's reads fail. An answer stands only as long as the last request
        for the alias got one: a refresh that fails makes it unknown again.

        Complete: no unknown alias is left that is not waived, and every tied alias
        returned a record in this run. Nothing remembered stands in for a read of a tied
        alias, and no deadline waives one. Whole, which a narrowing is confirmed on
        (swfe), is the rule a lowering keeps: at most MAX_ALIASES aliases listed, each
        read with a record in this run.

        Read: every tied alias; MAX_ALIASES of the unknown ones not waived, longest
        untried first, so those that fail every run cannot keep another from its turn;
        and one of the waived and of the answered ones not tried for RETRY_S (an
        advisory can come to name the CVE), in a place no other alias can take.

        ``vendor`` (92pz): {alias: record} of the vendor's own entries that name the first
        id, for aliases the database answered 404 for in this run (``thread``). Each is
        added to ``records``, and is the record of this run for a tied alias."""
        tried, since = self.cache["tried"], self.cache["since"]
        first, now = t.first, self.now
        kept = self.cache["counted"].setdefault(first, [])
        kept += [a for a in t.others if a not in kept][:MAX_LISTED - len(kept)]
        aliases = [a for a in kept if a in t.others]

        def met(a):
            return tried[a][1] if a in tried else None

        def state(a) -> str:
            return _alias_state(self.cache, first, a)

        def at(a) -> int:
            """When ``a`` was last tried; never, for one dated after the clock."""
            return tried[a][0] if a in tried and tried[a][0] <= now else 0
        if since.get(first, 0) > now:
            since[first] = now  # written while the clock was ahead: it counts from now
        late = first in since and now - since[first] >= ALIAS_WAIT_S

        def waits(a) -> bool:
            return state(a) == "unknown" and not (late and met(a) == "refused")
        picks = aliases  # at most MAX_ALIASES: all of them, every run, which is what ``whole`` needs
        if len(aliases) > MAX_ALIASES:
            def oldest(some):
                return sorted(some, key=lambda a: (at(a), a))
            tied = [a for a in aliases if state(a) == "tied"]
            rest = [a for a in aliases if a not in tied and not waits(a)
                    and (state(a) == "unknown" or now - at(a) >= RETRY_S)]
            picks = tied + oldest(a for a in aliases if waits(a))[:MAX_ALIASES] + oldest(rest)[:1]
        got = {a: self.read(a, known_cves) for a in picks}
        tied = [a for a in aliases if state(a) == "tied"]
        got.update((a, self.memo[a]) for a in tied if a not in got and a in self.memo)  # read for another thread
        records += [got[a] for a in tied if got.get(a) is not None]
        records += [vendor[a] for a in aliases if a in vendor and got.get(a) is None]
        if any(state(a) == "unknown" and a in tried for a in aliases):
            since.setdefault(first, now)
        # A read the budget did not make leaves the run's reads short of what it set out to
        # read: nothing is judged complete on them (0z4e: no old result under a new time).
        complete = not any(waits(a) for a in aliases) and all(got.get(a) is not None or a in vendor for a in tied) \
            and not any(a in self.missed for a in picks)
        # every alias the state lists, not only those that count for the first id
        whole = len(t.others) <= MAX_ALIASES and all(got.get(a) is not None for a in t.others)
        return complete, whole


def _alias_state(cache: dict, first: str, alias: str) -> str:
    """``tied``, ``answered`` or ``unknown``: what ``alias`` is beside CVE first id ``first``
    by what the cache holds (nx25, ``_Run._aliases``). A stored record that ties stays
    tied; otherwise only what the last request met counts, so a record kept from an
    earlier read is no answer once a later request was refused or met none."""
    r = cache["sources"].get(alias)
    if r is not None and r["lowers"] and first in r["names"]:
        return "tied"
    return "answered" if cache["tried"].get(alias, (0, None))[1] in ("absent", "record") else "unknown"


def _settled(held, products: dict, asked: bool) -> dict:
    """``products``, or for an asked state (c1g2) with the held result of each product that
    said a source supports more, when the new read only failed: a contradiction of a
    lowering stays until sources read whole say otherwise, so nobody ends it by making a
    read fail or by crowding the run's budget. Only those products' results are kept
    (0z4e): every other product has what this run read, so support just read is not
    lost, and an old "unsupported" is not stored again as if found today."""
    if asked and held is not None and set(held["products"]) == set(products) \
            and any(p["why"] == "below-source" for p in held["products"].values()) \
            and any(p["why"] == "unread" for p in products.values()) \
            and not any(p["why"] == "below-source" for p in products.values()):
        return {name: held["products"][name] if held["products"][name]["why"] == "below-source" else r
                for name, r in products.items()}
    return products


def _entry(now: int, products: dict, stated, held, whole: bool) -> dict:
    """A result entry (swfe). ``stated``: the version ranges this run read for the thread
    and whether its reads were whole (``_Run.stated``); None when it read none, and then
    the ranges ``held`` (the entry before) had are kept, since a contradiction they hold
    stands at any age. ``whole`` False: the products are not what this run computed from
    whole reads (the run was cut short, or an earlier contradiction is kept over a
    failed read), so the entry confirms no narrowing however new its time is."""
    out = {"at": now, "products": products}
    if stated is not None:
        out.update(ranges=stated["ranges"], whole=stated["whole"] and whole)
    elif held is not None and "ranges" in held:
        out.update(ranges=held["ranges"], whole=False)
    return out


def _due(at: int, now: int) -> bool:
    """A result read at ``at`` is old enough to be read again. One dated after the clock is
    (0z4e): written while the clock was ahead, it would otherwise wait out that date."""
    return at > now or now - at >= RETRY_S


def _tried(held, now: int) -> int:
    """When a state was last tried, for the order of a run. Never, for one with no result
    and for one dated after the clock (0z4e): it must not queue behind threads that fail
    every run until its date comes."""
    return 0 if held is None or held["at"] > now else held["at"]


def _waits(t: _Target, results: dict, now: int) -> bool:
    """A thread is read when its published state has no result, when a read it
    needed failed, and, a day later, when its result is anything but
    confirmed: a source read minutes before it changed must not stand for good."""
    held = results.get(t.key)
    if held is None or set(held["products"]) != set(t.products):
        return True
    whys = {p["why"] for p in held["products"].values()}
    return "unread" in whys or (whys - {"match", "no-source"} and _due(held["at"], now))


def run(current, wanted, state_dir, fetch=None, now: float | None = None, clock=time.monotonic, rs=None,
        recheck=()) -> dict:
    """Read the sources for the threads of ``wanted`` that need it and save
    the cache; returns it. ``current``: every current advisory (what the
    cache keeps); ``wanted``: the ones this run may read (all of them, or
    those matching this machine). ``recheck``: the states among them whose
    result authorises a lowering (c1g2): each is read again once its result is
    RETRY_S old, a confirmed one too, so a source that changed is seen. Threads waiting (``_waits``) are taken
    longest untried first, then highest level, so no thread that keeps failing
    holds the others back. The 30 seconds run from this call. The state lock
    is not held: a pull must not wait. Raises ``Unsaved``, which carries the results,
    when the cache cannot be written."""
    start = clock()
    rs = rs or ruleset.load()
    fetch = fetch or default_fetch
    now = int(time.time() if now is None else now)
    cache = load(state_dir, rs)
    results = cache["results"]
    targets = {}
    for adv in wanted:
        if adv.posted_by == BOT:
            t = _Target(adv)
            if t.first is not None:
                targets.setdefault(t.key, t)
    again = {_Target(adv).key for adv in recheck}
    waiting = sorted((t for t in targets.values() if _waits(t, results, now)
                      or (t.key in again and _due(results[t.key]["at"], now))),
                     key=lambda t: (_tried(results.get(t.key), now), -_RANK[t.level], t.key))
    known = {i for t in waiting for i in [t.first, *cache["sources"].get(t.first, {}).get("names", [])]
             if ruleset.source_of(i) == "kev"}
    job = _Run(cache, rs, fetch, now, clock, start)
    took = []  # 19tb: the threads this pass read, in its order
    cut = None  # 92pz: the thread the pass was cut short on; its result is the one kept below
    plain: dict = {}  # 92pz: thread key -> what the pass judged from the database and the catalog alone
    for t in waiting:
        if job.spent():
            break
        took.append(t)
        asked = job.requests
        products = job.thread(t, known)
        if job.exhausted:
            cut = t
            # Not tried in full: its result stays as it was. But a thread that spent
            # requests has had its turn, or it would come first again every run.
            if any(p["why"] == "below-source" for p in products.values()):
                # tavj: what was read before the budget ran out supports more. That rests on
                # bodies that arrived whole, whatever was not read: kept, so the lowering it
                # contradicts is refused and never runs out its 72 hours unchecked.
                results[t.key] = _entry(now, products, job.stated, results.get(t.key), False)
            elif job.requests > asked:
                held = results.get(t.key)
                # c1g2: not for a state whose result authorises a lowering. Kept with a new
                # time, an old ``match`` would read as confirmed today, and would stand in
                # for what the requests this run did make had found. It is unread instead,
                # unless it was a contradiction (``_settled``).
                # 0z4e: nor is an old "unsupported" kept with a new time (it would read as
                # found again today, with no whole read behind it), nor anything when the
                # requests this run did make read support: that is stored, as the lower
                # bound an incomplete read reports (``judge``).
                keep = (held is not None and set(held["products"]) == set(t.products) and t.key not in again
                        and not any(p["why"] == "unsupported" for p in held["products"].values())
                        and not any(p["source"] not in (None, ruleset.NONE) for p in products.values()))
                results[t.key] = _entry(now, held["products"] if keep else _settled(
                    results.get(t.key), products, t.key in again),
                    job.stated, held, False)  # swfe: what was read still refuses a narrowing, and confirms none
            break
        plain[t.key] = products, job.stated
        kept = _settled(results.get(t.key), products, t.key in again)
        results[t.key] = _entry(now, kept, job.stated, results.get(t.key), kept is products)
    # 19tb: the second pass. A GHSA first id the database answered 404 for is asked of the
    # vendor's repository, after every request above and with its own count, so none of
    # them is displaced or delayed. A thread it reads gets that read's result in place of
    # ``unread``; one it does not reach is asked again next run, as any unread thread is.
    # They take turns, so threads whose repository read fails every run (a signer can post
    # five such) keep no other waiting.
    # 92pz: a CVE-first thread is asked for the GHSA aliases the database lacks (``repo_asks``),
    # which can take up to MAX_REPO_FETCHES requests, so every thread must come first in some
    # hour, whichever threads wait beside it (the first pass's count decides that, and it
    # changes from run to run). The order is by a hash of this run's time, to the second,
    # and the thread's key: each run every thread has an equal chance of each place, nothing
    # is stored, and a signer, who does not know the second a member's check runs in, can
    # choose no state that keeps ahead of another. No run is promised to a thread; the
    # chance that one has not come first falls by a fixed share with every run.
    # Not a state asked about as a lowering, which no repository entry confirms, and not
    # the thread the first pass was cut short on.
    # Support only: beside a CVE first id an entry can make a product's result ``match`` or
    # ``below-source``, what its fields support, and no other: every other result is what
    # the database and the catalog gave (``plain``). A vendor's entry that is withdrawn or
    # states less confirms no withdrawal and denies no support. Nor does it add to the version
    # ranges kept for the thread (swfe): those stay the first pass's.
    asking = [t for t in took if job.asks(t) and (ruleset.source_of(t.first) == "ghsa" or not (t.asked or t is cut))]
    asking.sort(key=lambda t: hashlib.sha256(f"{now}:{t.key}".encode()).digest())
    late = False
    for t in asking:
        late = late or clock() - start >= RUN_SECONDS  # the run's seconds are over: no request from here on
        if ruleset.source_of(t.first) == "ghsa":
            rec = job.vendor(t, None, not late)  # late: an answer another thread already got is still read
            if rec is None:
                continue
            products = job.thread(t, known, first=rec)
        else:
            # Judged again from this run's reads, all memoised (only an alias the first pass
            # asked the database for is asked here), with the entries that name the CVE.
            asks = job.asks(t)
            tied = {a: r for a in asks if (r := job.vendor(t, a, not late)) is not None and t.first in r["names"]}
            products, stated = plain[t.key]
            if any(job.pending(t, a) for a in asks if a not in tied) \
                    and any(p["result"] != CONFIRMED for p in products.values()):
                # An entry that could tie an alias went unasked or unanswered, and a result is
                # not confirmed without it: not final. Unread, so the thread is read again in
                # the next run (or ``below-source``, which rests on what was read).
                short = job.thread(t, known, short=True)
                products = {p: r if r["result"] == CONFIRMED else short[p] for p, r in products.items()}
            if tied:
                more = job.thread(t, known, tied=tied)
                products = {p: more[p] if more[p]["why"] in ("match", "below-source") else r for p, r in products.items()}
            if products == plain[t.key][0]:
                continue
            job.stated = stated
        kept = _settled(results.get(t.key), products, t.key in again)
        results[t.key] = _entry(now, kept, job.stated, results.get(t.key), kept is products)
    live = [_Target(adv) for adv in current if adv.posted_by == BOT and norm_id(adv.id) is not None]
    keys = {t.key for t in live}
    ids = {i for t in live for i in t.ids()}
    ids |= {n for i in list(ids) for n in cache["sources"].get(i, {}).get("names", [])}
    cache["results"] = {k: v for k, v in results.items() if k in keys}
    cache["sources"] = {i: r for i, r in cache["sources"].items() if i in ids}
    # nx25: an alias's attempts are kept as long as its id is; an alias counts for a first
    # id as long as a current thread of it lists it; a first id's deadline is kept as long
    # as one that counts is unknown, by the rule the reads go by (``_alias_state``). Over
    # every state of it: one state without such an alias must not restart the clock of another.
    cache["tried"] = {i: v for i, v in cache["tried"].items() if i in ids}
    lists: dict = {}
    for t in live:
        lists.setdefault(t.first, set()).update(t.others)
    cache["counted"] = {i: kept for i, v in cache["counted"].items() if (kept := [a for a in v if a in lists.get(i, ())])}
    cache["since"] = {i: at for i, at in cache["since"].items()
                      if any(_alias_state(cache, i, a) == "unknown" for a in cache["counted"].get(i, ()))}
    try:
        write_json(Path(state_dir) / FILE, cache)
    except OSError:
        raise Unsaved(cache) from None
    return cache
