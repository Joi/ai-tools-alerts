"""The level of an alert as a function of structured source fields (s6mt).

One module for the poster and the member CLI: it imports nothing from
``aitools_alerts.poster``. ``spec/ruleset.json`` holds the level table, the TTL per
level and the authoritative-source table; ``spec/scope.json`` binds a source's
package or KEV name to a product by exact identity. Both files are inside one
digest, which the trust root pins.

A reading is ``(source, fields)``: what one of three sources states about one
advisory id, as typed fields and nothing else. ``Ruleset.level(readings, product)``
is the level those readings support for that product, or ``NONE``. A claim is the
tuple a poster signs, ``{id, source, fields, ruleset, level, confirmed_at,
checked_at}``; ``canonical`` is its byte form and ``check_claim`` the offline check:
this reader's own ruleset must give the claim's level for the claim's fields.
``Ruleset.stands_until`` and ``level_at`` say how long a level stands after a claim's
``confirmed_at`` and ``checked_at`` (r0ra): the reader's computed expiry.
``Ruleset.action_level`` holds a level to ``action_cap`` when the post's actions are not
complete (9kgk): a critical needs an upgrade to a stated version, or stop_using where a
reading of a malicious release gives it.
No function here fetches anything, and no string of a reading is ever printed.
"""

from __future__ import annotations

import functools
import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass, replace
from datetime import datetime

from . import schema

__all__ = ["VERSION", "NONE", "RulesetError", "Support", "Ruleset", "Pin", "load", "canonical",
           "parse_claim", "parse_pin", "outdated", "check_claim", "source_of", "ordered",
           "cvss_metrics", "norm", "class_of", "index", "UNCONFIRMED_DAYS"]

VERSION = 5  # the only ruleset version this reader evaluates (m50q: four more weaknesses in the channel rows)
# A check that could not confirm (confirmed_at unchanged, checked_at new) holds a level
# no longer than this after the last confirmation. A constant until a ruleset version
# carries it: a new key in spec/ruleset.json changes the digest the trust root pins.
UNCONFIRMED_DAYS = 45
NONE = "none"  # no reading supports the product: unlisted, withdrawn or not bound
SOURCES = ("kev", "ghsa", "osv")
MAX_INT = 2**53 - 1
MAX_TEXT = 1001  # kev.name: two fields of 500 and a space
MAX_LIST = 50  # cwes
MAX_PACKAGES = 1000  # an advisory lists every affected package and range
_CLAIM_KEYS = frozenset({"id", "source", "fields", "ruleset", "level", "confirmed_at", "checked_at"})
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
_GHSA = re.compile(r"GHSA(?:-[0-9a-z]{4}){3}")
_OSV = re.compile(r"[A-Za-z][A-Za-z0-9]{0,15}-[A-Za-z0-9][A-Za-z0-9._:-]{0,95}")
_CWE = re.compile(r"CWE-[0-9]{1,6}")
_REPOSITORY = re.compile(r"[a-z0-9][a-z0-9._-]{0,99}/[a-z0-9._-]{1,100}")
_AUTHORITY_REPO = re.compile(r"github\.com/(" + _REPOSITORY.pattern + r")/")  # an authority prefix that is one repository
# A registry as the source names it, in lowercase: "npm", "crates.io", "debian:12", "github actions".
_ECOSYSTEM = re.compile(r"[a-z0-9](?:[a-z0-9 .:-]{0,62}[a-z0-9.])?|")
_METRIC = re.compile(r"[A-Z]{1,3}:[A-Za-z]{1,12}")
_WHEN = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z")
# The base metrics every vector of a version states, in the order it states them, with
# the values each takes (FIRST's CVSS 3.1 and 4.0 specifications).
_NAL, _LH, _NLH = ("N", "A", "L", "P"), ("L", "H"), ("N", "L", "H")
_CVSS_BASE = {
    "3": (("AV", _NAL), ("AC", _LH), ("PR", _NLH), ("UI", ("N", "R")), ("S", ("U", "C")),
          ("C", _NLH), ("I", _NLH), ("A", _NLH)),
    "4": (("AV", _NAL), ("AC", _LH), ("AT", ("N", "P")), ("PR", _NLH), ("UI", ("N", "P", "A")),
          ("VC", _NLH), ("VI", _NLH), ("VA", _NLH), ("SC", _NLH), ("SI", _NLH), ("SA", _NLH)),
}
_SHA256 = re.compile(r"[0-9a-f]{64}")
_GHSA_TYPES = frozenset({"reviewed", "unreviewed", "malware"})
_SEVERITIES = frozenset({"low", "medium", "high", "critical"})
_PACKAGE_KEYS = frozenset({"ecosystem", "name", "range", "first_patched"})
_SOURCE_WHEN = frozenset({"type", "vendor_own", "id_prefix"})
_RULE_WHEN = frozenset({"scope", "channel_if", "cwe_any", "cvss_av", "patched"})
_TOP_KEYS = frozenset({"version", "description", "levels", "ttl_days", "class_cap", "channel_if_cap", "reading_cap",
                       "action_cap", "fields", "sources", "rules"})
_FIELDS = {"kev": ("cve_id", "name"),
           "ghsa": ("ghsa_id", "type", "withdrawn_at", "repository", "severity", "cvss_vector", "cwes", "packages"),
           "osv": ("osv_id", "withdrawn", "packages")}
_DASHES = re.compile("[\u2010-\u2015\u2212]")
_SPACES = re.compile(r"\s+")
_ASCII = re.compile(r"[\x20-\x7e]*")  # every string of a reading, a claim and the digest's input


class RulesetError(ValueError):
    """A ruleset, a reading, a claim or a pin is malformed."""


def _fail(why: str):
    raise RulesetError(why)


# ------------------------------------------------------------------ scope identity

def norm(text: str) -> str:
    """NFKC, lowercase, Unicode dashes to "-", whitespace runs to one space, so
    compatibility characters and spacing cannot dodge an identity."""
    return _SPACES.sub(" ", _DASHES.sub("-", unicodedata.normalize("NFKC", text).lower()))


def class_of(entry) -> str | None:
    """The entry's scope class (channel, catalog, out), or None when it has none."""
    c = getattr(entry, "scope_class", None)
    return c if type(c) is str and c in schema.SCOPE_CLASSES else None


def index(entries) -> dict[str, schema.ScopeEntry]:
    """{identity: the entry, resolved to its component where the identity is one}. A
    resolved component carries its own name and identities, its own authority or the
    entry's, and no components: the product a post names and the ledger keys."""
    out: dict[str, schema.ScopeEntry] = {}
    for e in entries:
        if class_of(e) is None:
            continue
        for c in getattr(e, "components", ()):
            own = c.authority if getattr(c, "authority", None) is not None else e.authority
            hit = replace(e, name=c.name, match=list(c.match), authority=tuple(own), components=(),
                          package=getattr(c, "package", None))
            for m in c.match:
                out.setdefault(norm(m).strip(), hit)
        whole = replace(e, components=())
        for m in e.match:
            out.setdefault(norm(m).strip(), whole)
    return out


# ------------------------------------------------------------------ canonical form

def _plain(v, depth: int = 0) -> None:
    """Refuse anything the canonical form does not define: a float, an integer JSON
    readers disagree on, and any string that is not printable ASCII. Unicode is left
    out whole: which characters exist, and what they normalise to, differs between
    the Unicode versions two readers run, and a name that one reader folds to a
    product's identity and another does not would give two levels under one digest.
    Every identity in spec/scope.json is ASCII, so a name outside ASCII binds nothing."""
    if v is None or type(v) is bool:
        return
    if type(v) is int:
        if abs(v) > MAX_INT:
            _fail("an integer outside the exact range")
        return
    if type(v) is str:
        if not _ASCII.fullmatch(v):
            _fail("a string with a character outside printable ASCII (U+0020 to U+007E)")
        return
    if depth >= 12:  # a claim nests 4 deep; the digest's input (the scope file) 8
        _fail("nested too deeply")
    if type(v) is list:
        for x in v:
            _plain(x, depth + 1)
        return
    if type(v) is dict:
        for k, x in v.items():
            if type(k) is not str or not k:
                _fail("an object key that is not text")
            _plain(k)
            _plain(x, depth + 1)
        return
    _fail(f"a value of type {type(v).__name__}")


def canonical(obj) -> bytes:
    """The one byte form of a claim (or of any object the digest covers): keys sorted
    by code point at every depth, no whitespace; every string is printable ASCII, so the
    bytes are ASCII and no escape but those of the quote and the backslash occurs."""
    _plain(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


# ------------------------------------------------------------------ readings

def source_of(advisory_id) -> str | None:
    """The source an advisory id is looked up in: its shape decides, never a URL."""
    if not isinstance(advisory_id, str):
        return None
    if _CVE.fullmatch(advisory_id):
        return "kev"
    if _GHSA.fullmatch(advisory_id):
        return "ghsa"
    if _OSV.fullmatch(advisory_id) and not advisory_id.upper().startswith(("CVE-", "GHSA-")):
        return "osv"
    return None


def _opt_text(v, what: str, limit: int = MAX_TEXT):
    if v is not None and not (type(v) is str and 1 <= len(v) <= limit and v == v.strip()):
        _fail(f"{what} must be null or trimmed text of at most {limit} characters")
    return v


def _one_of(v, allowed: frozenset, what: str):
    if v is not None and not (type(v) is str and v in allowed):
        _fail(f"{what} must be null or one of {sorted(allowed)}")


def _when(v, what: str):
    """null, or the RFC 3339 UTC time the source states: only a real time is a withdrawal."""
    if v is None:
        return
    try:
        if type(v) is not str or not _WHEN.fullmatch(v):
            raise ValueError
        datetime.strptime(v[:19], "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        _fail(f"{what} must be null or a UTC time, YYYY-MM-DDTHH:MM:SS[.fraction]Z")


def cvss_metrics(vector) -> dict[str, str] | None:
    """{metric: value} of a CVSS 3.0, 3.1 or 4.0 vector, or None when it is not one:
    every base metric of the version, each once, with a value the version defines,
    and any further metrics, each named once. Version 4.0 fixes the order (the base
    metrics first, in the specification's order); 3.0 and 3.1 allow any order. A
    vector that is cut short or states a metric twice has no attack vector to read."""
    if type(vector) is not str or len(vector) > 300:
        return None
    head, *parts = vector.split("/")
    major = {"CVSS:3.0": "3", "CVSS:3.1": "3", "CVSS:4.0": "4"}.get(head, "")
    base = _CVSS_BASE.get(major)
    if base is None or len(parts) < len(base) or not all(_METRIC.fullmatch(x) for x in parts):
        return None
    pairs = [tuple(x.split(":")) for x in parts]
    if len({k for k, _ in pairs}) != len(pairs):
        return None
    found = dict(pairs)
    if any(found.get(name) not in values for name, values in base):
        return None
    if major == "4" and [k for k, _ in pairs[:len(base)]] != [name for name, _ in base]:
        return None
    return found


def _packages(v) -> list[dict]:
    if type(v) is not list or len(v) > MAX_PACKAGES:
        _fail(f"packages must be a list of at most {MAX_PACKAGES}")
    for p in v:
        if type(p) is not dict or set(p) != _PACKAGE_KEYS:
            _fail(f"a package must have exactly the keys {sorted(_PACKAGE_KEYS)}")
        if type(p["ecosystem"]) is not str or not _ECOSYSTEM.fullmatch(p["ecosystem"]):
            _fail("package ecosystem must be lowercase or empty")
        if _opt_text(p["name"], "package name", 214) is None or ":" in p["name"] and not p["ecosystem"]:
            _fail("package name must be text; a name with ':' needs its ecosystem")
        _opt_text(p["range"], "package range", 200)
        _opt_text(p["first_patched"], "package first_patched", 100)
    keys = [(p["ecosystem"], p["name"], p["range"] or "", p["first_patched"] or "") for p in v]
    if keys != sorted(set(keys)):
        _fail("packages must be sorted by ecosystem, name, range, first_patched, each listed once")
    return v


def ordered(packages) -> list[dict]:
    """A builder's packages in the one canonical order, an entry stated twice kept once."""
    seen = {(p["ecosystem"], p["name"], p["range"] or "", p["first_patched"] or ""): p for p in packages}
    return [seen[k] for k in sorted(seen)]


def _reading(source, fields) -> dict:
    """The fields of one reading, checked against the source's exact key set and types."""
    if source not in SOURCES:
        _fail(f"source must be one of {list(SOURCES)}")
    if type(fields) is not dict or set(fields) != set(_FIELDS[source]):
        _fail(f"{source} fields must be exactly {list(_FIELDS[source])}")
    _plain(fields)
    f = fields
    if source == "kev":
        if type(f["cve_id"]) is not str or not _CVE.fullmatch(f["cve_id"]):
            _fail("cve_id must be a CVE id")
        _opt_text(f["name"], "name")
    elif source == "ghsa":
        if type(f["ghsa_id"]) is not str or not _GHSA.fullmatch(f["ghsa_id"]):
            _fail("ghsa_id must be a GHSA id (GHSA- then lowercase)")
        _one_of(f["type"], _GHSA_TYPES, "type")
        _when(f["withdrawn_at"], "withdrawn_at")
        if f["repository"] is not None and not (type(f["repository"]) is str and _REPOSITORY.fullmatch(f["repository"])):
            _fail("repository must be null or owner/repo in lowercase")
        _one_of(f["severity"], _SEVERITIES, "severity")
        if f["cvss_vector"] is not None and cvss_metrics(f["cvss_vector"]) is None:
            _fail("cvss_vector must be null or a complete CVSS 3.0, 3.1 or 4.0 vector")
        c = f["cwes"]
        if type(c) is not list or len(c) > MAX_LIST or any(type(x) is not str or not _CWE.fullmatch(x) for x in c) \
                or c != sorted(set(c)):
            _fail("cwes must be a sorted list of distinct CWE-<n>")
        _packages(f["packages"])
    else:
        if source_of(f["osv_id"]) != "osv":
            _fail("osv_id must be an OSV id that is not a CVE or GHSA id")
        _when(f["withdrawn"], "withdrawn")
        _packages(f["packages"])
    return f


def _id_of(source: str, fields: dict) -> str:
    return fields[{"kev": "cve_id", "ghsa": "ghsa_id", "osv": "osv_id"}[source]]


def _attack_vector(vector) -> str | None:
    return (cvss_metrics(vector) or {}).get("AV")


# ------------------------------------------------------------------ the ruleset

@dataclass(frozen=True)
class Support:
    """What one reading gives one product. ``level`` is NONE for a withdrawn reading.
    ``lowers``: a change or withdrawal of this source may justify a lowering.
    ``stop_using``: the level came from a row marked stop_using and the reading states
    no first patched version for this product, so ``stop_using`` completes it (9kgk)."""
    level: str
    cls: str
    scope_class: str
    lowers: bool
    stop_using: bool = False


class Ruleset:
    """``data`` is spec/ruleset.json decoded, ``scope`` spec/scope.json decoded and
    ``entries`` its validated entries (``schema.load_scope``). Anything this reader
    does not know (a version, a key, a condition, a level) is refused whole."""

    def __init__(self, data, scope, entries):
        if type(data) is not dict or set(data) != _TOP_KEYS:
            _fail(f"a ruleset must have exactly the keys {sorted(_TOP_KEYS)}")
        if type(data["version"]) is not int or data["version"] != VERSION:
            _fail(f"ruleset version must be {VERSION}")
        levels = data["levels"]
        if levels != ["notice", "high", "critical"]:
            _fail('levels must be ["notice", "high", "critical"]')
        self.version: int = data["version"]
        self.levels: tuple[str, ...] = tuple(levels)
        self._rank = {NONE: -1, **{name: i for i, name in enumerate(levels)}}
        ttl = data["ttl_days"]
        if type(ttl) is not dict or set(ttl) != set(levels) \
                or any(type(d) is not int or not 1 <= d <= 3650 for d in ttl.values()):
            _fail("ttl_days must give each level 1..3650 days")
        self.ttl_days: dict[str, int] = dict(ttl)
        cap = data["class_cap"]
        if type(cap) is not dict or set(cap) != set(schema.SCOPE_CLASSES) or any(v not in levels for v in cap.values()):
            _fail("class_cap must give each scope class a level")
        if data["channel_if_cap"] not in levels:
            _fail("channel_if_cap must be a level")
        self._class_cap, self._channel_if_cap = dict(cap), data["channel_if_cap"]
        if data["reading_cap"] not in ("notice", "high"):
            _fail("reading_cap must be notice or high: a reading never makes a critical")
        self.reading_cap: str = data["reading_cap"]
        if data["action_cap"] not in ("notice", "high"):
            _fail("action_cap must be notice or high: a critical needs a complete action")
        self.action_cap: str = data["action_cap"]
        if data["fields"] != {s: list(k) for s, k in _FIELDS.items()}:
            _fail("fields must list each source's keys as this reader knows them")
        self._sources = [self._source_row(r) for r in self._rows(data["sources"], "sources")]
        classes = [r["class"] for r in self._sources]
        last = {r["source"]: r for r in self._sources}  # each source's last row: its catch-all
        if len(set(classes)) != len(classes) or set(last) != set(SOURCES) or any(r["when"] for r in last.values()) \
                or sum(not r["when"] for r in self._sources) != len(SOURCES):
            _fail("sources must name each class once and end every source with its one row that has no condition")
        self._rules = [self._rule_row(r, set(classes)) for r in self._rows(data["rules"], "rules")]
        self._index = index(entries)
        # wa6n: a thread keeps the name its product had (scope ``formerly``); a claim about
        # it names that product, which stands for each entry that lists the name.
        self._former: dict[str, set[str]] = {}
        for e in entries:
            for old in getattr(e, "formerly", ()):
                self._former.setdefault(old, set()).add(e.name)
        self.digest: str = hashlib.sha256(canonical({"ruleset": data, "scope": scope})).hexdigest()

    @staticmethod
    def _rows(v, what: str) -> list:
        if type(v) is not list or not 1 <= len(v) <= 100 or any(type(r) is not dict for r in v):
            _fail(f"{what} must be a list of 1..100 objects")
        return v

    def _source_row(self, r: dict) -> dict:
        need = {"class", "source", "alone", "lowers"}
        if not need <= set(r) <= need | {"when"}:
            _fail("a sources row has unknown or missing keys")
        when = r.get("when", {})
        if type(r["class"]) is not str or type(r["source"]) is not str or r["source"] not in SOURCES or r["alone"] not in self.levels \
                or type(r["lowers"]) is not bool \
                or type(when) is not dict or not set(when) <= _SOURCE_WHEN:
            _fail(f"sources row {r.get('class')!r} is malformed or has an unknown condition")
        if "type" in when and not (type(when["type"]) is str and when["type"] in _GHSA_TYPES) or "vendor_own" in when and when["vendor_own"] is not True \
                or "id_prefix" in when and not (type(when["id_prefix"]) is str and when["id_prefix"]):
            _fail(f"sources row {r['class']!r} has a malformed condition")
        if not r["lowers"] and r["alone"] != "notice":
            _fail("a source that cannot lower is attacker-writable: it sets notice at most")
        return dict(r, when=dict(when))

    def _rule_row(self, r: dict, classes: set) -> dict:
        when = r.get("when", {})
        if not {"class", "level"} <= set(r) <= {"class", "level", "when", "stop_using"} or type(r["class"]) is not str \
                or r["class"] not in classes \
                or r["level"] not in self.levels or type(when) is not dict or not set(when) <= _RULE_WHEN:
            _fail(f"rules row {r.get('class')!r} is malformed or has an unknown condition")
        known = {"scope": lambda x: type(x) is str and x in schema.SCOPE_CLASSES,
                 "cwe_any": lambda x: type(x) is str and _CWE.fullmatch(x) is not None,
                 "cvss_av": lambda x: type(x) is str and x in _NAL}
        for key, ok in known.items():
            if key in when and not (type(when[key]) is list and when[key] and all(ok(x) for x in when[key])):
                _fail(f"rules row {r['class']!r}: {key} must be a non-empty list of values this reader knows")
        if when.get("patched", True) is not True or when.get("channel_if", True) is not True:
            _fail(f"rules row {r['class']!r}: patched and channel_if must be true")
        if r.get("stop_using", True) is not True:
            _fail(f"rules row {r['class']!r}: stop_using must be true when present")
        return dict(r, when=dict(when))

    # -------------------------------------------------------------- evaluation

    def rank(self, level: str) -> int:
        return self._rank[level]

    def highest(self, *levels: str) -> str:
        return max(levels, key=self.rank)

    def capped(self, level: str, entry) -> str:
        """level, held to what the product's scope class may reach: a catalog or out
        entry with channel_if reaches channel_if_cap, which only its own rows give."""
        cap = self._channel_if_cap if getattr(entry, "channel_if", None) else self._class_cap[class_of(entry)]
        return min(level, cap, key=self.rank)

    def ceiling(self, product) -> str | None:
        """The highest level a reading can give ``product`` by its scope class (``capped``):
        for a former name, the highest of every scope product it stands for
        (``stands_for``), so no one of them is held below what it could carry. None for
        a name that stands for nothing (ai-tools-alerts#aqcf: the poster's floor)."""
        names = self.stands_for(product)
        caps = [self.capped(self.levels[-1], e) for e in self._index.values() if e.name in names]
        return self.highest(*caps) if caps else None

    def class_level(self, cls: str, entry) -> str:
        """The level a live reading of ``cls`` gives the product of ``entry`` when no
        field condition applies (the KEV row: listed is all it states)."""
        row = next(r for r in self._sources if r["class"] == cls)
        rule = next((r for r in self._rules if r["class"] == cls and set(r["when"]) <= {"scope"}
                     and class_of(entry) in r["when"].get("scope", [class_of(entry)])), None)
        level = rule["level"] if rule else "notice"
        return self.capped(min(level, row["alone"], key=self.rank), entry)

    def products(self) -> frozenset[str]:
        """The names a reading can support: every scope product and component."""
        return frozenset(e.name for e in self._index.values())

    def stands_for(self, product) -> frozenset[str]:
        """The scope products a product name stands for (aabw): itself when it is one
        (``products``); for a name entries list in ``formerly`` (wa6n: a thread keeps
        the name it was posted under), every entry that lists it; none for any other
        value. What a reading supports for the name is the highest it supports for any
        of them, as ``level`` computes a claim: the poster's recompute and a member's
        check read a former name by this one rule."""
        if type(product) is not str:
            return frozenset()
        return frozenset({product}) if product in self.products() else frozenset(self._former.get(product, ()))

    def repositories(self, product) -> tuple[str, ...]:
        """The GitHub repositories, ``owner/repo`` in lowercase and sorted, that are an
        advisory location of ``product`` (ai-tools-alerts#19tb): for each scope product
        the name stands for (``stands_for``), each of its authority prefixes of the exact
        form ``github.com/<owner>/<repo>/``. They are the repositories whose advisory
        ``vendor_own`` reads as the vendor's own, which compares the same strings. None
        for a name that stands for nothing."""
        names = self.stands_for(product)
        found = (_AUTHORITY_REPO.fullmatch(a) for e in self._index.values() if e.name in names for a in e.authority or ())
        return tuple(sorted({m.group(1) for m in found if m is not None and m.group(1).split("/")[1] not in (".", "..")}))

    def lowers(self, source, fields) -> bool:
        """Whether this reading, for a product it does not name, may justify a
        lowering: the ``lowers`` of the first source row that matches it with no
        product in hand (a row that needs the product, ``vendor_own``, does not).
        False for a source the subject's attacker can write: its silence about a
        product proves nothing. RulesetError when the reading is malformed."""
        f = _reading(source, fields)
        return next(r for r in self._sources if "vendor_own" not in r["when"]
                    and self._source_matches(r, source, f, None))["lowers"]

    def _bound(self, source: str, f: dict) -> dict:
        """{product name: (scope entry, its packages in this reading)}."""
        out: dict = {}
        if source == "kev":
            hit = self._index.get(norm(f["name"]).strip()) if f["name"] is not None else None
            return {hit.name: (hit, [])} if hit is not None else {}
        for p in f["packages"]:
            # 36r3: GitHub states a product outside every registry with the ecosystem
            # "other" or none, and its page shows both as the Software label: either is
            # the name alone or other:<name>, the keys the poster reads that block by.
            # A name with ':' is never read alone: it would pose as a registry key
            # (npm:..., as an empty ecosystem's name already may not, ``_packages``).
            if p["ecosystem"] in ("", "other"):
                keys = ((p["name"],) if ":" not in p["name"] else ()) + (f"other:{p['name']}",)
            else:
                keys = (f"{p['ecosystem']}:{p['name']}",)
            hit = next((h for k in keys if (h := self._index.get(norm(k).strip())) is not None), None)
            if hit is not None:
                out.setdefault(hit.name, (hit, []))[1].append(p)
        return out

    def _source_matches(self, row: dict, source: str, f: dict, entry) -> bool:
        when = row["when"]
        if row["source"] != source:
            return False
        if "type" in when and f.get("type") != when["type"]:
            return False
        if "vendor_own" in when and (f.get("repository") is None
                                     or f"github.com/{f['repository']}/" not in entry.authority):
            return False
        return "id_prefix" not in when or _id_of(source, f).startswith(when["id_prefix"])

    def _rule_matches(self, when: dict, f: dict, entry, packages: list) -> bool:
        if "scope" in when and class_of(entry) not in when["scope"]:
            return False
        if "channel_if" in when and not getattr(entry, "channel_if", None):
            return False
        if "cwe_any" in when and not set(when["cwe_any"]) & set(f.get("cwes") or ()):
            return False
        if "cvss_av" in when and _attack_vector(f.get("cvss_vector")) not in when["cvss_av"]:
            return False
        return "patched" not in when or any(p["first_patched"] is not None for p in packages)

    def read(self, source, fields) -> dict[str, Support]:
        """{product name: Support} for one reading; {} when it binds no scope product
        (another vendor's product, an unlisted CVE). RulesetError when it is malformed."""
        f = _reading(source, fields)
        withdrawn = source != "kev" and f["withdrawn_at" if source == "ghsa" else "withdrawn"] is not None
        out = {}
        for name, (entry, packages) in self._bound(source, f).items():
            row = next(r for r in self._sources if self._source_matches(r, source, f, entry))
            rule = next((r for r in self._rules if r["class"] == row["class"]
                         and self._rule_matches(r["when"], f, entry, packages)), None)
            level = self.capped(min(rule["level"] if rule else "notice", row["alone"], key=self.rank), entry)
            stop = bool(rule and rule.get("stop_using")) and not any(p["first_patched"] for p in packages)
            out[name] = Support(level=NONE if withdrawn else level, cls=row["class"], scope_class=class_of(entry),
                                lowers=row["lowers"], stop_using=stop and not withdrawn)
        return out

    def level(self, readings, product: str) -> str:
        """The level the readings support for ``product``: the highest any one of them
        gives, NONE when none supports it. Nothing adds up: two readings never make
        a level neither makes alone."""
        names = self._former.get(product, {product})
        live = [s for source, fields in readings for name, s in self.read(source, fields).items()
                if name in names and s.level != NONE]
        if not live:
            return NONE
        return self.highest(*(s.level for s in live))

    def action_level(self, level: str, actions, product: str, fixed, readings=(), *, stop_using=None) -> str:
        """``level`` as a post may carry it (9kgk): a level above ``action_cap`` stands
        only when ``actions`` (``(verb, target, value)`` tuples or objects with those
        attributes) hold a complete action for ``product``: an upgrade of it while
        ``fixed``, the version the post states for the product (``products[].fixed``,
        which a member's planner upgrades to whatever the action's value says), is
        stated; or stop_using it when one of ``readings`` gives ``level`` for it through a
        stop_using row (or, when the caller already knows that, ``stop_using`` True: a
        member's kept support). Otherwise ``action_cap``. A level at or below the cap,
        and NONE, pass unchanged."""
        if level == NONE or self.rank(level) <= self.rank(self.action_cap):
            return level
        names = self._former.get(product, {product})
        stop = stop_using  # computed once, only when a stop_using action is offered
        for a in actions:
            verb, target, value = a if type(a) is tuple else (getattr(a, "verb", None), getattr(a, "target", None),
                                                              getattr(a, "value", None))
            if target != product:
                continue
            if verb == "upgrade" and type(fixed) is str and fixed.strip():
                return level
            if verb == "stop_using":
                if stop is None:
                    stop = any(s.stop_using and s.level == level for source, fields in readings
                               for name, s in self.read(source, fields).items() if name in names)
                if stop:
                    return level
        return self.action_cap

    def stands_until(self, level: str, confirmed_at: int, checked_at: int) -> int:
        """The last second one claim keeps ``level`` standing: its TTL after the
        confirmation, or after a later check that could not confirm, but then never
        past UNCONFIRMED_DAYS from the confirmation."""
        ttl = self.ttl_days[level] * 86400
        return max(confirmed_at + ttl, min(checked_at + ttl, confirmed_at + UNCONFIRMED_DAYS * 86400))

    def level_at(self, level: str, renewals, now: int) -> str:
        """The level a thread held at ``level`` shows at ``now``, given its renewals
        [(confirmed_at, checked_at)]: the highest level, from ``level`` down, that any
        of them keeps standing by that level's own TTL; NONE when none stands. The
        longest renewal counts and a shorter one changes nothing. A higher ``level``
        never gives a lower answer, so raising a thread cannot shorten what it shows."""
        for lv in reversed(self.levels[:self.levels.index(level) + 1]):
            if any(self.stands_until(lv, c, k) >= now for c, k in renewals):
                return lv
        return NONE

    def claim(self, source, fields, product: str, confirmed_at: int, checked_at: int) -> dict:
        """The claim for one reading about ``product``: its level is this ruleset's."""
        level = self.level([(source, fields)], product)
        return parse_claim({"id": _id_of(source, fields), "source": source, "fields": fields,
                            "ruleset": self.version, "level": level,
                            "confirmed_at": confirmed_at, "checked_at": checked_at})


@functools.lru_cache(maxsize=1)
def load() -> Ruleset:
    """This reader's own ruleset: spec/ruleset.json over spec/scope.json."""
    return Ruleset(schema._load_json(schema.SPEC_DIR / "ruleset.json"),
                   schema._load_json(schema.SPEC_DIR / "scope.json"), schema.load_scope())


# ------------------------------------------------------------------ claims and the pin

def parse_claim(obj) -> dict:
    """obj when it is a well-formed claim; RulesetError otherwise. Checks the shape,
    not the level: ``check_claim`` does that."""
    if type(obj) is not dict or set(obj) != _CLAIM_KEYS:
        _fail(f"a claim must have exactly the keys {sorted(_CLAIM_KEYS)}")
    _reading(obj["source"], obj["fields"])
    if obj["id"] != _id_of(obj["source"], obj["fields"]) or source_of(obj["id"]) != obj["source"]:
        _fail("a claim's id must be its fields' id, of the shape its source is looked up by")
    if type(obj["ruleset"]) is not int or not 1 <= obj["ruleset"] <= MAX_INT:
        _fail("ruleset must be a positive integer version")
    if obj["level"] not in (NONE, "notice", "high", "critical"):
        _fail("level must be critical, high, notice or none")
    c, k = obj["confirmed_at"], obj["checked_at"]
    if type(c) is not int or type(k) is not int or not 0 <= c <= k <= schema.MAX_TIMESTAMP:
        _fail("confirmed_at and checked_at must be Unix seconds, confirmed_at not after checked_at")
    return obj


@dataclass(frozen=True)
class Pin:
    """The ruleset the trust root pins: its version and digest, and the lowest
    version a claim may name."""
    version: int
    sha256: str
    min_version: int


def parse_pin(obj) -> Pin:
    if type(obj) is not dict or set(obj) != {"version", "sha256", "min_version"}:
        _fail("a ruleset pin must have exactly the keys version, sha256, min_version")
    v, m, h = obj["version"], obj["min_version"], obj["sha256"]
    if type(v) is not int or type(m) is not int or not 1 <= m <= v <= MAX_INT:
        _fail("pin versions must be integers with 1 <= min_version <= version")
    if type(h) is not str or not _SHA256.fullmatch(h):
        _fail("pin sha256 must be 64 lowercase hex characters")
    return Pin(version=v, sha256=h, min_version=m)


def outdated(pin: Pin, rs: Ruleset | None = None) -> bool:
    """Whether this reader's ruleset is out of date under ``pin``: below its
    ``min_version``, or the pinned version with another digest. A reader above the
    pinned version is not: a release may carry a ruleset before the root pins it."""
    rs = rs or load()
    return rs.version < pin.min_version or (rs.version == pin.version and rs.digest != pin.sha256)


def check_claim(claim, product: str, pin: Pin | None = None, rs: Ruleset | None = None) -> str:
    """The offline check of a claim about ``product``. One of:

    ``outdated``: this reader's ruleset is below the pin's ``min_version``, or is the
    pinned version with another digest. It judges nothing; say "out of date".
    ``refused``: the claim is malformed, or names a ruleset below ``min_version``.
    ``unknown``: the claim names a ruleset newer than this reader's; say "upgrade".
    ``mismatch``: this reader's ruleset gives the claim's fields another level.
    ``ok``: it gives the claim's level.

    The reader computes with its own ruleset, never the one the claim names, so a
    claim citing an older rule under which the level was lower is a mismatch.
    """
    rs = rs or load()
    if type(product) is not str:
        return "refused"
    if pin is not None and outdated(pin, rs):
        return "outdated"
    try:
        claim = parse_claim(claim)
    except RulesetError:
        return "refused"
    if pin is not None and claim["ruleset"] < pin.min_version:
        return "refused"
    if claim["ruleset"] > rs.version:
        return "unknown"
    return "ok" if rs.level([(claim["source"], claim["fields"])], product) == claim["level"] else "mismatch"
