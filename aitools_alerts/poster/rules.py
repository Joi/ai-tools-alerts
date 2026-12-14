"""Scope identity, authority and the level rule: which candidates post, and how loudly.

The law is docs/plan.md's Global Constraints. A product is resolved by exact
identity only (``scope_of``): never by a word in free text, so a third-party
package cannot resolve to a channel product (h340). A candidate posts only when a
source authoritative for that product says so (``evidence``): the CISA KEV catalog
this run fetched, or a page under the product's own ``authority`` prefixes that
answers 200 and names the advisory's id. Critical fires only by rule and only by a
field: the product is in the channel class and KEV lists the CVE as exploited, or
a reading of a source's own fields gives critical. A catalog or out product is a
notice, unless its entry's channel_if lets a code-execution flaw post at high; an
out product's notice starts nothing (``starts``). A text no entry names does not post.
A critical posts only with a complete action (9kgk): an upgrade to a stated version, or
stop_using for a malicious release a reading confirms; otherwise it posts at
``action_cap`` (high) and is raised when the fix is known. The upstream severity word
never sets a level.

The level table itself is spec/ruleset.json, evaluated by ``aitools_alerts.ruleset``
(s6mt): ``level_for`` takes what the candidate's readings support, and a model's
reading of prose (the trojanized and injection flags, severity text) may raise to
``reading_cap`` and never makes a critical.
"""

from __future__ import annotations

import functools
import html
import json
import re
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, replace
from urllib.parse import urljoin, urlsplit

from aitools_alerts import ruleset, schema, verify, versions, wire
from aitools_alerts.poster import compose
from aitools_alerts.poster.candidates import BOT_ID, MAX_SOURCE_TEXT, Candidate

FETCH_TIMEOUT = 10
MAX_REDIRECTS = 5
MAX_PAGES = 8  # authoritative pages fetched for one candidate: every source an adapter keeps
MAX_PAGE_BYTES = 1024 * 1024
USER_AGENT = "aitools-alerts-poster"
_REDIRECTS = frozenset({301, 302, 303, 307, 308})

# Vendors behind channel products whose names do not spell them. Together with the
# first word of each channel entry's name they flag unmatched text for review.
EXTRA_VENDOR_WORDS = frozenset({"anthropic", "openai", "anysphere", "nousresearch", "nous", "google",
                                "mcp", "modelcontextprotocol"})  # wa6n: MCP entries are named by package

# Advisory text that names code execution, credential theft, data loss, or a sandbox or
# approval bypass (9kgk: the design's high consequences, read from prose, never critical).
_SEVERE = re.compile(
    r"code[ -]execution|\brce\b|command[ -](?:execution|injection)|arbitrary (?:code|commands?)"
    r"|(?:attacker|malicious)[- ]controlled code|\bruns (?:a |an |arbitrary )?(?:commands?|programs?|[\w.]*hook)\b"
    r"|credential|token theft|secret exposure|data loss|data exfiltration"
    r"|sandbox (?:escape|bypass)|escapes? the sandbox|bypass(?:es|ed)? (?:the )?(?:sandbox|approval|permission)"
    r"|(?:approval|permission) (?:check |prompt )?bypass|skips? approval|writes?(?: files?)? outside (?:the |its )?(?:workspace|sandbox)",
    re.I,
)
# What a catalog or out entry's channel_if needs from prose: remote code execution, said so.
_REMOTE_CODE = re.compile(r"remote code execution|\brce\b", re.I)
_TOKEN = re.compile(r"(?:[^\W_]|\.)+")


_norm, _class, _index = ruleset.norm, ruleset.class_of, ruleset.index  # one lookup for poster and CLI (s6mt)


def _tokens(text: str) -> set[str]:
    return {t.strip(".") for t in _TOKEN.findall(text)} - {""}


@functools.lru_cache(maxsize=1)
def _default_entries() -> tuple[schema.ScopeEntry, ...]:
    return tuple(schema.load_scope())


def vendor_words(entries) -> set[str]:
    """The first word of each channel entry's name, and of each entry channel_if can
    post, plus EXTRA_VENDOR_WORDS."""
    words = set(EXTRA_VENDOR_WORDS)
    for e in entries:
        if _class(e) == "channel" or getattr(e, "channel_if", None):
            first = _norm(e.name).split()
            if first and first[0].strip("."):
                words.add(first[0].strip("."))
            words |= {w.strip(".") for c in getattr(e, "components", ())
                      for w in _norm(c.name).split()[:1] if w.strip(".")}
    return words


@functools.lru_cache(maxsize=1)
def _default_vendor_words() -> frozenset[str]:
    return frozenset(vendor_words(_default_entries()))


@functools.lru_cache(maxsize=1)
def _default_index() -> dict[str, schema.ScopeEntry]:
    return _index(_default_entries())


def scope_of(product_text, log: list[str] | None = None, entries=None) -> schema.ScopeEntry | None:
    """The scope entry whose identity product_text is, or None when it is out of scope.

    The text is normalised (NFKC, lowercase, Unicode dashes to "-", whitespace runs
    to one space, trimmed) and must then EQUAL one identity of the scope file: a
    product name, a repository slug, a package key ``ecosystem:name`` or KEV's
    "vendor product". Nothing is matched by a word, a prefix or a substring, so
    "claude-code-router" is not Claude Code (h340). A component's identity comes
    back as the entry resolved to it. When nothing matches but the text holds a
    channel vendor word as a whole token, it is appended to ``log`` (a list the
    caller owns) for review; the log decides nothing.
    """
    if not isinstance(product_text, str):
        return None
    text = _norm(product_text).strip()
    if not text:
        return None
    default = entries is None
    entries = _default_entries() if default else tuple(entries)
    hit = (_default_index() if default else _index(entries)).get(text)
    if hit is None and log is not None:
        words = _default_vendor_words() if default else vendor_words(entries)
        if _tokens(text) & words:
            log.append(product_text)
    return hit


def scope_named(name, former: bool = False) -> schema.ScopeEntry | None:
    """The scope entry, or the entry resolved to a component, whose NAME is ``name``:
    how a posted thread or a held notice finds its product (the ledger keeps the name
    a post states). Exact, and not ``scope_of``: a name is not always an identity (the
    entry Cursor matches "cursor ide", never "cursor"; zmg2), and an identity is not a
    name. ``former``: also a name an entry lists in ``formerly`` (wa6n: a thread keeps
    the name it was posted under), as that entry carrying the former name. None when
    the scope file has neither."""
    if not isinstance(name, str):
        return None
    entries = list(_default_index().values())
    hit = next((s for s in entries if s.name == name), None)
    if hit is None and former:
        old = next((s for s in entries if name in getattr(s, "formerly", ())), None)
        hit = replace(old, name=name, formerly=()) if old is not None else None
    return hit


def _readings(c) -> list:
    """The candidate's readings as the ruleset takes them: [(source, fields)]."""
    return [(source, json.loads(text)) for source, text in getattr(c, "readings", ())]


def _fields_level(c, scope) -> str:
    """What the candidate's readings alone support for this product (ruleset.NONE..critical)."""
    return ruleset.load().level(_readings(c), scope.name)


def level_for(c: Candidate, scope: schema.ScopeEntry, source_ok: bool) -> tuple[str, str]:
    """(level, reason) for an in-scope candidate, by the Global Constraints.

    The level is the highest of what the candidate's readings support by
    spec/ruleset.json (reason ``fields`` when only they give it), the KEV row's
    level when ``exploited`` is set (carried by a merge or the ledger when this
    run made no reading: no fresh reading lowers nothing), and a reading of prose,
    which is ``high`` at most (s6mt): a flag that made a critical before makes
    ``high`` with reason ``reading``.

    Last, the ruleset's ``action_level`` (9kgk): a critical stands only with the action
    the root post will carry, an upgrade to a stated version or, for a malicious
    release a reading gives critical, stop_using (reason ``stop-using``); otherwise it
    is ``action_cap`` with reason ``no-action``.

    Reasons: kev-tier1, reading, unverified, fix-rce-tier1, fields, stop-using,
    no-action, notice (the names predate scope classes: tier1 is the channel class).
    The upstream severity word alone never raises (9kgk). ``source_ok`` is "a page
    authoritative for this product named this advisory" (``evidence``) and counts only when it is the
    bool True; main admits no candidate without evidence, so every level here rests on one. ``local_level_hint`` is never read: it cannot raise a level.
    """
    if scope is None:
        raise ValueError("out of scope: a text no scope entry names does not post")
    if _class(scope) is None:
        raise ValueError(f"scope class must be channel, catalog or out, got {getattr(scope, 'scope_class', None)!r}")
    rs = ruleset.load()
    level, reason = _prose_level(c, scope, source_ok is True, rs)
    fields = _fields_level(c, scope)
    if rs.rank(fields) > rs.rank(level):
        level, reason = fields, "fields"
    # 431b: a fix per range publishes no fixed version, so it is no upgrade action either
    fixed = None if getattr(c, "fix_per_range", False) is True else compose.schema_fixed(c.fixed)
    # a fix the schema cannot say is still a fix: no "stop using" then, so a critical posts at high
    action = ("upgrade", scope.name, fixed) if fixed else None if compose.fix_unexpressed(c) \
        else ("stop_using", scope.name, None)
    held = rs.action_level(level, [action] if action else [], scope.name, fixed, _readings(c))
    if held != level:
        return held, "no-action"
    if not fixed and rs.rank(level) > rs.rank(rs.action_cap):
        return level, "stop-using"
    return level, reason


def _prose_level(c, scope, verified: bool, rs) -> tuple[str, str]:
    """The level by the KEV flag and by readings of prose, each clause as it was before
    s6mt except that none returns a critical for a flag. A catalog or out product is a
    notice, except that one whose entry carries channel_if takes the reading clauses
    of a code-execution flaw (wa6n); the severity word alone never raises it."""
    channel = _class(scope) == "channel"
    if c.exploited is True and channel:  # only candidates.from_kev sets it; the KEV row is mechanical
        return rs.class_level("kev", scope), "kev-tier1"
    # Outside the channel KEV alone is a notice (ruleset): it neither raises nor masks the clauses below.
    if not channel and not getattr(scope, "channel_if", None):
        return "notice", "notice"
    cap = rs.reading_cap  # a reading never makes a critical
    trojanized = c.trojanized is True
    injection = c.injection_exec is True and bool(c.fixed)
    if (trojanized or injection) and channel:  # neither flag says remote code execution: channel only
        return cap, "reading" if verified else "unverified"
    severity = c.advisory_severity
    if c.fixed and isinstance(severity, str) and (_SEVERE if channel else _REMOTE_CODE).search(_norm(severity)):
        return cap, "fix-rce-tier1"
    return "notice", "notice"  # 9kgk: the severity word alone never raises


def evidence_rank(c, scope) -> int:
    """How high the candidate's own structured evidence reaches for this product: its
    readings by the ruleset, and the KEV row when it is marked exploited. Orders the
    members of a fix group (``ledger.merge``), loudest first; prose is not counted.
    The caller passes the candidate with only the readings its own first id's source
    ties (``Run._tied``): one the level would not count must not win the place."""
    rs = ruleset.load()
    level = _fields_level(c, scope)
    if c.exploited is True:
        level = rs.highest(level, rs.class_level("kev", scope))
    # No evidence and a notice's worth are one rank: every post is at least a notice, and
    # only evidence that sets a level above it should move a member ahead of a newer one.
    return rs.rank(rs.highest(level, "notice"))


def basis(c: Candidate, scope: schema.ScopeEntry, level: str) -> str:
    """``fields`` when the level rests on structured source fields: the candidate's
    readings support it, or it is the KEV row's (``exploited``). ``reading`` when it
    rests on a model's reading of prose: a member's CLI cannot recompute it, and
    shows it as unverified by design. A notice needs no support."""
    rs = ruleset.load()
    held = _fields_level(c, scope)
    if c.exploited is True:
        held = rs.highest(held, rs.class_level("kev", scope))
    return "fields" if level == "notice" or rs.rank(held) >= rs.rank(level) else "reading"


@functools.lru_cache(maxsize=1)
def out_names() -> frozenset[str]:
    """The entry and component names of out entries (wa6n)."""
    return frozenset(n for e in _default_entries() if _class(e) == "out"
                     for n in (e.name, *(c.name for c in e.components)))


def starts(scope, level: str) -> bool:
    """Whether a new advisory at ``level`` starts anything for this product: an out
    product's notice starts no thread and is not held for the digest (wa6n)."""
    return not (_class(scope) == "out" and level == "notice")


def reading_text(source: str, fields) -> str | None:
    """The reading's fields (or a function that builds them) as canonical JSON text
    (a frozen Candidate stays hashable), or None when they are not a reading the
    ruleset accepts."""
    try:
        fields = fields() if callable(fields) else fields
        ruleset.load().read(source, fields)
        return ruleset.canonical(fields).decode("utf-8")
    except (ruleset.RulesetError, TypeError, ValueError):  # no value a page states may stop the run
        return None


def ghsa_lookup(ghsa) -> str | None:
    """A GHSA id as the advisory API is asked for it: ``GHSA-`` then lower case."""
    return "GHSA" + ghsa.lower()[4:] if isinstance(ghsa, str) and _GHSA.fullmatch(ghsa) else None


def readings_for(c: Candidate, ev: "Evidence", read=None) -> tuple:
    """The candidate's readings after admission. A ``kev`` reading comes only from
    ``candidates.from_kev``, made from the catalog entry this run read, and is kept
    when the evidence is KEV's; the ``exploited`` flag alone, which a merge and the
    state file carry, never makes one. A ``ghsa`` reading is added when a repository
    advisory page confirmed the candidate and ``read`` (``sources.Reader.read``) gave
    that advisory's response from ``api.github.com/advisories/<id>``: its fields,
    whole, as a member's check builds them (3qyq). The page itself makes no reading:
    it shows no type, CWE or withdrawal. With no read there is none this run."""
    out = [r for r in getattr(c, "readings", ()) if r[0] == "kev" and ev.kev]
    got = read(ghsa_lookup(ev.ghsa)) if read is not None and ev.structured and ev.ghsa else None
    if got is not None and got.source == "ghsa":
        text = reading_text("ghsa", got.fields)
        if text is not None:
            out.append(("ghsa", text))
    return tuple(dict.fromkeys(out))


def claims_for(c: Candidate, scope: schema.ScopeEntry, now: int) -> list[dict]:
    """The claims this run can sign for an admitted candidate: one per reading, its
    level the ruleset's for this product, confirmed and checked now."""
    rs = ruleset.load()
    return [rs.claim(source, fields, scope.name, now, now) for source, fields in _readings(c)]


def claim_text(readings, ids, product: str, now: int, limit: bool = True) -> str | None:
    """The text of the one claim tag an event about a thread carries (hh5s), or None.

    ``readings``: [(source, fields)] this run holds and the level rested on. ``ids``:
    the thread's ids, its first id first. Of the readings whose id is one of them (a
    claim about an id the thread does not carry renews nothing on a reader), the one
    the ruleset gives the highest level for ``product``; on a tie the first id's; then
    by source and id. It is what the state rests on, confirmed and checked at ``now``.

    None when no reading is about the thread, and when the chosen one cannot be
    written as a claim or is larger than ``wire.MAX_CLAIM_BYTES``: the fields are the
    source's, undiminished, so nothing is trimmed and no lesser reading takes its
    place. The event then carries no claim. ``limit`` false: the claim's canonical
    text whatever its size, for saying that the size was why. Never raises."""
    try:
        rs = ruleset.load()
        want = [x for x in map(verify.norm_id, ids) if x is not None]
        found = []
        for source, fields in readings:
            i = verify.norm_id(ruleset._id_of(source, fields))
            if i is not None and i in want:
                level = rs.level([(source, fields)], product)
                found.append((-(rs.rank(level) if level in rs.levels else -1), i != want[0], source, i, fields))
        if not found:
            return None
        _, _, source, _, fields = min(found, key=lambda f: f[:4])
        claim = rs.claim(source, fields, product, int(now), int(now))
        return wire.claim_tag(claim)[1] if limit else ruleset.canonical(claim).decode("utf-8")
    except Exception:  # noqa: BLE001 - whatever a reading holds, the post goes out, without a claim
        return None


def _countable(url) -> bool:
    """A primary-source URL that is not the host's root page (which confirms nothing)."""
    return isinstance(url, str) and schema.is_primary(url) and urlsplit(url).path not in ("", "/")


def authoritative(url, scope) -> bool:
    """True when url is this product's own advisory location: on the primary-source
    list, not a root page, and under one of the scope entry's ``authority`` prefixes.
    github.com/advisories/, another owner's repository and a distribution's tracker
    are authoritative for nobody else's product."""
    if scope is None or not _countable(url):
        return False
    loc = (host_of(url) + urlsplit(url).path).lower()
    loc += "" if loc.endswith("/") else "/"
    return any(loc.startswith(p) for p in getattr(scope, "authority", ()))


def host_of(url) -> str:
    """The URL's host as the primary-source list reads it: lowercase, without one
    trailing dot or a leading "www."; "" when there is none. Every rule that asks
    which site a URL is on uses this one reading."""
    try:
        host = urlsplit(url).hostname or ""
    except (ValueError, TypeError, AttributeError):
        return ""
    host = host[:-1] if host.endswith(".") else host
    return host[4:] if host.startswith("www.") else host


def advisory_ids(c) -> set[str]:
    """The candidate's bare CVE and GHSA ids, lowercase (a thread key's slug dropped)."""
    out = set()
    for i in (c.id, *c.aliases):
        m = BOT_ID.fullmatch(i) if isinstance(i, str) else None
        if m:
            out.add(m.group(1).lower())
    return out


# ------------------------------------------------- the vendor's page, read by the poster

_REPO_ADVISORY = re.compile(r"/[^/]+/[^/]+/security/advisories/([^/]+)/?")
_GHSA = re.compile(r"GHSA(?:-[0-9a-z]{4}){3}", re.I)
_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
_NOT_TEXT = re.compile(r"(?is)<(script|style|svg)\b.*?</\1\s*>")
_TAG = re.compile(r"<[^>]*>")
_SIDEBAR_CVE = re.compile(r"(?is)<h3\b[^>]*\bdata-view-component=[^>]*>\s*CVE ID\s*</h3>\s*<div\b[^>]*>(.*?)</div>")
_WHOLE = re.compile(r"(?i)</html\s*>\s*$")
_HTML_TITLE = re.compile(r"(?is)<title[^>]*>(.*?)</title\s*>")
# Package registries GitHub names beside a package; any other word there is a vendor label.
_REGISTRIES = frozenset({"npm", "pip", "pypi", "go", "rust", "cargo", "maven", "nuget", "rubygems",
                         "composer", "pub", "swift", "erlang", "actions"})
_SEVERITIES = frozenset({"low", "moderate", "medium", "high", "critical"})
_LABELS = frozenset({"Package", "Software", "Affected versions", "Patched versions"})


@dataclass(frozen=True)
class Block:
    """One "Package" or "Software" block of a repository advisory page."""
    name: str
    ecosystem: str  # "" under the Software label
    affected: str | None
    patched: str | None


@dataclass(frozen=True)
class AdvisoryPage:
    ghsa: str
    cve: str | None
    blocks: tuple[Block, ...]
    severity: str | None
    title: str | None
    description: str | None = None  # c6ak: the advisory's own prose, for the model's wording only


def _lines(text: str) -> list[str]:
    """The page's visible text, one entry per text node, whitespace collapsed."""
    text = _TAG.sub("\n", _NOT_TEXT.sub("\n", text))
    return [x for x in (" ".join(html.unescape(t).split()) for t in text.split("\n")) if x]


def _after(lines, label, want: re.Pattern | None = None) -> str | None:
    """The text node after the LAST node that is exactly ``label`` (the page's own
    field sits after any text of the description); None when there is no such node."""
    i = next((k for k in range(len(lines) - 2, -1, -1) if lines[k] == label), None)
    return None if i is None else lines[i + 1]


_PART = re.compile(r"(<[^>]*>)")
_DIV = re.compile(r"(?is)<div\b[^>]*?\bclass\s*=\s*\"([^\"]*)\"")
_DIV_OPEN = re.compile(r"(?i)<div\b")
_DIV_CLOSE = re.compile(r"(?i)</div\b")
_REGISTRY = re.compile(r"(?:\(([^()]+)\))?")  # what follows a package name: nothing, or "(npm)"


def _package_rows(text: str) -> list[list[list[list[str]]]] | None:
    """The package box before the "Description" heading as GitHub lays it out: rows
    (a ``div`` whose class list has ``Bow-row``, GitHub's spelling), each a list of
    columns (a ``div`` inside the row whose class list has ``float-left``), each a
    list of entries. An entry is one ``div`` directly in the column, with the text
    nodes inside it as ``_lines`` gives them, possibly none (GitHub puts each range
    and each patched version in its own, and an empty one keeps its place); or one
    text node that is in the column and in no such ``div`` (a label). A column ends
    where its ``div`` closes and a row where its does.

    The box is the ``div`` the first row opens in, and it must be rows of columns and
    nothing else, or a package row laid out another way would be left out and the rest
    read as the whole. None when: the box holds text before its first row; a row opens
    anywhere but directly in the box, or after the box closed; a column opens inside
    a column; from the first row to the heading, any text lies outside a column. The
    heading is a "Description" text node outside every row: inside one the word is a
    value, or text out of place, like any other."""
    rows: list[list[list[list[str]]]] = []
    seen = [False]  # per open div, the page itself first: text met in it outside a column
    row = col = cell = box = None  # the depth each was opened at; the box is the first row's parent
    closed = False  # the box has closed
    for n, part in enumerate(_PART.split(_NOT_TEXT.sub("\n", text))):
        depth = len(seen) - 1
        if n % 2:  # a tag
            if _DIV_CLOSE.match(part):
                if depth == 0:
                    continue  # a close with no open: not counted
                if cell == depth:
                    cell = None
                if col == depth:
                    col = cell = None
                if row == depth:
                    row = col = cell = None
                closed |= box == depth
                inner = seen.pop()
                seen[-1] |= inner
            elif _DIV_OPEN.match(part):
                m = _DIV.match(part)
                classes = m.group(1).split() if m else ()
                if "Bow-row" in classes:
                    if closed or (box is not None and depth != box) or seen[-1]:  # in a column: another depth
                        return None
                    box = depth
                    rows.append([])
                    row = depth + 1
                elif "float-left" in classes and row is not None:
                    if col is not None:
                        return None
                    rows[-1].append([])
                    col = depth + 1
                elif col == depth:  # directly in the column: an entry
                    rows[-1][-1].append([])
                    cell = depth + 1
                seen.append(False)
            continue
        for node in (" ".join(html.unescape(x).split()) for x in part.split("\n")):
            if not node:
                continue
            if node == "Description" and row is None:
                return rows
            if cell is not None:
                rows[-1][-1][-1].append(node)
            elif col is not None:
                rows[-1][-1].append([node])
            elif rows:
                return None  # text after the first row and in no column: a row this does not know
            else:
                seen[-1] = True
    return rows


def _blocks(text: str) -> tuple[Block, ...] | None:
    """Every package, range and patched version of the package box (xkbf), or None when
    the box is not in the shape below: a page is read whole or not at all.

    GitHub prints the labels "Package" (or "Software"), "Affected versions" and
    "Patched versions" in the first row only; a later row is another package and has
    none, so a label anywhere else is not read as one and the page is not read. After
    the name comes the registry in parentheses, or nothing. One package with several
    ranges is one row: each range is its own element under "Affected versions" and
    each patched version its own under "Patched versions", in the same order. So a row
    is three columns, and a block is one range with the patched version at its place.
    An element is one value whatever tags are inside it; an empty one states nothing
    at its place, and a column with none states nothing for every block of its row.
    Two columns holding different numbers of elements cannot be paired, and the page
    is not read."""
    rows = _package_rows(text)
    if not rows:
        return None
    blocks = []
    for n, row in enumerate(rows):
        if len(row) != 3:
            return None
        package = [node for entry in row[0] for node in entry]
        affected, patched = ([" ".join(entry) or None for entry in column] for column in row[1:])
        software = False
        if n == 0:  # the labels, each required, and nowhere else
            if package[:1] not in (["Package"], ["Software"]) or affected[:1] != ["Affected versions"] \
                    or patched[:1] != ["Patched versions"]:
                return None
            software = package.pop(0) == "Software"
            affected.pop(0)
            patched.pop(0)
        if not package or any(x in _LABELS for x in package + affected + patched):
            return None
        registry = _REGISTRY.fullmatch("".join(package[1:]))
        if registry is None or (affected and patched and len(affected) != len(patched)):
            return None
        eco = "" if software else (registry.group(1) or "").strip().lower()
        for i in range(max(len(affected), len(patched), 1)):
            blocks.append(Block(package[0], eco, affected[i] if affected else None, patched[i] if patched else None))
    return tuple(blocks)


def read_advisory(text: str) -> AdvisoryPage | None:
    """The labelled fields GitHub renders on a repository security advisory, or None
    when the page does not have that shape. The id and the package blocks are read
    from the text before the "Description" heading only, so nothing written in a
    description can stand in for them; "CVE ID" and "Severity" are the last nodes
    with those labels, which on a whole page is the sidebar after the description. So
    a page that is not whole (no closing ``</html>``: cut short, or not a page), or
    whose sidebar CVE ID field is missing or is neither a CVE id nor "No known CVE", is
    not read at all: a description cannot supply the id of a page that lost its sidebar.
    The package blocks are read by row and column (``_blocks``): every package, every
    range and its patched version."""
    if not isinstance(text, str) or not _WHOLE.search(text):
        return None
    lines = _lines(text)
    if "Description" not in lines:
        return None
    # The CVE ID is read from GitHub's own sidebar heading only: a heading written in a
    # description is rendered without the component attribute, so it can never stand in.
    fields = _SIDEBAR_CVE.findall(text)
    cve = " ".join(html.unescape(_TAG.sub(" ", fields[-1])).split()) if fields else None
    if cve is None or not (_CVE.fullmatch(cve) or cve == "No known CVE"):
        return None
    head = lines[:lines.index("Description")]
    ghsa = next((x for x in head if _GHSA.fullmatch(x)), None)
    blocks = _blocks(text)
    if ghsa is None or not blocks:
        return None
    severity = (_after(lines, "Severity") or "").lower()
    m = _HTML_TITLE.search(text)
    title = " ".join(html.unescape(m.group(1)).split()) if m else ""
    title = title.rsplit(" · Advisory · ", 1)[0] if " · Advisory · " in title else ""
    # c6ak: the description is the text between its heading and the sidebar's last
    # "Severity" label; it words a post and is never read for a field.
    d = lines.index("Description")
    end = max((k for k in range(d + 1, len(lines)) if lines[k] == "Severity"), default=len(lines))
    description = " ".join(lines[d + 1:end])[:MAX_SOURCE_TEXT].strip()
    return AdvisoryPage(ghsa=ghsa, cve=cve if _CVE.fullmatch(cve) else None, blocks=blocks,
                        severity=severity if severity in _SEVERITIES else None, title=title or None,
                        description=description or None)


def _names(text: str, token: str) -> bool:
    """token as a whole word of lowercase text: CVE-2026-1234 is not in CVE-2026-12345."""
    return re.search(rf"(?<![0-9a-z-]){re.escape(token.lower())}(?![0-9a-z-])", text) is not None


def _is_product(block: Block, scope, entries=None) -> bool:
    """The block's package is this scope's product, by exact identity: the registry
    key ``ecosystem:name`` where GitHub names a registry, else the name alone. A block
    with no registry (the Software label) is also read as ``other:name``: GitHub's API
    gives such a package the ecosystem "other" or none, and the ruleset reads both by
    these two keys, so the poster and a member's check name the same product (36r3:
    Cursor's advisories name the bare word "Cursor", which is nobody's identity)."""
    if block.ecosystem in _REGISTRIES:
        keys = [f"{block.ecosystem}:{block.name}"]
    else:
        keys = [*([block.name] if ":" not in block.name else []),  # never a registry key's spelling
                *([f"other:{block.name}"] if block.ecosystem == "" else [])]
    hits = (scope_of(k, entries=entries) for k in keys)
    return any(hit is not None and hit.name == scope.name for hit in hits)


UNEXPRESSED = "unexpressed"  # a fix or range the vendor states and the schema cannot carry; never published


def _highest(patched) -> str | None:
    """The highest version over the blocks' "Patched versions": "upgrade to X or later"
    is then true for every branch the vendor patched. None when any block states no fix
    (empty, or "None"). UNEXPRESSED when one states a fix that is not a version the
    schema can express: compose then says a fix is listed and names no version."""
    found = []
    for value in patched:
        tokens = [t for t in re.split(r"[,\s]+", value or "") if t]
        if not tokens or [t.lower() for t in tokens] == ["none"]:
            return None  # one of the product's packages has no fix: no version is safe for all
        fixed = [compose.schema_fixed(t) for t in tokens]
        if None in fixed or any(versions.parse(f) is None for f in fixed):
            return UNEXPRESSED
        found += fixed
    return max(found, key=versions.parse) if found else None


def _fixes(patched) -> list | None:
    """431b: every distinct version the blocks' "Patched versions" name, in version order
    (one per ``versions.parse`` key, so 2.1 and 2.1.0 are one), or None when a block states
    none or one is not a version the schema can say."""
    found: dict = {}
    for value in patched:
        tokens = [t for t in re.split(r"[,\s]+", value or "") if t]
        if not tokens or [t.lower() for t in tokens] == ["none"]:
            return None
        for t in tokens:
            v = compose.schema_fixed(t)
            key = versions.parse(v) if v else None
            if key is None:
                return None
            found.setdefault(key, v)
    return [found[k] for k in sorted(found)]


def _hull(ranges) -> str | None:
    """431b: the one range that covers every range of ``ranges`` (schema comparators, as
    ``compose.schema_affected`` gives them): the lowest lower bound and the highest upper
    bound, the inclusive one where two meet at a version; a side is open when any range
    leaves it open, and both open is "*". None when a range is not one this can read."""
    lows, highs = [], []
    if any(r is None for r in ranges):
        return None
    for r in ranges:
        lo = hi = None  # within one range the tightest bound of each side, as versions._bounds
        for comparator in ([] if r == "*" else r.split(",")):
            m = versions._COMPARATOR.fullmatch(comparator)
            key = versions.parse(m.group(2)) if m else None
            if key is None:
                return None
            op, v = m.group(1), m.group(2)
            if op in (">", ">=", "=") and (lo is None or (key, op == ">") > (lo[0], not lo[1])):
                lo = (key, op != ">", v)
            if op in ("<", "<=", "=") and (hi is None or (key, op != "<") < (hi[0], hi[1])):
                hi = (key, op != "<", v)
        lows.append(lo)
        highs.append(hi)
    out = []
    if None not in lows:
        k, inc, v = min(lows, key=lambda b: (b[0], not b[1]))
        out.append((">=" if inc else ">") + v)
    if None not in highs:
        k, inc, v = max(highs, key=lambda b: (b[0], b[1]))
        out.append(("<=" if inc else "<") + v)
    return ",".join(out) or "*"


def _stated_patch(patched) -> str | None:
    """A block's "Patched versions" text, or None where it states none (empty, "None")."""
    return patched if patched and patched.strip().lower() != "none" else None


class PageBudget(Exception):
    """The run has fetched its share of pages: the candidate waits for the next run."""


@dataclass(frozen=True)
class Evidence:
    """What authoritative sources state about one candidate. ``kev``: CISA lists it as
    exploited. ``url``: the page that confirmed it, or None. ``ids``: the advisory's
    ids as that source assigns them (lowercase). ``fixed``, ``affected``, ``title``,
    ``severity``: read from the page, never from the candidate. ``retry``: nothing
    confirmed it, and a fetch failed in a way that can pass (``failed``), a repository
    page did not parse (``unparsed``) or the run's page budget ran out before every
    source was read (``budget``)."""
    kev: bool = False
    url: str | None = None
    ids: frozenset = frozenset()
    fixed: str | None = None
    affected: str | None = None
    title: str | None = None
    severity: str | None = None
    retry: bool = False
    unparsed: bool = False
    budget: bool = False
    failed: bool = False
    structured: bool = False  # confirmed by a repository advisory page's own fields
    ghsa: str | None = None  # that page's GHSA id
    repository: str | None = None  # owner/repo of the page, lowercase
    packages: tuple = ()  # its blocks that are this product: (ecosystem or "", name, affected, patched) as stated
    other_package: bool = False  # the vendor's page for this id names only packages that are not this product
    text: str | None = None  # c6ak: the confirming page's description, for wording only
    # 431b: the product's ranges carry different fixes, so no one version is the fix of every
    # affected version: a post states ``affected`` (then the range covering them all) and no
    # fixed version. ``fixed`` stays the highest, which the level and the fix groups read.
    per_range: bool = False

    @property
    def ok(self) -> bool:
        return self.kev or self.url is not None


def _says(text: str, base: str, scope) -> bool:
    """A page's visible text (no tag, attribute or script) names the id and the product."""
    low = " ".join(_lines(text)).lower()
    return _names(low, base) and _names(low, scope.name)


def _sole(url, scope, entries=None) -> bool:
    """url is the advisory location of this product and of no other in the scope file:
    ``github.com/modelcontextprotocol/servers/`` is seven products', and names none."""
    index = _default_index() if entries is None else _index(tuple(entries))
    return all(s.name == scope.name for s in index.values() if authoritative(url, s))


def evidence(c: Candidate, scope, page, entries=None, lapsed: bool = False) -> Evidence:
    """The authoritative statement behind c, read by fetching c's own sources (h340).

    ``page(url, allow) -> (status, text)``; the production one is ``http_page``
    behind main's per-run cache. When it raises PageBudget the sources not yet read
    stay unread: what is already confirmed stands, and nothing confirmed is a retry. The candidate is a
    pointer: its id (``BOT_ID``; the base is the id without a thread key's slug),
    its product (``scope``) and its URLs. Only a source ``authoritative`` for the
    scope is fetched, at most MAX_PAGES a candidate.

    KEV: ``c.exploited`` and a CVE base id. A repository advisory page confirms c
    when it answers 200, parses (``read_advisory``) as the advisory its URL names,
    c's base id is that advisory's GHSA or CVE ID, and one of its package blocks is
    this product; it then gives the ids, the highest patched version, the range (one
    matching block only; UNEXPRESSED when a matching block states a range the schema
    cannot carry, or several do), the title and the severity word. When the matching
    blocks name different fixes (431b, ``per_range``), the range is the one covering them
    all, and a post states it with no fixed version. Any other authoritative
    page (never one with a query string, which a site can echo back) confirms c when
    its visible text names c's base id and the product's name; it gives the base id
    alone, and main rates it a notice. A repository page wins over another page.

    ``lapsed`` (psb5): the candidate's time to be retried is over. A repository
    advisory page that answers 200 and that ``read_advisory`` cannot read then
    confirms c, for the base id alone, as a site page does (a notice), when all of
    these hold: c's base id is the GHSA id in the page's own URL, so the vendor's
    repository, not a sentence, ties the id to the page; that repository is the
    advisory location of this product and no other (``_sole``); and the page's
    visible text names that id and the product. A page that parses is never read
    this way: one that parses as another advisory than its URL names stays
    unconfirmed, and one that parses as its own is read by its fields.
    """
    m = BOT_ID.fullmatch(c.id) if isinstance(c.id, str) else None
    if m is None or scope is None:
        return Evidence()
    base = m.group(1).lower()
    kev = c.exploited is True and base.startswith("cve-")
    found: dict = {}
    retry = unparsed = budget = other = False
    rank = fetched = 0
    for s in c.sources:
        u = getattr(s, "url", None)
        if not authoritative(u, scope) or urlsplit(u).query:
            continue
        if rank == 2:
            break
        if fetched >= MAX_PAGES:
            budget = True  # an unread source is not a "no"
            break
        fetched += 1
        try:
            status, text = page(u, lambda x: authoritative(x, scope) and not urlsplit(x).query)
        except PageBudget:
            budget = True
            break
        if type(status) is not int or status != 200 or not isinstance(text, str):
            retry |= type(status) is not int or status in (0, 403, 408, 429) or status >= 500
            continue
        host = host_of(u)
        repo = _REPO_ADVISORY.fullmatch(urlsplit(u).path) if host == "github.com" else None
        if host == "github.com" and repo is None:
            continue  # on github.com only a repository advisory page is read
        if repo:
            p = read_advisory(text)
            if p is None or p.ghsa.lower() != repo.group(1).lower():
                unparsed = True
                if lapsed and rank == 0 and p is None and base == repo.group(1).lower() \
                        and _sole(u, scope, entries) and _says(text, base, scope):
                    rank, found = 1, dict(url=u, ids={base})
                continue
            own = {p.ghsa.lower()} | ({p.cve.lower()} if p.cve else set())
            mine = [b for b in p.blocks if _is_product(b, scope, entries)]
            if base not in own or not mine:
                other |= base in own
                continue
            affected = compose.schema_affected(mine[0].affected) if len(mine) == 1 else None
            if affected in (None, "*") and any(b.affected for b in mine):
                affected = UNEXPRESSED  # dmmf: a range is stated, never "all": the post says "see the source"
            fixes = _fixes(b.patched for b in mine)
            hull = _hull([compose.schema_affected(b.affected) for b in mine]) if fixes and len(fixes) > 1 else None
            if hull is not None:  # 431b: a fix per range: the covering range, and no one fixed version
                affected = hull
            rank, found = 2, dict(url=u, ids=own, fixed=_highest(b.patched for b in mine),
                                  affected=affected, title=p.title, text=p.description,
                                  severity=p.severity, ghsa=p.ghsa,
                                  repository="/".join(urlsplit(u).path.split("/")[1:3]).lower(),
                                  per_range=hull is not None,
                                  packages=tuple((b.ecosystem if b.ecosystem in _REGISTRIES else "", b.name,
                                                  b.affected, _stated_patch(b.patched)) for b in mine))
        elif rank == 0 and _says(text, base, scope):
            rank, found = 1, dict(url=u, ids={base})
    ids = frozenset(found.get("ids", set()) | ({base} if kev else set()))
    return Evidence(kev=kev, url=found.get("url"), ids=ids, fixed=found.get("fixed"),
                    affected=found.get("affected"), title=found.get("title"), text=found.get("text"),
                    severity=found.get("severity"),
                    retry=(retry or unparsed or budget) and not found and not kev,
                    unparsed=unparsed and not found, budget=budget and not found,
                    failed=retry and not found and not kev,
                    structured=rank == 2, other_package=other and not found, ghsa=found.get("ghsa"),
                    repository=found.get("repository"), packages=found.get("packages", ()),
                    per_range=found.get("per_range", False))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect inside urllib: a 3xx surfaces as an HTTPError.

    CPython drains a redirect body before following it and bounds distinct URLs,
    not hops; http_page follows redirects itself instead.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _opener():
    return urllib.request.build_opener(_NoRedirect)


def _close(obj) -> None:
    try:
        obj.close()
    except Exception:
        pass


def _request(opener, url: str, deadline: float, allow) -> tuple[int, str]:
    """GET url, following redirects only where allow(url); (status, text) or (0, "")."""
    for _hop in range(MAX_REDIRECTS + 1):
        left = deadline - time.monotonic()
        if left <= 0:
            return 0, ""
        req = urllib.request.Request(url, method="GET", headers={"User-Agent": USER_AGENT})
        try:
            resp = opener.open(req, timeout=left)
        except urllib.error.HTTPError as e:
            status, location = e.code, e.headers.get("Location") if e.headers else None
            _close(e)
            if status not in _REDIRECTS:
                return status, ""
            if not isinstance(location, str):
                return 0, ""
            url = urljoin(url, location)
            if not allow(url):
                return 404, ""  # a redirect off the product's own pages: this URL confirms nothing
            continue
        except Exception:  # network, TLS, protocol: a failed fetch, never a crash
            return 0, ""
        status = getattr(resp, "status", 0)
        try:
            raw = resp.read(MAX_PAGE_BYTES + 1) if status == 200 else b""
        except Exception:
            status, raw = 0, b""
        if isinstance(raw, bytes) and len(raw) > MAX_PAGE_BYTES:
            status, raw = 0, b""  # a page cut short is never read as a page
        _close(resp)
        if time.monotonic() > deadline:
            return 0, ""  # an answer after the deadline does not count
        if type(status) is not int or not isinstance(raw, bytes):
            return 0, ""
        return status, raw.decode("utf-8", "replace")
    return 0, ""  # too many hops


def http_page(url: str, allow=_countable, timeout: float = FETCH_TIMEOUT, opener=None) -> tuple[int, str]:
    """(status, text) of a GET; (0, "") on any failure that may pass.

    One wall-clock deadline of ``timeout`` seconds covers DNS, the request, every
    redirect and the read: the fetch runs in a daemon thread and its answer counts
    only if it arrives in time. Refuses (404) a URL ``allow`` does not accept and any
    redirect to one; past MAX_REDIRECTS hops is a failure. A 200 body over
    MAX_PAGE_BYTES is a failure, never a page cut short; no other body is read.
    """
    if not allow(url):
        return 404, ""
    opener = opener or _opener()
    deadline = time.monotonic() + timeout
    result = [(0, "")]

    def run():
        result[0] = _request(opener, url, deadline, allow)

    worker = threading.Thread(target=run, name="aitools-alerts-fetch", daemon=True)
    worker.start()
    worker.join(max(0.0, deadline - time.monotonic()))
    if worker.is_alive() or time.monotonic() > deadline:
        return 0, ""
    return result[0]
