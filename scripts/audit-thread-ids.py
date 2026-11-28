#!/usr/bin/env python3
"""List the thread ids on the mirror that the poster's recompute or the member's check
cannot read (ai-tools-alerts#xm9j).

    scripts/audit-thread-ids.py <directory>

<directory> holds the mirror's event files as served under /alerts/: feed.json and
critical.json, and catalog.json when the mirror serves one. The script fetches nothing
and verifies no signature: it is an audit of ids, not of trust. Fetch the files first,
for example with curl, into an empty directory.

For every relay-bot root that carries an advisory block (a curator's thread and a
reserved check id, CVE-2099-..., are left out: no check targets them) it takes the block's id and aliases and
every alias a reply of the thread adds, and puts each to three readers:
poster.recompute.lookup_id, verify.norm_id (this release's check) and
verify.released_id (the check of v0.1.8 to v0.6.0). One line per thread that some
reader cannot read, then the counts per file.

Exit status: 0 when the poster and this release's check read every id (ids only the
released check cannot read are listed and do not fail: the fourteen keys of 2026-11-07
to 11-11 are such); 1 when some id is read by neither or by one of the two; 2 when a
required file is missing, is not an event file, or holds no such root, so that
an empty or broken download never counts as a clean audit.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from aitools_alerts import pull, schema, verify  # noqa: E402
from aitools_alerts.poster import recompute  # noqa: E402

REQUIRED, OPTIONAL = ("feed.json", "critical.json"), ("catalog.json",)


def threads(events) -> list:
    """[(root id, [ids])] for every root with a block: its id, its aliases, and the
    aliases its replies add, in order."""
    roots, order = {}, []
    for e in events:
        if any(t and t[0] == "e" for t in e.get("tags", ())):
            continue
        adv = schema.parse_post(e.get("content"))
        # The relay bot's threads only, and no check thread: a curator names a thread as
        # they choose, a reserved check id is unread by design, and the member's check
        # targets neither (``verify.run``).
        if adv is not None and adv.posted_by == verify.BOT and not schema.is_synthetic(adv.id):
            roots[e["id"]] = [adv.id, *adv.aliases]
            order.append(e["id"])
    for e in sorted(events, key=lambda e: e.get("created_at", 0)):
        ref = next((t[1] for t in e.get("tags", ()) if t and t[0] == "e" and len(t) > 1), None)
        if ref in roots:
            for a in (pull._patch(e.get("content", "")) or {}).get("aliases") or ():
                if isinstance(a, str) and a not in roots[ref]:
                    roots[ref].append(a)
    return [(r, roots[r]) for r in order]


def audit(directory: Path, out=sys.stdout) -> int:
    code = 0
    for name in REQUIRED + OPTIONAL:
        path = directory / name
        if not path.exists() and name in OPTIONAL:
            continue
        try:
            events = json.loads(path.read_text(encoding="utf-8"))["events"]
            found = threads(events)
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as err:
            print(f"{name}: not an event file ({type(err).__name__})", file=out)
            return 2
        if not found:
            print(f"{name}: no relay-bot root with an advisory block; nothing was audited", file=out)
            return 2
        bad = old = 0
        for root, ids in found:
            unread = [i for i in ids if recompute.lookup_id(i) is None or verify.norm_id(i) is None]
            released = [i for i in ids if i not in unread and verify.released_id(i) is None
                        and not schema.is_synthetic(i)]
            if unread:
                bad += 1
                print(f"{name}: {root[:12]} {ids[0]}: read by neither or by one: {', '.join(unread)}", file=out)
            elif released:
                old += 1
                print(f"{name}: {root[:12]} {ids[0]}: not read by v0.1.8 to v0.6.0: {', '.join(released)}", file=out)
        print(f"{name}: {len(found)} threads; {bad} with an id the poster or this release cannot read; "
              f"{old} with an id only the released check cannot read", file=out)
        code = max(code, 1 if bad else 0)
    return code


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    sys.exit(audit(Path(sys.argv[1])))
