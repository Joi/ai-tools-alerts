"""Ids for the tests of what reads a thread's id (ai-tools-alerts#xm9j): the fourteen
keys on the public feed that no parser read, and a set of shapes around every edge of
the patterns, which the poster's rule, this reader and each released reader are put to."""

import itertools

# alerts/feed.json, generated 2026-11-28T20:35:27Z: every root whose id neither
# ``poster.recompute.lookup_id`` nor ``verify.norm_id`` read at v0.6.0. Thirteen roots of
# 2026-11-07 and one of 2026-11-11; the catalog of 2026-11-24 carries the same fourteen.
LIVE = [f"{i}:modelcontextprotocol/inspector" for i in (
            "GHSA-4fc4-wcmh-4g86", "GHSA-6x67-4w4w-9f3w", "GHSA-q978-78c7-phqw", "GHSA-vcc9-3xgm-p9v4",
            "GHSA-wmjf-2m46-2352")] \
    + [f"{i}:modelcontextprotocol/typescript-sdk" for i in (
            "CVE-2026-104850", "CVE-2026-111767", "CVE-2026-111768", "CVE-2026-111770", "GHSA-f897-62hf-6gxq")] \
    + [f"{i}:modelcontextprotocol/python-sdk" for i in ("CVE-2026-59951", "CVE-2026-109527", "CVE-2026-115563")] \
    + ["CVE-2026-111760:git/git"]

BASES = ["CVE-2026-1234", "cve-2026-1234", "CVE-2026-" + "1" * 19, "CVE-2026-" + "1" * 20, "CVE-2026-123",
         "CVE-2026-\u0661\u0662\u0663\u0664", "GHSA-abcd-efgh-ijkl", "ghsa-ABCD-efgh-2345", "GHSA-abcd-efgh",
         "GHSA-\u017fbcd-efgh-ijkl", "GHSA-abcd-efgh-ij\u212al", "CVE-2099-0001", "LEAD-0123456789ab", "MAL-2026-1"]
SLUGS = ["", ":openssh", ":mcp-server", ":a.b", ":a_b", ":" + "a" * 32, ":" + "a" * 33, ":" + "a" * 64, ":" + "a" * 65,
         ":git/git", ":modelcontextprotocol/typescript-sdk", ":a/b/c", ":a/", ":/b", ":", ":a b", ":A/B", ":\u017f"]
IDS = [b + s for b, s in itertools.product(BASES, SLUGS)] + LIVE
