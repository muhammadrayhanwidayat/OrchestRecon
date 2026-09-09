"""Dedup / merge extracted payload entries into the stable schema."""

from __future__ import annotations

import re

_SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def normalise_payload(payload: str) -> str:
    p = (payload or "").strip()
    # collapse case only on scheme+host of URLs; leave the rest verbatim
    m = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s]+)(.*)$", p)
    if m:
        return m.group(1).lower() + m.group(2).lower() + m.group(3)
    return p


def merge_entries(entries: list[dict]) -> list[dict]:
    """Merge on (category, normalised payload). Conservative: keep highest
    severity, prefer mode='probe' if any source says probe, union lists."""
    bucket: dict[tuple, dict] = {}
    for e in entries:
        key = (e.get("category", ""), normalise_payload(e.get("payload", "")))
        if key not in bucket:
            bucket[key] = {
                **e,
                "indicators": list(dict.fromkeys(e.get("indicators", []))),
                "tags": list(dict.fromkeys(e.get("tags", []))),
                "provenance": list(e.get("provenance", [])),
            }
            continue
        cur = bucket[key]
        if _SEV_RANK.get(e.get("severity", "info"), 0) > _SEV_RANK.get(cur.get("severity", "info"), 0):
            cur["severity"] = e["severity"]
        if e.get("mode") == "probe":
            cur["mode"] = "probe"
        for lst in ("indicators", "tags"):
            for v in e.get(lst, []):
                if v not in cur[lst]:
                    cur[lst].append(v)
        for pv in e.get("provenance", []):
            if pv not in cur["provenance"]:
                cur["provenance"].append(pv)
    out = list(bucket.values())
    for e in out:
        e["indicators"].sort()
        e["tags"].sort()
    out.sort(key=lambda e: e.get("id", ""))
    return out


def make_id(category: str, technique: str, payload: str, seen: set) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", f"{category}-{technique}".lower()).strip("-")
    cand = base
    n = 1
    while cand in seen:
        n += 1
        cand = f"{base}-{n}"
    seen.add(cand)
    return cand
