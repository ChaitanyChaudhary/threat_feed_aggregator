"""Deduplicate indicators on (type, indicator) and merge what each feed knows."""
from collections import Counter, defaultdict

from src.models import MERGED_FIELDS

BONUS_PER_EXTRA_SOURCE = 10


def _most_common(values):
    values = [v for v in values if v]
    return Counter(values).most_common(1)[0][0] if values else None


def _confidence(group: list[dict], n_independent: int) -> int:
    """Highest single-feed confidence, +10 for each additional INDEPENDENT feed, capped at 100."""
    best = max((r["confidence"] or 0) for r in group)
    return min(100, best + BONUS_PER_EXTRA_SOURCE * (n_independent - 1))


def sort_records(records: list[dict]) -> None:
    """Highest confidence first. Ties (many rows hit 100) are broken by number of sources,
    then most recently seen, then name. Stable sorts, least important key first."""
    records.sort(key=lambda r: (r["type"], r["indicator"]))
    records.sort(key=lambda r: r["last_seen"] or "", reverse=True)
    records.sort(key=lambda r: r["source_count"], reverse=True)
    records.sort(key=lambda r: r["confidence"], reverse=True)


def merge(records: list[dict], independence_groups=None) -> list[dict]:
    """independence_groups: lists of source names that are NOT independent of each other
    (e.g. [["blocklist.de", "emerging_threats"]]). Sources in one group count as a single
    source for the confidence bonus; `sources` and `source_count` still show every feed."""
    group_of = {src: ("group", i) for i, grp in enumerate(independence_groups or []) for src in grp}
    groups = defaultdict(list)
    for r in records:
        groups[(r["type"], r["indicator"])].append(r)

    merged = []
    for (itype, indicator), group in groups.items():
        sources = sorted({r["source"] for r in group})
        firsts = [r["first_seen"] for r in group if r["first_seen"]]
        lasts = [r["last_seen"] for r in group if r["last_seen"]]
        tags = sorted({t for r in group for t in (r["tags"] or [])})

        row = {
            "indicator": indicator,
            "type": itype,
            "sources": sources,
            "source_count": len(sources),
            "threat_type": _most_common(r["threat_type"] for r in group),
            "malware_family": _most_common(r["malware_family"] for r in group),
            "first_seen": min(firsts) if firsts else None,  # earliest sighting anywhere
            "last_seen": max(lasts) if lasts else None,     # latest sighting anywhere
            "confidence": _confidence(group, len({group_of.get(x, x) for x in sources})),
            "tags": tags,
            "fetched_at": max(r["fetched_at"] for r in group),
        }
        assert list(row) == MERGED_FIELDS
        merged.append(row)

    sort_records(merged)
    return merged
