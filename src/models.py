"""The one normalized shape every feed is mapped into."""

FIELDS = [
    "indicator", "type", "source", "threat_type", "malware_family",
    "first_seen", "last_seen", "confidence", "tags", "fetched_at",
]


def make_indicator(**kwargs) -> dict:
    """Build a record with every schema field present (missing -> None/[])."""
    record = {f: None for f in FIELDS}
    record["tags"] = []
    record.update(kwargs)
    return record


# Final output schema after dedup(duplicates): one row per (type, indicator).
MERGED_FIELDS = [
    "indicator", "type", "sources", "source_count", "threat_type",
    "malware_family", "first_seen", "last_seen", "confidence", "tags",
    "fetched_at",
]
