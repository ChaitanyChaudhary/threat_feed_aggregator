"""Parser for Spamhaus DROP / DROPv6 (JSON Lines).

Files: https://www.spamhaus.org/drop/drop_v4.json  and  .../drop_v6.json
Format: one JSON object per line. Data lines look like
    {"cidr": "1.10.16.0/20", "sblid": "SBL256894", "rir": "apnic"}
and the last line is metadata (it has a "type" key) with the list timestamp
(epoch seconds) and the copyright text.

Entries are NETWORK RANGES, so they are emitted as type "cidr". src/ranges.py
then flags single IPs from other feeds that fall inside these ranges.

Terms: free to use, credit The Spamhaus Project, keep the date and copyright
text with the data. Do NOT fetch more than once per hour (once a day is plenty).
"""
import json
import logging
from datetime import datetime, timezone

from src.models import make_indicator
from src.normalize import clean_cidr

log = logging.getLogger(__name__)


def _from_epoch(ts):
    try:
        return datetime.fromtimestamp(int(ts), tz=timezone.utc).isoformat()
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _iter_objects(raw: str):
    """Yield dicts from JSON Lines (the real format) or a plain JSON array."""
    text = raw.strip()
    if text.startswith("["):
        yield from json.loads(text)
        return
    for line in text.splitlines():
        line = line.strip()
        if line:
            yield json.loads(line)


def parse(
    raw: str,
    fetched_at: str,
    *,
    source: str = "spamhaus_drop",
    threat_type: str = "malicious_netblock",
    tags: list[str] | None = None,
    confidence: int = 90,  # Spamhaus: listings are evidence-based, false positives very low
) -> list[dict]:
    objs = list(_iter_objects(raw))
    meta = next((o for o in objs if o.get("type")), {})   # the metadata line
    list_time = _from_epoch(meta.get("timestamp")) or fetched_at
    if meta.get("copyright"):
        log.info("%s: %s", source, meta["copyright"])  # keep the credit visible in logs

    out, skipped = [], 0
    for o in objs:
        if o.get("type") or "cidr" not in o:  # metadata or unknown line
            continue
        cidr = clean_cidr(o["cidr"])
        if not cidr:
            skipped += 1
            continue
        extra = list(tags or ["spamhaus-drop"])
        if o.get("sblid"):
            extra.append(o["sblid"])            # the Spamhaus Blocklist record behind the listing
        if o.get("rir"):
            extra.append(f"rir:{o['rir']}")
        if ":" in cidr:
            extra.append("ipv6")
        out.append(
            make_indicator(
                indicator=cidr,
                type="cidr",
                source=source,
                threat_type=threat_type,
                first_seen=None,        # the file doesn't say when a range was listed
                last_seen=list_time,    # but it was on the list as of this timestamp
                confidence=confidence,
                tags=extra,
                fetched_at=fetched_at,
            )
        )
    if skipped:
        log.info("%s: skipped %d invalid/private/too-broad ranges", source, skipped)
    return out
