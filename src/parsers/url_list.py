"""Generic parser for plain-text URL lists (one URL per line), e.g. OpenPhish.

Like ip_list: per-feed settings come from `params` in config/feeds.yaml, so
adding another plain URL feed needs NO new code.

Only lines STARTING with '#' are comments. We deliberately do not strip inline
'#', because it is valid inside a URL (fragments).
"""
import logging

from src.models import make_indicator
from src.normalize import clean_url

log = logging.getLogger(__name__)


def parse(
    raw: str,
    fetched_at: str,
    *,
    source: str,
    threat_type: str = "malicious_url",
    tags: list[str] | None = None,
    confidence: int = 50,
) -> list[dict]:
    out, skipped = [], 0
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        url = clean_url(line.split()[0])  # URLs contain no spaces: first token only
        if not url:
            skipped += 1  # bad scheme, no host or garbage
            continue
        out.append(
            make_indicator(
                indicator=url,
                type="url",
                source=source,
                threat_type=threat_type,
                first_seen=None,        # plain lists don't say when it was first listed
                last_seen=fetched_at,   # but it IS listed right now
                confidence=confidence,
                tags=list(tags or []),
                fetched_at=fetched_at,
            )
        )
    if skipped:
        log.info("%s: skipped %d invalid lines", source, skipped)
    return out
