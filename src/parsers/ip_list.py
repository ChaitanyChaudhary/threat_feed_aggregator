"""Generic parser for plain-text IP lists (one IP per line).

One parser serves many feeds: per-feed settings come from `params` in
config/feeds.yaml, so adding a feed like this needs NO new code.

Handles: blank lines, '#' / ';' comment lines, inline comments,
         "ip ; note" style lines, IPv4 + IPv6, private/reserved IPs (dropped).
"""
import logging
import re

from src.logutil import preview
from src.models import make_indicator
from src.normalize import clean_ip

log = logging.getLogger(__name__)

# Split on whitespace, ';' or '#': first token is the IP, the rest is a comment/note.
_SPLIT = re.compile(r"[\s;#]+")


def parse(
    raw: str,
    fetched_at: str,
    *,
    source: str,
    threat_type: str = "malicious_ip",
    tags: list[str] | None = None,
    confidence: int = 50,
) -> list[dict]:
    out, skipped, examples = [], 0, []
    for line in raw.splitlines():
        line = line.strip()
        if not line or line[0] in "#;":
            continue
        ip = clean_ip(_SPLIT.split(line, maxsplit=1)[0])
        if not ip:
            skipped += 1
            if len(examples) < 5:
                examples.append(line)
            continue
        out.append(
            make_indicator(
                indicator=ip,
                type="ip",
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
        log.info("%s: skipped %d invalid/private lines; examples: %s", source, skipped, preview(examples, skipped))
    return out
