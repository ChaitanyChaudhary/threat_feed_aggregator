"""Parser for abuse.ch Feodo Tracker (botnet C2 IP blocklist, JSON).

Each feed gets one parse() that takes raw text and returns normalized dicts.
"""
import json

from src.models import make_indicator
from src.normalize import clean_ip, to_iso

SOURCE = "feodotracker"


def parse(raw: str, fetched_at: str) -> list[dict]:
    records = json.loads(raw)
    out = []
    for r in records:
        ip = clean_ip(r.get("ip_address", ""))
        if not ip:
            continue  # skip invalid / private / reserved
        status = (r.get("status") or "").lower()
        tags = [t for t in (r.get("malware"), r.get("country"), status) if t]
        if r.get("port"):
            tags.append(f"port:{r['port']}")
        out.append(
            make_indicator(
                indicator=ip,
                type="ip",
                source=SOURCE,
                threat_type="botnet_c2",
                malware_family=r.get("malware"),
                first_seen=to_iso(r.get("first_seen")),
                last_seen=to_iso(r.get("last_online")),
                confidence=80 if status == "online" else 50,  # placeholder heuristic
                tags=tags,
                fetched_at=fetched_at,
            )
        )
    return out
