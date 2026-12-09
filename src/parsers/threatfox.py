"""Parser for abuse.ch ThreatFox (JSON API, needs Auth-Key).

Request (done by fetch.py via the feed's "body" in feeds.yaml):
    POST https://threatfox-api.abuse.ch/api/v1/   {"query": "get_iocs", "days": 3}
Response: {"query_status": "ok", "data": [{id, ioc, ioc_type, threat_type,
           malware, malware_printable, confidence_level, first_seen,
           last_seen, tags, ...}]}

One feed -> several indicator types, so each IOC is routed by its ioc_type.
"""
import json
import logging
from collections import Counter

from src.logutil import preview
from src.models import make_indicator
from src.normalize import clean_domain, clean_hash, clean_ip, clean_url, to_iso

log = logging.getLogger(__name__)
SOURCE = "threatfox"


def _split_ip_port(ioc: str):
    """'1.2.3.4:443' -> ('1.2.3.4', '443'); '[::1]:80' -> ('::1', '80'); no port -> (ioc, None)."""
    ioc = ioc.strip()
    if ioc.startswith("["):
        host, _, rest = ioc[1:].partition("]")
        return host, rest.lstrip(":") or None
    host, sep, port = ioc.rpartition(":")
    if not sep or ":" in host:  # no colon or a bare IPv6 address
        return ioc, None
    return host, port


def _route(r: dict):
    """Return (type, indicator, extra_tags) for one record, or None to skip it."""
    ioc, ioc_type = (r.get("ioc") or ""), (r.get("ioc_type") or "")

    if ioc_type == "ip:port":
        host, port = _split_ip_port(ioc)
        ip = clean_ip(host)
        if not ip:
            return None
        tags = [f"port:{port}"] if port and port.isdigit() and 0 < int(port) < 65536 else []
        return "ip", ip, tags
    if ioc_type == "domain":
        d = clean_domain(ioc)
        return ("domain", d, []) if d else None
    if ioc_type == "url":
        u = clean_url(ioc)
        return ("url", u, []) if u else None
    if ioc_type in ("md5_hash", "sha1_hash", "sha256_hash"):
        h = clean_hash(ioc)
        return ("hash", h[1], [h[0]]) if h else None
    return None  # unknown ioc_type


def _family(r: dict):
    name = r.get("malware_printable") or r.get("malware")
    return None if not name or name.lower().startswith("unknown") else name


def _confidence(r: dict) -> int:
    try:
        return max(0, min(100, int(r.get("confidence_level"))))
    except (TypeError, ValueError):
        return 50


def parse(raw: str, fetched_at: str) -> list[dict]:
    data = json.loads(raw)
    if data.get("query_status") != "ok":
        # errors come back as e.g. {"query_status": "unauthorized", "data": "..."}
        log.warning("threatfox: query_status=%s", data.get("query_status"))
        return []

    out, skipped, examples = [], Counter(), []
    for r in data.get("data") or []:
        routed = _route(r)
        if not routed:
            skipped[r.get("ioc_type") or "missing"] += 1
            if len(examples) < 5:
                examples.append((r.get("ioc_type"), r.get("ioc")))
            continue
        itype, indicator, extra_tags = routed
        tags = list(r.get("tags") or []) + extra_tags  # tags can be null
        out.append(
            make_indicator(
                indicator=indicator,
                type=itype,
                source=SOURCE,
                threat_type=r.get("threat_type"),  # botnet_cc, payload_delivery, ...
                malware_family=_family(r),
                first_seen=to_iso(r.get("first_seen")),
                last_seen=to_iso(r.get("last_seen")),
                confidence=_confidence(r),  # ThreatFox gives a real 0-100 score
                tags=tags,
                fetched_at=fetched_at,
            )
        )
    if skipped:
        n = sum(skipped.values())
        log.info("threatfox: skipped %d invalid/unsupported IOCs %s; examples: %s",
                 n, dict(skipped), preview(examples, n))
    return out
