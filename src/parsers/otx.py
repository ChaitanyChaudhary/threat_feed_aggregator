"""Parser for AlienVault OTX "subscribed pulses" (community-submitted indicators).

Request (done by fetch.py via the feed's `paginate` / `query` / `since_days` in feeds.yaml):
    GET https://otx.alienvault.com/api/v1/pulses/subscribed?limit=50&modified_since=<ISO UTC>
    header  X-OTX-API-KEY: <key>        (pages are followed through "next")
Only pulses the account is SUBSCRIBED to are returned: with no subscriptions you get nothing.

Response: {"results": [{"id", "name", "modified", "tags", "malware_families", "adversary",
           "indicators": [{"indicator", "type", "created", "expiration", "is_active", "role"}]}]}

Community data is unvetted, so the base confidence is low and a source weight lowers it more.
Only indicator types the tool understands are kept: IPv4/IPv6, domain/hostname, URL, CVE ids and
MD5/SHA1/SHA256 hashes. CIDR, e-mail, mutex, YARA, file paths, ... are counted and skipped
(community CIDRs can be huge and would flood the range check).
"""
import json
import logging
from collections import Counter
from datetime import datetime, timezone

from src.logutil import preview
from src.models import make_indicator
from src.normalize import clean_cve, clean_domain, clean_hash, clean_ip, clean_url

log = logging.getLogger(__name__)


def _parse_dt(value):
    """Tolerant UTC datetime: ISO with/without Z, plain dates and OTX's odd '01/01/20'."""
    if not value or not isinstance(value, str):
        return None
    s = value.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        dt = None
        for fmt in ("%m/%d/%y", "%m/%d/%Y"):
            try:
                dt = datetime.strptime(s, fmt)
                break
            except ValueError:
                continue
        if dt is None:
            return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _iso(value):
    dt = _parse_dt(value)
    return dt.astimezone(timezone.utc).isoformat() if dt else None


def _family(pulse):
    for fam in pulse.get("malware_families") or []:
        name = fam.get("display_name") or fam.get("name") if isinstance(fam, dict) else fam
        if name and str(name).strip():
            return str(name).strip()
    return None


def _route(ind_type: str, value: str):
    """(type, indicator, extra_tags) or None when the value is invalid."""
    t = ind_type.lower()
    if t in ("ipv4", "ipv6"):
        ip = clean_ip(value)
        return ("ip", ip, []) if ip else None
    if t in ("domain", "hostname"):
        d = clean_domain(value)
        return ("domain", d, []) if d else None
    if t == "url":
        u = clean_url(value)
        return ("url", u, []) if u else None
    if t == "cve":
        c = clean_cve(value)
        return ("cve", c, []) if c else None
    if t in ("filehash-md5", "filehash-sha1", "filehash-sha256"):
        h = clean_hash(value)
        return ("hash", h[1], [h[0]]) if h else None
    return None


SUPPORTED = {"ipv4", "ipv6", "domain", "hostname", "url", "cve", "filehash-md5", "filehash-sha1", "filehash-sha256"}


def parse(raw: str, fetched_at: str, *, source: str = "otx", confidence: int = 40, max_tags: int = 3) -> list[dict]:
    data = json.loads(raw)
    pulses = data.get("results") or []
    if not pulses:
        log.info("%s: no pulses returned (is the account subscribed to any pulses or users?)", source)
        return []
    now = _parse_dt(fetched_at) or datetime.now(timezone.utc)

    out, skipped, unsupported, examples, truncated = [], Counter(), Counter(), [], 0
    for pulse in pulses:
        if not isinstance(pulse, dict):
            continue
        tlp = str(pulse.get("TLP") or pulse.get("tlp") or "").lower()
        indicators = pulse.get("indicators") or []
        if tlp in ("red", "amber"):          # not meant for sharing: honour it
            skipped["tlp"] += len(indicators)
            continue
        if pulse.get("more_indicators"):
            truncated += 1
        family = _family(pulse)
        adversary = (pulse.get("adversary") or "").strip()
        base = confidence + (10 if family or adversary else 0)   # a named family / actor = a bit more context
        pulse_tags = [str(t) for t in (pulse.get("tags") or [])][:max_tags]
        pulse_tags += ([f"adversary:{adversary}"] if adversary else []) + [f"pulse:{pulse.get('id')}"]
        last_seen = _iso(pulse.get("modified"))

        for ind in indicators:
            ind_type, value = str(ind.get("type") or ""), ind.get("indicator")
            if ind_type.lower() not in SUPPORTED:
                unsupported[ind_type or "missing"] += 1
                continue
            if ind.get("is_active") in (0, False, "0"):
                skipped["inactive"] += 1
                continue
            exp = _parse_dt(ind.get("expiration"))
            if exp and exp < now:
                skipped["expired"] += 1
                continue
            routed = _route(ind_type, str(value or ""))
            if not routed:
                skipped["invalid"] += 1
                if len(examples) < 5:
                    examples.append((ind_type, value))
                continue
            itype, indicator, extra = routed
            out.append(make_indicator(
                indicator=indicator,
                type=itype,
                source=source,
                threat_type=ind.get("role") or "otx_pulse",
                malware_family=family,
                first_seen=_iso(ind.get("created")),
                last_seen=last_seen,
                confidence=base,
                tags=pulse_tags + extra,
                fetched_at=fetched_at,
            ))
    log.info("%s: %d indicators from %d pulses; skipped %s; unsupported types %s",
             source, len(out), len(pulses), dict(skipped), dict(unsupported))
    if examples:
        log.info("%s: invalid examples: %s", source, preview(examples, skipped["invalid"]))
    if truncated:
        log.warning("%s: %d pulses say they have more indicators than were returned", source, truncated)
    return out
