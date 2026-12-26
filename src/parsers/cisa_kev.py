"""Parser for CISA's Known Exploited Vulnerabilities (KEV) catalog (JSON, no key).

URL: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
Shape: {"catalogVersion": ..., "count": N, "vulnerabilities": [{"cveID", "vendorProject",
        "product", "vulnerabilityName", "dateAdded", "dueDate", "knownRansomwareCampaignUse", ...}]}
(note the spelling "cveID", with a capital D.)

Every entry is a vulnerability CISA has evidence of being exploited in the wild, so the base
confidence is high. These are CVE ids, not network indicators: they are not blocklist entries,
but context ("this CVE is being exploited") that can match CVEs reported by other feeds (OTX).
"""
import json
import logging

from src.logutil import preview
from src.models import make_indicator
from src.normalize import clean_cve, to_iso

log = logging.getLogger(__name__)


def _text(value, width=60):
    return str(value).strip()[:width] if value else ""


def parse(raw: str, fetched_at: str, *, source: str = "cisa_kev", confidence: int = 90) -> list[dict]:
    data = json.loads(raw)
    vulns = data.get("vulnerabilities") if isinstance(data, dict) else None
    if not isinstance(vulns, list):
        log.warning("%s: no 'vulnerabilities' list in the response (format changed?)", source)
        return []

    out, bad = [], []
    for v in vulns:
        cve = clean_cve(v.get("cveID", "")) if isinstance(v, dict) else None
        if not cve:
            bad.append(v.get("cveID") if isinstance(v, dict) else v)
            continue
        tags = ["kev"]
        for label, key in (("vendor", "vendorProject"), ("product", "product")):
            if _text(v.get(key)):
                tags.append(f"{label}:{_text(v.get(key))}")
        if str(v.get("knownRansomwareCampaignUse", "")).strip().lower() == "known":
            tags.append("ransomware")
        out.append(make_indicator(
            indicator=cve,
            type="cve",
            source=source,
            threat_type="exploited_vulnerability",
            first_seen=to_iso(v.get("dateAdded")),   # the day CISA added it
            last_seen=None,                          # still listed now (the store uses the fetch time)
            confidence=confidence,
            tags=tags,
            fetched_at=fetched_at,
        ))
    if bad:
        log.info("%s: skipped %d entries with an invalid CVE id; examples: %s", source, len(bad), preview(bad[:5], len(bad)))
    return out
