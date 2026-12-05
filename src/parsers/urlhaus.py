"""Parser for abuse.ch URLhaus recent URLs (JSON API).

Endpoint: GET https://urlhaus-api.abuse.ch/v1/urls/recent/  (needs Auth-Key header)
Response: {"query_status": "ok", "urls": [{id, url, url_status, host, date_added, threat, tags, ...}, ...]}
"""

import json
import logging

from src.models import make_indicator
from src.normalize import clean_url, to_iso

log = logging.getLogger(__name__)
SOURCE = "urlhaus"


def parse(raw: str, fetched_at: str) -> list[dict]:
    data = json.loads(raw)
    if data.get("query_status") != "ok":
        # e.g. "no_results" or an auth error -> don't crash, just report
        log.warning("urlhaus: query_status=%s", data.get("query_status"))
        return []

    out = []
    for r in data.get("urls") or []:
        url = clean_url(r.get("url", ""))
        if not url:
            continue
        status = (r.get("url_status") or "").lower()  # online / offline / unknown
        tags = list(r.get("tags") or [])  # tags can be null
        if status:
            tags.append(status)
        out.append(
            make_indicator(
                indicator=url,
                type="url",
                source=SOURCE,
                threat_type=r.get("threat"),  # e.g. malware_download
                malware_family=None,  # URLhaus puts families in tags; map later
                first_seen=to_iso(r.get("date_added")),
                last_seen=None,  # recent feed has no "last online" field
                confidence=80 if status == "online" else 50,  # placeholder
                tags=tags,
                fetched_at=fetched_at,
            )
        )
    return out
