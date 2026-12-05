import logging
import time

import requests

log = logging.getLogger(__name__)
HEADERS = {"User-Agent": "threat-feed-aggregator/0.1 (student project)"}


def fetch(url: str, timeout: int = 20, retries: int = 3, headers: dict | None = None) -> str:
    """GET a URL with timeout + simple exponential backoff. Raises on final failure."""
    for attempt in range(1, retries + 1):
        try:
            resp = requests.get(url, timeout=timeout, headers={**HEADERS, **(headers or {})})
            resp.raise_for_status()
            return resp.text
        except requests.RequestException as e:
            log.warning("fetch %s failed (attempt %d/%d): %s", url, attempt, retries, e)
            if attempt == retries:
                raise
            time.sleep(2 ** attempt)
