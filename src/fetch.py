import logging
import time

import requests

log = logging.getLogger(__name__)
HEADERS = {"User-Agent": "threat-feed-aggregator/0.1 (student project)"}


def fetch(
    url: str,
    timeout: int = 20,
    retries: int = 3,
    headers: dict | None = None,
    json_body: dict | None = None,
    form_body: dict | None = None,
) -> str:
    """GET a URL or POST json_body / form_body if given, with timeout + exponential
    backoff. Raises on final failure."""
    all_headers = {**HEADERS, **(headers or {})}
    for attempt in range(1, retries + 1):
        try:
            if json_body is not None:
                resp = requests.post(url, json=json_body, timeout=timeout, headers=all_headers)
            elif form_body is not None:
                resp = requests.post(url, data=form_body, timeout=timeout, headers=all_headers)
            else:
                resp = requests.get(url, timeout=timeout, headers=all_headers)
            resp.raise_for_status()
            return resp.text
        except requests.RequestException as e:
            log.warning("fetch %s failed (attempt %d/%d): %s", url, attempt, retries, e)
            if attempt == retries:
                raise
            time.sleep(2 ** attempt)