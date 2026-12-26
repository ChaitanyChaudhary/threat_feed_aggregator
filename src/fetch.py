import json
import logging
import time
from urllib.parse import urlencode, urlsplit, urlunsplit

import requests

log = logging.getLogger(__name__)
HEADERS = {"User-Agent": "threat-feed-aggregator/0.1 (+https://github.com/ChaitanyChaudhary/threat_feed_aggregator)"}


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


def fetch_paginated(
    url: str,
    *,
    headers: dict | None = None,
    params: dict | None = None,
    max_pages: int = 10,
    next_key: str = "next",
    results_key: str = "results",
    timeout: int = 20,
    retries: int = 3,
    delay: float = 0.3,
) -> str:
    """GET a JSON API that pages its results ({"results": [...], "next": "<url>" or null}).

    Follows "next" until it is empty or max_pages is reached and returns ONE JSON document
    {"results": [all pages merged], "pages": n, "truncated": bool}, so parsers and the cache
    treat it like any other single response.

    Safety: the API key travels in `headers`, so a "next" link is only followed when it
    points at the SAME host as the first URL (and never downgraded from https to http).
    """
    start = urlsplit(url)
    next_url = url + ("?" + urlencode(params) if params else "")  # urlencode escapes '+' in timestamps
    results, pages = [], 0
    while next_url and pages < max_pages:
        parts = urlsplit(next_url)
        if parts.hostname != start.hostname:
            log.warning("pagination: refusing to follow %s to a different host", next_url)
            next_url = None
            break
        if start.scheme == "https" and parts.scheme != "https":
            next_url = urlunsplit(("https",) + tuple(parts)[1:])
        data = json.loads(fetch(next_url, timeout=timeout, retries=retries, headers=headers))
        results.extend(data.get(results_key) or [])
        pages += 1
        next_url = data.get(next_key)
        if next_url and pages < max_pages and delay:
            time.sleep(delay)  # be polite between pages
    if next_url:
        log.warning("pagination: stopped after %d pages, more results exist (raise paginate.max_pages)", pages)
    return json.dumps({results_key: results, "pages": pages, "truncated": bool(next_url)})
