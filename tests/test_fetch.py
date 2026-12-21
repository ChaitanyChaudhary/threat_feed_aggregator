from unittest import mock
from src.fetch import fetch


def test_post_when_json_body_given():
    resp = mock.Mock(text="ok")
    resp.raise_for_status.return_value = None
    with mock.patch("src.fetch.requests.post", return_value=resp) as post, \
         mock.patch("src.fetch.requests.get") as get:
        out = fetch("https://x", json_body={"a": 1}, headers={"Auth-Key": "k"})
    assert out == "ok" and post.called and not get.called
    assert post.call_args.kwargs["json"] == {"a": 1}
    assert post.call_args.kwargs["headers"]["Auth-Key"] == "k"


def test_get_by_default():
    resp = mock.Mock(text="ok")
    resp.raise_for_status.return_value = None
    with mock.patch("src.fetch.requests.get", return_value=resp) as get, \
         mock.patch("src.fetch.requests.post") as post:
        assert fetch("https://x") == "ok" and get.called and not post.called


def test_form_post():
    resp = mock.Mock(text="ok")
    resp.raise_for_status.return_value = None
    with mock.patch("src.fetch.requests.post", return_value=resp) as post, \
         mock.patch("src.fetch.requests.get") as get:
        out = fetch("https://x", form_body={"query": "get_recent", "selector": "100"})
    assert out == "ok" and post.called and not get.called
    assert post.call_args.kwargs["data"] == {"query": "get_recent", "selector": "100"}
    assert "json" not in post.call_args.kwargs


def _pages(mapping, seen):
    import json

    def _f(url, **kw):
        seen.append((url, kw.get("headers")))
        return json.dumps(mapping[url])
    return _f


def test_paginated_follows_next_merges_and_sends_the_key_every_time():
    import json
    from src.fetch import fetch_paginated
    base = "https://api.example/v1/items"
    pages = {
        base + "?limit=2&modified_since=2026-01-01T00%3A00%3A00%2B00%3A00": {"results": [1, 2], "next": base + "?page=2"},
        base + "?page=2": {"results": [3], "next": base + "?page=3"},
        base + "?page=3": {"results": [4, 5], "next": None},
    }
    seen = []
    with mock.patch("src.fetch.fetch", side_effect=_pages(pages, seen)):
        out = json.loads(fetch_paginated(base, headers={"K": "v"}, params={"limit": 2, "modified_since": "2026-01-01T00:00:00+00:00"},
                                         delay=0))
    assert out == {"results": [1, 2, 3, 4, 5], "pages": 3, "truncated": False}
    assert seen[0][0].endswith("modified_since=2026-01-01T00%3A00%3A00%2B00%3A00")      # '+' is escaped, not lost
    assert all(h == {"K": "v"} for _, h in seen) and len(seen) == 3


def test_paginated_respects_max_pages_and_refuses_other_hosts():
    import json
    from src.fetch import fetch_paginated
    base = "https://api.example/v1/items"
    seen = []
    endless = {base: {"results": [1], "next": base + "?page=2"}, base + "?page=2": {"results": [2], "next": base + "?page=3"}}
    with mock.patch("src.fetch.fetch", side_effect=_pages(endless, seen)):
        out = json.loads(fetch_paginated(base, max_pages=2, delay=0))
    assert out["pages"] == 2 and out["truncated"] is True and out["results"] == [1, 2]
    evil = {base: {"results": [1], "next": "https://evil.example/steal"}}
    seen = []
    with mock.patch("src.fetch.fetch", side_effect=_pages(evil, seen)):
        out = json.loads(fetch_paginated(base, headers={"K": "secret"}, delay=0))
    assert out["results"] == [1] and len(seen) == 1                                     # the key never goes to evil.example


def test_paginated_upgrades_http_next_links_to_https():
    import json
    from src.fetch import fetch_paginated
    base = "https://api.example/v1/items"
    pages = {base: {"results": [1], "next": "http://api.example/v1/items?page=2"},
             "https://api.example/v1/items?page=2": {"results": [2], "next": None}}
    seen = []
    with mock.patch("src.fetch.fetch", side_effect=_pages(pages, seen)):
        out = json.loads(fetch_paginated(base, delay=0))
    assert out["results"] == [1, 2] and seen[1][0].startswith("https://")
