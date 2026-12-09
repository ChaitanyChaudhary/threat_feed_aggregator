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
