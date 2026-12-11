from src.correlate import derive_host_indicators
from src.models import make_indicator
from src.normalize import clean_url


def test_websocket_urls_are_accepted_and_other_schemes_rejected():
    assert clean_url("ws://191.217.203.17/ws") == "ws://191.217.203.17/ws"
    assert clean_url("WSS://Evil.Example.com:8443/Chat") == "wss://evil.example.com:8443/Chat"
    for bad in ["javascript:alert(1)", "file:///etc/passwd", "gopher://x.example.com/", "tcp://1.2.3.4:80", "ws://"]:
        assert clean_url(bad) is None, bad


def test_websocket_url_host_is_correlated():
    u = make_indicator(indicator="ws://191.217.203.17/ws", type="url", source="threatfox", confidence=80,
                       fetched_at="2026-01-01T00:00:00+00:00")
    assert [(r["type"], r["indicator"]) for r in derive_host_indicators([u])] == [("ip", "191.217.203.17")]
