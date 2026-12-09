from pathlib import Path
from src.parsers.urlhaus import parse

def test_parse():
    raw = Path("tests/sample_urlhaus.json").read_text()
    out = parse(raw, "2026-01-01T00:00:00+00:00")
    urls = [r["indicator"] for r in out]
    assert "http://evil-host.example.com/Payload.exe" in urls  # host lowercased, path kept
    assert "http://bad.example.net/a.sh" in urls               # refanged
    assert not any(u.startswith("javascript") for u in urls)   # bad scheme dropped
    assert any(u.endswith(":8080/x") for u in urls)            # port kept
    assert out[0]["first_seen"].startswith("2024-05-01T10:00:00")
    assert "Mozi" in out[0]["tags"] and "online" in out[0]["tags"]

def test_no_results():
    assert parse('{"query_status":"no_results"}', "x") == []
