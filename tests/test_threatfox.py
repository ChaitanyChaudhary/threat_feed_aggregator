from pathlib import Path
from src.dedupe import merge
from src.parsers.threatfox import parse

T = "2026-01-01T00:00:00+00:00"
RAW = Path("tests/sample_threatfox.json").read_text()


def test_routing_and_cleaning():
    out = parse(RAW, T)
    by = {r["indicator"]: r for r in out}
    assert len(out) == 5                                      # private IP, bad hash, unknown type dropped
    ip = by["45.33.32.156"]
    assert ip["type"] == "ip" and "port:443" in ip["tags"] and "CobaltStrike" in ip["tags"]
    assert ip["malware_family"] == "Cobalt Strike" and ip["confidence"] == 90
    assert ip["first_seen"].startswith("2024-05-01T10:00:00") and ip["last_seen"] is None
    d = by["evil.example.com"]                                # lowercased
    assert d["type"] == "domain" and d["malware_family"] is None and d["tags"] == []
    assert d["last_seen"].startswith("2024-05-03T09:00:00")
    assert "http://host.example.net/Bad.exe" in by            # host lowercased, path kept
    h = by["d41d8cd98f00b204e9800998ecf8427e"]                # hash lowercased
    assert h["type"] == "hash" and "md5" in h["tags"]
    assert by["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"]["confidence"] == 50  # missing -> 50


def test_bad_status_and_string_data():
    assert parse('{"query_status":"unauthorized","data":"Auth-Key missing"}', T) == []


def test_overlaps_with_feodo_ip():
    from src.parsers.feodo import parse as feodo_parse
    recs = parse(RAW, T) + feodo_parse(Path("tests/sample_feodo.json").read_text(), T)
    m = {r["indicator"]: r for r in merge(recs)}["45.33.32.156"]
    assert m["sources"] == ["feodotracker", "threatfox"]
    assert m["confidence"] == 100  # best single score 90 + 10 for the extra feed
