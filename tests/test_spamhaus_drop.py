from pathlib import Path
from src.normalize import clean_cidr
from src.parsers.spamhaus_drop import parse

T = "2026-01-01T00:00:00+00:00"
V4 = Path("tests/sample_drop_v4.json").read_text()
V6 = Path("tests/sample_drop_v6.json").read_text()


def test_clean_cidr():
    assert clean_cidr("45.33.32.0/24") == "45.33.32.0/24"
    assert clean_cidr("45.33.32.77/24") == "45.33.32.0/24"          # host bits normalized
    assert clean_cidr("2606:4700:4700:0:0:0:0:0/48") == "2606:4700:4700::/48"
    for bad in ["192.168.0.0/16", "0.0.0.0/0", "1.0.0.0/4", "::/0", "garbage", ""]:
        assert clean_cidr(bad) is None, bad


def test_parse_v4():
    out = parse(V4, T)
    assert [r["indicator"] for r in out] == ["1.10.16.0/20", "45.33.32.0/24", "8.8.4.0/24"]
    r = out[0]
    assert r["type"] == "cidr" and r["source"] == "spamhaus_drop" and r["confidence"] == 90
    assert r["threat_type"] == "malicious_netblock"
    assert r["tags"] == ["spamhaus-drop", "SBL256894", "rir:apnic"]
    assert r["last_seen"] == "2025-01-01T00:00:00+00:00"            # list timestamp from metadata line
    assert r["first_seen"] is None


def test_parse_v6_and_no_metadata():
    out = parse(V6, T)
    assert out[0]["indicator"] == "2606:4700:4700::/48" and "ipv6" in out[0]["tags"]
    no_meta = parse('{"cidr":"45.33.32.0/24","sblid":"SBL1"}\n', T)
    assert no_meta[0]["last_seen"] == T                              # falls back to fetched_at


def test_json_array_fallback():
    out = parse('[{"cidr":"45.33.32.0/24","sblid":"SBL1"}]', T)
    assert len(out) == 1
