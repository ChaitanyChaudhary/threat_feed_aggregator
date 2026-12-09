from pathlib import Path
from src.parsers.feodo import parse

def test_parse():
    raw = Path("tests/sample_feodo.json").read_text()
    out = parse(raw, "2026-01-01T00:00:00+00:00")
    ips = [r["indicator"] for r in out]
    assert "192.168.1.10" not in ips      # private dropped
    assert "not-an-ip" not in ips         # invalid dropped
    assert out[0]["malware_family"] == "Emotet"
    assert out[0]["first_seen"].startswith("2024-05-01T10:00:00")
