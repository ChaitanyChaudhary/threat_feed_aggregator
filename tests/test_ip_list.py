from pathlib import Path
from src.parsers.ip_list import parse

RAW = Path("tests/sample_ip_list.txt").read_text()
KW = dict(source="blocklist.de", threat_type="ssh_bruteforce", tags=["ssh"], confidence=50)


def test_parse():
    out = parse(RAW, "2026-01-01T00:00:00+00:00", **KW)
    ips = [r["indicator"] for r in out]
    assert ips == ["45.33.32.156", "8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "8.8.8.8"]  # junk/private dropped
    assert out[0]["source"] == "blocklist.de" and out[0]["threat_type"] == "ssh_bruteforce"
    assert out[0]["tags"] == ["ssh"] and out[0]["confidence"] == 50
    assert out[0]["last_seen"] == "2026-01-01T00:00:00+00:00" and out[0]["first_seen"] is None


def test_tags_not_shared_between_records():
    out = parse(RAW, "x", **KW)
    out[0]["tags"].append("mutated")
    assert out[1]["tags"] == ["ssh"]


def test_skipped_lines_are_logged():
    import unittest
    from src.parsers.ip_list import parse as parse_ip_list
    with unittest.TestCase().assertLogs("src.parsers.ip_list", "INFO") as cm:
        out = parse_ip_list("8.8.8.8\n192.168.1.1\nnot-an-ip\n", "2026-01-01T00:00:00+00:00", source="s")
    text = "\n".join(cm.output)
    assert len(out) == 1 and "skipped 2" in text and "192.168.1.1" in text and "not-an-ip" in text
