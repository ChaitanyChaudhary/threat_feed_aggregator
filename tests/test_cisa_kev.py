import unittest
from pathlib import Path

from src.dedupe import merge
from src.normalize import clean_cve
from src.parsers.cisa_kev import parse
from src.parsers.otx import parse as otx_parse

T = "2026-12-22T00:00:00+00:00"
RAW = Path("tests/sample_cisa_kev.json").read_text()


def test_clean_cve():
    assert clean_cve("cve-2024-1234") == "CVE-2024-1234" and clean_cve("  CVE-2025-1234567 ") == "CVE-2025-1234567"
    for bad in ["CVE-2024-123", "CVE-24-1234", "CVE-2024-", "CVE2024-1234", "", None, "CVE-2024-1234; DROP"]:
        assert clean_cve(bad) is None, bad


def test_parse_fields_and_skips():
    out = {r["indicator"]: r for r in parse(RAW, T)}
    assert set(out) == {"CVE-2021-44228", "CVE-2024-0001", "CVE-2025-1234567"}
    log4j = out["CVE-2021-44228"]
    assert log4j["type"] == "cve" and log4j["source"] == "cisa_kev" and log4j["confidence"] == 90
    assert log4j["threat_type"] == "exploited_vulnerability" and log4j["first_seen"].startswith("2021-12-10")
    assert log4j["tags"] == ["kev", "vendor:Apache", "product:Log4j2", "ransomware"]
    assert out["CVE-2024-0001"]["tags"] == ["kev", "vendor:Acme Corp", "product:Widget Server"]   # Unknown: no ransomware tag
    assert out["CVE-2025-1234567"]["tags"] == ["kev"]                                           # empty / null fields are skipped


def test_invalid_entries_are_logged_and_wrong_shapes_survive():
    with unittest.TestCase().assertLogs("src.parsers.cisa_kev", "INFO") as cm:
        parse(RAW, T)
    assert "skipped 2" in "\n".join(cm.output) and "NOT-A-CVE" in "\n".join(cm.output)
    with unittest.TestCase().assertLogs("src.parsers.cisa_kev", "WARNING"):
        assert parse('{"vulnerabilities": "oops"}', T) == [] and parse("[]", T) == []


def test_kev_corroborates_an_otx_cve():
    otx = otx_parse(Path("tests/sample_otx.json").read_text(), T)
    cve = next(r for r in merge(parse(RAW, T) + otx) if r["indicator"] == "CVE-2024-0001")
    assert cve["sources"] == ["cisa_kev", "otx"] and cve["confidence"] == 100          # best 90, +10 for the second source
    assert cve["type"] == "cve" and "kev" in cve["tags"]
