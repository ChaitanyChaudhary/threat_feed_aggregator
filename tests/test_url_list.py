from pathlib import Path
from src.dedupe import merge
from src.parsers.url_list import parse

T = "2026-01-01T00:00:00+00:00"
RAW = Path("tests/sample_url_list.txt").read_text()
KW = dict(source="openphish", threat_type="phishing", tags=["phishing"], confidence=70)


def test_parse():
    out = parse(RAW, T, **KW)
    urls = [r["indicator"] for r in out]
    assert urls == [
        "http://phish-site.example.com/Login/index.php?id=Ab1#frag",  # host lowercased, path + '#frag' kept
        "https://secure-bank.example.net/verify",
        "https://defanged.example.org/a",                              # refanged
        "http://203.0.113.9/x",
        "http://evil-host.example.com/Payload.exe",
        "https://secure-bank.example.net/verify",                      # duplicate kept here; merge() removes it
    ]                                                                  # javascript: and junk dropped
    r = out[0]
    assert r["type"] == "url" and r["source"] == "openphish" and r["threat_type"] == "phishing"
    assert r["tags"] == ["phishing"] and r["confidence"] == 70
    assert r["first_seen"] is None and r["last_seen"] == T


def test_tags_not_shared_between_records():
    out = parse(RAW, T, **KW)
    out[0]["tags"].append("mutated")
    assert out[1]["tags"] == ["phishing"]


def test_overlap_with_urlhaus_and_dedup():
    from src.parsers.urlhaus import parse as uh_parse
    recs = parse(RAW, T, **KW) + uh_parse(Path("tests/sample_urlhaus.json").read_text(), T)
    merged = {r["indicator"]: r for r in merge(recs)}
    assert sum(1 for r in recs if r["indicator"] == "https://secure-bank.example.net/verify") == 2
    assert len([r for r in merge(recs) if r["indicator"] == "https://secure-bank.example.net/verify"]) == 1
    m = merged["http://evil-host.example.com/Payload.exe"]
    assert m["sources"] == ["openphish", "urlhaus"]
    assert m["confidence"] == 90   # best 80 (URLhaus online) + 10 for the extra feed
