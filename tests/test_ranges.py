from pathlib import Path
from src.dedupe import merge
from src.models import make_indicator
from src.parsers.feodo import parse as feodo_parse
from src.parsers.spamhaus_drop import parse as drop_parse
from src.ranges import RangeIndex, annotate_ranges

T = "2026-01-01T00:00:00+00:00"


def cidr(c, source="spamhaus_drop"):
    return make_indicator(indicator=c, type="cidr", source=source, confidence=90, fetched_at=T)


def ip(i, source="feodotracker", conf=80):
    return make_indicator(indicator=i, type="ip", source=source, confidence=conf, fetched_at=T)


def test_lookup_exact_and_overlapping():
    idx = RangeIndex(merge([cidr("45.33.32.0/24"), cidr("45.33.0.0/16"), cidr("2606:4700:4700::/48")]))
    assert [c for c, _ in idx.lookup("45.33.32.156")] == ["45.33.0.0/16", "45.33.32.0/24"]  # both match
    assert idx.lookup("45.33.33.1") == [("45.33.0.0/16", ["spamhaus_drop"])]
    assert idx.lookup("45.34.0.1") == []
    assert idx.lookup("2606:4700:4700::1111") != [] and idx.lookup("2606:4700:4701::1") == []
    assert idx.lookup("8.8.8.8") == []                                 # no cross-version confusion


def test_annotate_with_real_parsers():
    recs = (feodo_parse(Path("tests/sample_feodo.json").read_text(), T)
            + drop_parse(Path("tests/sample_drop_v4.json").read_text(), T))
    merged = merge(recs)
    assert annotate_ranges(merged) == 2                                # 45.33.32.156 and 8.8.4.4
    by = {r["indicator"]: r for r in merged}
    a = by["45.33.32.156"]
    assert "in-range:45.33.32.0/24" in a["tags"]
    assert a["sources"] == ["feodotracker"] and a["source_count"] == 1  # DROP never listed this IP
    assert a["confidence"] == 85                                        # 80 + RANGE_BONUS 5
    assert by["8.8.4.4"]["confidence"] == 55                            # 50 + 5
    scores = [r["confidence"] for r in merged]
    assert scores == sorted(scores, reverse=True)                       # re-sorted after bonus


def test_no_bonus_if_range_source_already_listed_the_ip():
    merged = merge([cidr("1.2.3.0/24"), ip("1.2.3.4", source="spamhaus_drop", conf=60)])
    annotate_ranges(merged)
    r = next(x for x in merged if x["type"] == "ip")
    assert "in-range:1.2.3.0/24" in r["tags"] and r["confidence"] == 60  # tag yes, bonus no


def test_bonus_capped_and_no_ranges_is_noop():
    merged = merge([cidr("1.2.3.0/24"), ip("1.2.3.4", conf=98)])
    annotate_ranges(merged)
    assert next(x for x in merged if x["type"] == "ip")["confidence"] == 100
    only_ips = merge([ip("1.2.3.4")])
    assert annotate_ranges(only_ips) == 0 and only_ips[0]["confidence"] == 80
