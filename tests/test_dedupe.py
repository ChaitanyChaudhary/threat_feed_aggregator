from src.dedupe import merge
from src.models import make_indicator


def rec(ind, source, conf, first, last=None, family=None, tags=(), t="ip"):
    return make_indicator(indicator=ind, type=t, source=source, threat_type="botnet_c2",
                          malware_family=family, first_seen=first, last_seen=last,
                          confidence=conf, tags=list(tags), fetched_at="2026-01-01T00:00:00+00:00")


def test_merge_across_sources():
    recs = [
        rec("45.33.32.156", "feodotracker", 80, "2024-05-01T00:00:00+00:00", "2024-05-20T00:00:00+00:00", "Emotet", ["Emotet", "US"]),
        rec("45.33.32.156", "threatfox",    60, "2024-04-15T00:00:00+00:00", "2024-05-25T00:00:00+00:00", "Emotet", ["emotet"]),
        rec("8.8.4.4", "feodotracker", 50, "2024-04-02T00:00:00+00:00"),
    ]
    out = {r["indicator"]: r for r in merge(recs)}
    assert len(out) == 2
    m = out["45.33.32.156"]
    assert m["sources"] == ["feodotracker", "threatfox"] and m["source_count"] == 2
    assert m["first_seen"].startswith("2024-04-15")   # earliest
    assert m["last_seen"].startswith("2024-05-25")    # latest
    assert m["confidence"] == 90                      # best 80 + 10 bonus
    assert m["malware_family"] == "Emotet"
    assert set(m["tags"]) == {"Emotet", "US", "emotet"}
    assert out["8.8.4.4"]["confidence"] == 50


def test_same_feed_duplicates_dont_add_bonus():
    recs = [rec("1.1.1.1", "feodotracker", 80, None), rec("1.1.1.1", "feodotracker", 80, None)]
    m = merge(recs)
    assert len(m) == 1 and m[0]["source_count"] == 1 and m[0]["confidence"] == 80


def test_type_is_part_of_key():
    recs = [rec("evil.com", "a", 50, None, t="domain"), rec("evil.com", "b", 50, None, t="url")]
    assert len(merge(recs)) == 2


def test_ties_are_broken_by_sources_then_recency_then_name():
    from src.dedupe import sort_records
    def row(ind, conf, n, last):
        return {"indicator": ind, "type": "ip", "confidence": conf, "source_count": n, "last_seen": last}
    rows = [row("b", 100, 1, "2026-01-02T00:00:00+00:00"), row("a", 100, 1, "2026-01-02T00:00:00+00:00"),
            row("c", 100, 1, "2026-01-03T00:00:00+00:00"), row("d", 100, 2, "2026-01-01T00:00:00+00:00"),
            row("e", 90, 5, "2026-01-09T00:00:00+00:00"), row("f", 100, 1, None)]
    sort_records(rows)
    assert [r["indicator"] for r in rows] == ["d", "c", "a", "b", "f", "e"]


def test_independence_groups_count_as_one_source_for_the_bonus():
    from src.dedupe import merge
    recs = [make_indicator(indicator="1.1.1.1", type="ip", source=s, confidence=c, fetched_at="x")
            for s, c in [("a", 60), ("b", 40), ("c", 30)]]
    plain = merge(recs)[0]
    assert plain["confidence"] == 80 and plain["source_count"] == 3          # 60 + 2 x 10
    grouped = merge(recs, [["a", "b"]])[0]
    assert grouped["confidence"] == 70                                       # a+b count once: 60 + 1 x 10
    assert grouped["source_count"] == 3 and grouped["sources"] == ["a", "b", "c"]   # still listed in full
    assert merge(recs[:2], [["a", "b"]])[0]["confidence"] == 60              # only grouped sources: no bonus at all
    assert merge(recs, [["a", "b", "c"]])[0]["confidence"] == 60
    assert merge(recs, [["x", "y"]])[0]["confidence"] == 80                  # unrelated group changes nothing
