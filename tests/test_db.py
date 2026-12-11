import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import src.main as m
from src.db import Store
from src.models import MERGED_FIELDS, make_indicator
from tests.test_cache import IP_PARAMS, config, fake, run

T0 = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
D = timedelta(days=1)


def iso(dt):
    return dt.isoformat()


def rec(ind="1.1.1.1", source="a", fetched=T0, first=None, last=None, conf=50, tags=(), t="ip", fam=None):
    return make_indicator(indicator=ind, type=t, source=source, threat_type="x", malware_family=fam,
                          first_seen=first, last_seen=last, confidence=conf, tags=list(tags),
                          fetched_at=iso(fetched))


def test_accumulates_across_runs():
    with tempfile.TemporaryDirectory() as tmp, Store(Path(tmp) / "t.db") as s:
        s.record_run([rec(first="2025-12-01T00:00:00+00:00", last="2025-12-05T00:00:00+00:00")])
        s.record_run([rec(last="2025-12-20T00:00:00+00:00", fetched=T0 + 2 * D, conf=70, tags=["online"])])
        r = s.export_active(T0 + 2 * D)[0]
        assert r["first_seen"] == "2025-12-01T00:00:00+00:00"        # earliest kept
        assert r["last_seen"] == "2025-12-20T00:00:00+00:00"         # latest kept
        assert r["confidence"] == 70 and r["tags"] == ["online"]     # newest observation wins
        assert s.conn.execute("SELECT times_seen, first_observed, last_observed FROM sightings").fetchone() \
            == (2, iso(T0), iso(T0 + 2 * D))


def test_same_observation_twice_is_idempotent():
    with tempfile.TemporaryDirectory() as tmp, Store(Path(tmp) / "t.db") as s:
        assert s.record_run([rec()]) == {"new": 1, "updated": 0, "unchanged": 0}
        assert s.record_run([rec()]) == {"new": 0, "updated": 0, "unchanged": 1}   # e.g. a cached copy re-read
        assert s.conn.execute("SELECT times_seen FROM sightings").fetchone() == (1,)


def test_missing_feed_dates_fall_back_to_observation_time():
    with tempfile.TemporaryDirectory() as tmp, Store(Path(tmp) / "t.db") as s:
        s.record_run([rec()])
        s.record_run([rec(fetched=T0 + 3 * D)])
        r = s.export_active(T0 + 3 * D)[0]
        assert r["first_seen"] == iso(T0) and r["last_seen"] == iso(T0 + 3 * D)


def test_older_observation_does_not_overwrite_newer():
    with tempfile.TemporaryDirectory() as tmp, Store(Path(tmp) / "t.db") as s:
        s.record_run([rec(fetched=T0 + 2 * D, conf=90, tags=["new"])])
        s.record_run([rec(fetched=T0, conf=10, tags=["old"])])
        r = s.export_active(T0 + 2 * D)[0]
        assert r["confidence"] == 90 and r["tags"] == ["new"]
        assert s.conn.execute("SELECT times_seen, first_observed FROM sightings").fetchone() == (1, iso(T0))


def test_per_source_expiry_and_prune():
    with tempfile.TemporaryDirectory() as tmp, Store(Path(tmp) / "t.db") as s:
        s.record_run([rec("1.1.1.1", source="short"), rec("2.2.2.2", source="long")], {"short": 3, "long": 30})
        ids = lambda days: {r["indicator"] for r in s.export_active(T0 + days * D)}
        assert ids(2) == {"1.1.1.1", "2.2.2.2"} and ids(5) == {"2.2.2.2"}
        assert s.count() == 2                                        # expired rows stay as history
        assert s.prune(40, T0 + 5 * D) == 0
        assert s.prune(4, T0 + 5 * D) == 2 and s.count() == 0


def test_duplicates_inside_one_run_are_one_observation():
    with tempfile.TemporaryDirectory() as tmp, Store(Path(tmp) / "t.db") as s:
        stats = s.record_run([rec(tags=["ssh"]), rec(tags=["mail"]), rec(tags=["ssh", "apache"])])
        assert stats["new"] == 1
        r = s.export_active(T0)[0]
        assert r["tags"] == ["apache", "mail", "ssh"] and s.conn.execute("SELECT times_seen FROM sightings").fetchone() == (1,)


def test_multi_source_export_reuses_merge():
    with tempfile.TemporaryDirectory() as tmp, Store(Path(tmp) / "t.db") as s:
        s.record_run([rec(source="a", conf=60), rec(source="b", conf=40)])
        out = s.export_active(T0)
        assert len(out) == 1 and list(out[0]) == MERGED_FIELDS
        assert out[0]["sources"] == ["a", "b"] and out[0]["confidence"] == 70   # 60 + 10


def test_end_to_end_persistence_and_expiry():
    feed = {"name": "ipfeed", "url": "https://x/ip.txt", "parser": "ip_list", "params": IP_PARAMS,
            "min_interval_hours": 0, "expire_after_days": 7}
    with tempfile.TemporaryDirectory() as tmp:
        cfg, calls = config(tmp, feed), []

        def go(payload, now):
            with mock.patch("src.main.fetch", side_effect=fake({"https://x/ip.txt": payload}, calls)):
                return run(tmp, cfg, now)

        go("1.1.1.1\n8.8.8.8\n", T0)
        by = {x["indicator"]: x for x in go("8.8.8.8\n9.9.9.9\n", T0 + 2 * D)}
        assert set(by) == {"1.1.1.1", "8.8.8.8", "9.9.9.9"}          # 1.1.1.1 is no longer listed but remembered
        assert by["1.1.1.1"]["last_seen"] == iso(T0)
        assert by["8.8.8.8"]["first_seen"] == iso(T0) and by["8.8.8.8"]["last_seen"] == iso(T0 + 2 * D)
        assert by["9.9.9.9"]["first_seen"] == iso(T0 + 2 * D)
        assert {x["indicator"] for x in go("9.9.9.9\n", T0 + 10 * D)} == {"9.9.9.9"}   # others expired (7 days)
        with Store(Path(tmp) / "data" / "threat_intel.db") as s:
            assert s.count() == 3                                    # history kept


def test_weights_scale_confidence_at_export_only():
    with tempfile.TemporaryDirectory() as tmp, Store(Path(tmp) / "t.db") as s:
        s.record_run([rec(source="a", conf=80), rec(source="b", conf=60)])
        assert s.export_active(T0)[0]["confidence"] == 90                          # 80 + 10, no weights
        assert s.export_active(T0, {"a": 0.5})[0]["confidence"] == 70              # a -> 40, best is b's 60, +10
        assert s.export_active(T0, {"a": 0.5, "b": 0.5})[0]["confidence"] == 50    # 40 + 10
        assert s.export_active(T0, {"a": 2})[0]["confidence"] == 100               # clamped to 100
        assert s.export_active(T0, {"a": 0, "b": 0})[0]["confidence"] == 10        # both 0, +10 for 2 sources
        assert s.conn.execute("SELECT confidence FROM sightings WHERE source='a'").fetchone() == (80,)  # raw score kept


def test_v1_database_loses_stored_derived_rows_on_upgrade():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "old.db"
        with Store(path) as s:
            s.record_run([rec("1.1.1.1", tags=["derived:url-host"]), rec("2.2.2.2", tags=["x"])])
            s.conn.execute("PRAGMA user_version = 1")               # pretend the old version wrote it
        with Store(path) as s:
            assert [r[0] for r in s.conn.execute("SELECT indicator FROM sightings")] == ["2.2.2.2"]
            assert s.conn.execute("PRAGMA user_version").fetchone() == (2,)


def test_export_derives_host_indicators_from_active_urls_only():
    from src.correlate import derive_host_indicators
    with tempfile.TemporaryDirectory() as tmp, Store(Path(tmp) / "t.db") as s:
        s.record_run([rec("http://evil.example.com/a", source="u", t="url", conf=80)], {"u": 3})
        got = {(r["type"], r["indicator"]): r for r in s.export_active(T0, {"u": 0.5}, derive_host_indicators)}
        assert set(got) == {("url", "http://evil.example.com/a"), ("domain", "evil.example.com")}
        assert got[("url", "http://evil.example.com/a")]["confidence"] == 40       # 80 x weight
        assert got[("domain", "evil.example.com")]["confidence"] == 20             # 80 x factor 0.5 x weight 0.5
        assert s.export_active(T0 + 5 * D, derive=derive_host_indicators) == []    # URL expired -> its host is gone too


def test_export_passes_independence_groups_through():
    with tempfile.TemporaryDirectory() as tmp, Store(Path(tmp) / "t.db") as s:
        s.record_run([rec(source="a", conf=60), rec(source="b", conf=40)])
        assert s.export_active(T0)[0]["confidence"] == 70
        assert s.export_active(T0, independence_groups=[["a", "b"]])[0]["confidence"] == 60


def test_expiry_is_per_feed_even_when_feeds_share_a_source():
    with tempfile.TemporaryDirectory() as tmp, Store(Path(tmp) / "t.db") as s:
        def with_ttl(r, days):
            r["expire_days"] = days
            return r
        s.record_run([with_ttl(rec("1.1.1.1", source="shared"), 3),                       # only on the short-lived list
                      with_ttl(rec("2.2.2.2", source="shared"), 3),
                      with_ttl(rec("2.2.2.2", source="shared"), 30),                      # also on the long-lived list
                      rec("3.3.3.3", source="shared")], default_expire_days=7)            # no feed value: default
        ids = lambda days: {r["indicator"] for r in s.export_active(T0 + days * D)}
        assert ids(2) == {"1.1.1.1", "2.2.2.2", "3.3.3.3"}
        assert ids(5) == {"2.2.2.2", "3.3.3.3"}                                           # 1.1.1.1 expired after 3 days
        assert ids(10) == {"2.2.2.2"}                                                     # 3.3.3.3 expired after 7 days
