import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import yaml

import src.main as m
from src.cache import FeedCache

T0 = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
IP_PARAMS = {"source": "s", "threat_type": "x", "tags": [], "confidence": 50}
IPFEED = {"name": "ipfeed", "url": "https://x/ip.txt", "parser": "ip_list", "params": IP_PARAMS,
          "min_interval_hours": 12}
FEODO = {"name": "feodo", "url": "https://x/feodo.json", "parser": "feodo", "min_interval_hours": 1}
FEODO_SAMPLE = Path("tests/sample_feodo.json").read_text()


def config(tmp, *feeds, defaults=None):
    path = Path(tmp) / "feeds.yaml"
    path.write_text(yaml.safe_dump({"defaults": defaults or {"max_stale_hours": 72}, "feeds": list(feeds)}))
    return str(path)


def run(tmp, cfg, now, **kw):
    return m.run(config_path=cfg, data_dir=str(Path(tmp) / "data"), now=now, **kw)


def fake(payloads, calls):
    def _f(url, **kw):
        calls.append(url)
        v = payloads[url]
        if isinstance(v, Exception):
            raise v
        return v
    return _f


def test_cache_hit_expiry_and_force():
    with tempfile.TemporaryDirectory() as tmp:
        calls = []
        cfg = config(tmp, IPFEED)
        with mock.patch("src.main.fetch", side_effect=fake({"https://x/ip.txt": "45.33.32.156\n8.8.4.4\n"}, calls)):
            r1 = run(tmp, cfg, T0)
            assert len(calls) == 1 and {r["fetched_at"] for r in r1} == {T0.isoformat()}
            r2 = run(tmp, cfg, T0 + timedelta(minutes=30))           # inside 12h -> no network
            assert len(calls) == 1
            assert {r["indicator"] for r in r2} == {r["indicator"] for r in r1}
            assert {r["fetched_at"] for r in r2} == {T0.isoformat()}  # cached data keeps its ORIGINAL time
            t3 = T0 + timedelta(hours=13)
            r3 = run(tmp, cfg, t3)                                    # past 12h -> refetch
            assert len(calls) == 2 and {r["fetched_at"] for r in r3} == {t3.isoformat()}
            run(tmp, cfg, t3 + timedelta(minutes=1), force=True)      # --force bypasses the cache
            assert len(calls) == 3


def test_stale_fallback_when_fetch_fails_then_gives_up():
    with tempfile.TemporaryDirectory() as tmp:
        calls = []
        cfg = config(tmp, IPFEED)
        with mock.patch("src.main.fetch", side_effect=fake({"https://x/ip.txt": "45.33.32.156\n"}, calls)):
            run(tmp, cfg, T0)
        with mock.patch("src.main.fetch", side_effect=fake({"https://x/ip.txt": OSError("boom")}, calls)):
            r = run(tmp, cfg, T0 + timedelta(hours=13))               # fetch fails, copy is 13h old
            assert [x["indicator"] for x in r] == ["45.33.32.156"]
            assert r[0]["fetched_at"] == T0.isoformat()               # honest about its age
            with unittest.TestCase().assertLogs("aggregator", "WARNING") as cm:
                r = run(tmp, cfg, T0 + timedelta(hours=100))
            assert any("no usable data" in line for line in cm.output)  # copy older than max_stale (72h): feed skipped...
            assert [x["indicator"] for x in r] == ["45.33.32.156"]      # ...but the database still remembers it


def test_unparseable_response_does_not_poison_cache():
    with tempfile.TemporaryDirectory() as tmp:
        calls = []
        cfg = config(tmp, FEODO)
        url = "https://x/feodo.json"
        with mock.patch("src.main.fetch", side_effect=fake({url: FEODO_SAMPLE}, calls)):
            good = run(tmp, cfg, T0)
        raw_dir = Path(tmp) / "data" / "raw"
        with mock.patch("src.main.fetch", side_effect=fake({url: "<html>maintenance</html>"}, calls)):
            r = run(tmp, cfg, T0 + timedelta(hours=2))                # interval 1h -> refetch -> junk
        assert (raw_dir / "feodo.failed.txt").read_text() == "<html>maintenance</html>"
        assert (raw_dir / "feodo.txt").read_text() == FEODO_SAMPLE    # good copy untouched
        assert {x["indicator"] for x in r} == {x["indicator"] for x in good}  # served from stale cache


def test_missing_key_skips_feed_without_calling_network():
    with tempfile.TemporaryDirectory() as tmp:
        calls = []
        feed = {**FEODO, "auth_env": "NO_SUCH_KEY_XYZ"}
        os.environ.pop("NO_SUCH_KEY_XYZ", None)
        with mock.patch("src.main.fetch", side_effect=fake({}, calls)):
            assert run(tmp, config(tmp, feed), T0) == [] and calls == []


def test_cache_robust_to_bad_state():
    with tempfile.TemporaryDirectory() as tmp:
        c = FeedCache(tmp)
        c.write("a", "data", T0.isoformat())
        assert c.age_hours("a", T0 + timedelta(hours=3)) == 3
        assert c.age_hours("a", T0 - timedelta(hours=1)) is None      # timestamp in the future -> untrusted
        assert c.age_hours("missing", T0) is None
        (Path(tmp) / "raw" / "_fetch_state.json").write_text("{not json")
        assert FeedCache(tmp).age_hours("a", T0) is None              # corrupt state -> just refetch
