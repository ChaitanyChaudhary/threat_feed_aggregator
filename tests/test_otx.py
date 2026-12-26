import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import yaml

import src.main as m
from src.parsers.otx import _parse_dt, parse

T = "2026-12-11T00:00:00+00:00"
RAW = Path("tests/sample_otx.json").read_text()


def test_parse_filters_cleans_and_maps_fields():
    out = parse(RAW, T)
    got = [(r["type"], r["indicator"]) for r in out]
    assert got == [("ip", "45.33.32.156"), ("domain", "evil.example.com"), ("domain", "host.evil.example.org"),
                   ("url", "http://bad.example.net/Payload.exe"),
                   ("hash", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
                   ("hash", "d41d8cd98f00b204e9800998ecf8427e"), ("cve", "CVE-2024-0001"), ("ip", "9.9.9.10"),
                   ("ip", "45.33.32.156"), ("ip", "2606:4700:4700::1111")]
    # dropped: private IP, PEHASH, email, malformed CVE, inactive, two expired (ISO and '01/01/20'), the TLP-red pulse
    ip = out[0]
    assert ip["source"] == "otx" and ip["threat_type"] == "command_and_control" and ip["malware_family"] == "Emotet"
    assert ip["confidence"] == 50                                         # 40 + 10: a named family / actor
    assert ip["first_seen"] == "2026-12-01T00:00:00+00:00" and ip["last_seen"] == "2026-12-10T10:00:00+00:00"
    assert ip["tags"] == ["botnet", "c2", "x", "adversary:APT-X", "pulse:p1"]   # first 3 pulse tags
    assert out[1]["threat_type"] == "otx_pulse"
    assert out[5]["tags"][-1] == "md5" and out[4]["tags"][-1] == "sha256"
    plain = out[8]                                                        # same IP from the plain pulse
    assert plain["confidence"] == 40 and plain["malware_family"] is None and plain["first_seen"] is None


def test_summary_is_logged_and_truncation_warned():
    with unittest.TestCase().assertLogs("src.parsers.otx", "INFO") as cm:
        parse(RAW, T)
    text = "\n".join(cm.output)
    assert "10 indicators from 3 pulses" in text and "'tlp': 1" in text and "'inactive': 1" in text
    assert "'expired': 2" in text and "'invalid': 2" in text and "'email': 1" in text and "'FileHash-PEHASH': 1" in text
    assert "192.168.1.5" in text and "CVE-BAD" in text                                           # the invalid value is shown
    assert "WARNING" in text and "more indicators" in text                 # p3 says it is truncated


def test_empty_result_explains_subscriptions_and_dict_families_work():
    with unittest.TestCase().assertLogs("src.parsers.otx", "INFO") as cm:
        assert parse('{"results": []}', T) == []
    assert "subscribed" in "\n".join(cm.output)
    raw = '{"results": [{"id": "x", "malware_families": [{"id": "1", "display_name": "Dridex"}], "indicators": ' \
          '[{"indicator": "8.8.8.8", "type": "IPv4"}]}]}'
    assert parse(raw, T)[0]["malware_family"] == "Dridex"


def test_tolerant_dates():
    assert _parse_dt("2023-08-13T05:05:15.000Z").year == 2023
    assert _parse_dt("01/02/20") == datetime(2020, 1, 2, tzinfo=timezone.utc)
    assert _parse_dt("2099-01-01").tzinfo is not None
    assert _parse_dt("garbage") is None and _parse_dt(None) is None and _parse_dt("") is None


def test_pipeline_builds_the_request_and_uses_the_weight():
    T0 = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
    feed = {"name": "otx", "url": "https://otx.example/api/v1/pulses/subscribed", "parser": "otx",
            "auth_env": "OTX_TEST_KEY", "auth_header": "X-OTX-API-KEY", "query": {"limit": 50}, "since_days": 7,
            "paginate": {"max_pages": 3}, "min_interval_hours": 0, "expire_after_days": 14, "params": {"source": "otx"}}
    calls = []

    def fake_paginated(url, **kw):
        calls.append((url, kw))
        return RAW

    with tempfile.TemporaryDirectory() as tmp, mock.patch("src.main.fetch_paginated", side_effect=fake_paginated), \
            mock.patch.dict(os.environ, {"OTX_TEST_KEY": "secret"}):
        path = Path(tmp) / "feeds.yaml"
        path.write_text(yaml.safe_dump({"defaults": {}, "source_weights": {"otx": 0.5}, "feeds": [feed]}))
        out = m.run(config_path=str(path), data_dir=f"{tmp}/data", now=T0 - timedelta(0))
        url, kw = calls[0]
        assert url == feed["url"] and kw["headers"] == {"X-OTX-API-KEY": "secret"} and kw["max_pages"] == 3
        assert kw["params"] == {"limit": 50, "modified_since": "2025-12-25T12:00:00+00:00"}   # now - 7 days
        ip = next(r for r in out if r["indicator"] == "45.33.32.156")
        assert ip["sources"] == ["otx"] and ip["confidence"] == 25                              # max(50, 40) x 0.5
    with tempfile.TemporaryDirectory() as tmp, mock.patch("src.main.fetch_paginated", side_effect=fake_paginated), \
            mock.patch.dict(os.environ, {}, clear=False):
        os.environ.pop("OTX_TEST_KEY", None)
        path = Path(tmp) / "feeds.yaml"
        path.write_text(yaml.safe_dump({"defaults": {}, "feeds": [feed]}))
        n = len(calls)
        assert m.run(config_path=str(path), data_dir=f"{tmp}/data", now=T0) == [] and len(calls) == n   # no key: skipped, no request
