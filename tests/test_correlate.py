import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import yaml

import src.main as m
from src.correlate import derive_host_indicators
from src.dedupe import merge
from src.models import make_indicator
from tests.test_cache import fake

T = "2026-01-01T00:00:00+00:00"
T0 = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


def rec(ind, source="urlhaus", conf=80, first=None, last=None, fam=None, t="url", tt="malware_download"):
    return make_indicator(indicator=ind, type=t, source=source, threat_type=tt, malware_family=fam,
                          first_seen=first, last_seen=last, confidence=conf, tags=["x"], fetched_at=T)


def test_ip_and_domain_hosts_are_derived():
    out = {(r["type"], r["indicator"]): r for r in derive_host_indicators([
        rec("http://45.33.32.156:8080/a.exe", fam="Emotet"),
        rec("http://evil.example.com/x"),
        rec("https://[2606:4700:4700::1111]/y"),
    ])}
    assert set(out) == {("ip", "45.33.32.156"), ("domain", "evil.example.com"), ("ip", "2606:4700:4700::1111")}
    r = out[("ip", "45.33.32.156")]
    assert r["source"] == "urlhaus" and r["confidence"] == 40            # 80 x 0.5
    assert r["tags"] == ["derived:url-host"] and r["malware_family"] == "Emotet"
    assert r["threat_type"] == "malware_download"


def test_one_record_per_host_and_source():
    out = derive_host_indicators([
        rec("http://evil.example.com/a", conf=60, first="2026-01-02T00:00:00+00:00", last="2026-01-05T00:00:00+00:00"),
        rec("http://evil.example.com/b", conf=90, first="2026-01-01T00:00:00+00:00"),
        rec("http://evil.example.com/c", source="openphish", conf=70),
    ])
    assert len(out) == 2                                                  # one per (host, source)
    a = next(r for r in out if r["source"] == "urlhaus")
    assert a["confidence"] == 45                                          # best URL (90) x 0.5
    assert a["first_seen"] == "2026-01-01T00:00:00+00:00" and a["last_seen"] == "2026-01-05T00:00:00+00:00"


def test_skips_private_invalid_and_shared_hosting():
    recs = [rec("http://192.168.1.5/x"), rec("http://localhost/x"), rec("http://github.com/a"),
            rec("http://raw.githubusercontent.com/a"), rec("http://notgithub.com/a")]
    assert [r["indicator"] for r in derive_host_indicators(recs)] == ["notgithub.com"]   # suffix match is label-aware
    assert derive_host_indicators([rec("http://sub.mycdn.example/a")], extra_ignore_domains=["MyCDN.example"]) == []


def test_same_source_direct_listing_wins():
    urls = rec("http://evil.example.com/a", source="threatfox")
    same = rec("evil.example.com", source="threatfox", t="domain")
    other = rec("evil.example.com", source="other", t="domain")
    assert derive_host_indicators([urls, same]) == []                     # already listed directly by that feed
    assert len(derive_host_indicators([urls, other])) == 1                # a different feed doesn't suppress it


def test_confidence_factor_clamped_and_non_urls_ignored():
    u = rec("http://evil.example.com/a", conf=80)
    assert derive_host_indicators([u], confidence_factor=1.0)[0]["confidence"] == 80
    assert derive_host_indicators([u], confidence_factor=3)[0]["confidence"] == 100
    assert derive_host_indicators([u], confidence_factor=0)[0]["confidence"] == 0
    assert derive_host_indicators([rec("45.33.32.156", t="ip")]) == []


def test_url_host_corroborates_an_ip_feed():
    recs = [rec("45.33.32.156", source="feodotracker", conf=80, t="ip")] \
        + derive_host_indicators([rec("http://45.33.32.156/a.exe")])
    ip = merge(recs)[0]
    assert ip["sources"] == ["feodotracker", "urlhaus"] and ip["confidence"] == 90   # 80 + 10
    assert "derived:url-host" in ip["tags"]


def _write(tmp, **extra):
    ip = {"name": "ipfeed", "url": "https://x/ip.txt", "parser": "ip_list", "min_interval_hours": 0,
          "params": {"source": "ipsrc", "threat_type": "x", "tags": [], "confidence": 60}}
    url = {"name": "urlfeed", "url": "https://x/u.txt", "parser": "url_list", "min_interval_hours": 0,
           "params": {"source": "urlsrc", "threat_type": "phishing", "tags": [], "confidence": 80}}
    path = Path(tmp) / "feeds.yaml"
    path.write_text(yaml.safe_dump({"defaults": {}, "feeds": [ip, url], **extra}))
    return str(path)


PAYLOADS = {"https://x/ip.txt": "45.33.32.156\n",
            "https://x/u.txt": "http://45.33.32.156/a.exe\nhttp://Evil.Example.com/x\nhttps://github.com/user/repo/raw/x\n"}


def test_pipeline_correlation_and_weights():
    with tempfile.TemporaryDirectory() as tmp, \
         mock.patch("src.main.fetch", side_effect=fake(PAYLOADS, [])):
        out = m.run(config_path=_write(tmp, source_weights={"urlsrc": 0.5}), data_dir=f"{tmp}/data", now=T0)
        by = {(r["type"], r["indicator"]): r for r in out}
        assert set(by) == {("url", "http://45.33.32.156/a.exe"), ("url", "http://evil.example.com/x"),
                           ("url", "https://github.com/user/repo/raw/x"),    # URLs kept even on shared hosts
                           ("ip", "45.33.32.156"), ("domain", "evil.example.com")}   # but github.com is not derived
        assert by[("url", "http://evil.example.com/x")]["confidence"] == 40          # 80 x weight 0.5
        assert by[("domain", "evil.example.com")]["confidence"] == 20                # 80 x factor 0.5 x weight 0.5
        ip = by[("ip", "45.33.32.156")]
        assert ip["sources"] == ["ipsrc", "urlsrc"] and ip["confidence"] == 70      # best 60 + 10 for the 2nd feed


def test_pipeline_correlation_can_be_switched_off():
    with tempfile.TemporaryDirectory() as tmp, \
         mock.patch("src.main.fetch", side_effect=fake(PAYLOADS, [])):
        out = m.run(config_path=_write(tmp, correlation={"url_hosts": False}), data_dir=f"{tmp}/data", now=T0)
        assert {r["type"] for r in out} == {"url", "ip"} and len(out) == 4
        assert next(r for r in out if r["type"] == "ip")["sources"] == ["ipsrc"]


def test_clean_weights():
    assert m._clean_weights({"a": 0.5, "b": "x", "c": -1, "d": True, "e": 1, "f": 0}) == {"a": 0.5, "e": 1.0, "f": 0.0}
    assert m._clean_weights(None) == {}


def test_tenant_platforms_keep_tenant_hosts_but_skip_the_platform_itself():
    recs = [rec("http://evil-shop.weebly.com/a"), rec("http://weebly.com/a"), rec("http://www.weebly.com/a"),
            rec("https://bitmrr.gitbook.io/x"), rec("http://195.178.110.200.sslip.io/x")]
    assert sorted(r["indicator"] for r in derive_host_indicators(recs)) == \
        ["195.178.110.200.sslip.io", "bitmrr.gitbook.io", "evil-shop.weebly.com"]
    mine = [rec("http://a.mytenant.example/x"), rec("http://mytenant.example/x")]
    assert [r["indicator"] for r in derive_host_indicators(mine, extra_tenant_platforms=["MyTenant.example"])] \
        == ["a.mytenant.example"]


def test_utility_and_provider_domains_are_skipped():
    recs = [rec("http://httpbin.org/ip"), rec("http://eu.httpbin.org/ip"), rec("https://api.ipify.org/"),
            rec("http://ifconfig.me/ip"), rec("https://docs.google.com/x"), rec("https://s3.amazonaws.com/b/k")]
    assert derive_host_indicators(recs) == []


def test_rule_changes_apply_without_refetch_and_nothing_derived_is_stored():
    from src.db import Store
    with tempfile.TemporaryDirectory() as tmp, mock.patch("src.main.fetch", side_effect=fake(PAYLOADS, [])):
        data = f"{tmp}/data"
        on = m.run(config_path=_write(tmp), data_dir=data, now=T0)
        assert {"domain"} <= {r["type"] for r in on}
        with Store(Path(data) / "threat_intel.db") as s:
            assert s.count() == 4                                    # 3 URLs + 1 IP; the derived rows are not stored
        off = m.run(config_path=_write(tmp, correlation={"url_hosts": False}), data_dir=data, now=T0 + timedelta(hours=1))
        assert {r["type"] for r in off} == {"url", "ip"}             # derived rows vanish at once, none left behind
        assert next(r for r in off if r["type"] == "ip")["sources"] == ["ipsrc"]


def test_clean_groups():
    assert m._clean_groups([["a", "b"], ["x"], "ab", ["c", 3], ["d", "e", "f"]]) == [["a", "b"], ["d", "e", "f"]]
    assert m._clean_groups(None) == []


def test_feeds_sharing_a_source_keep_their_own_expiry():
    def feed(name, url, days):
        return {"name": name, "url": url, "parser": "ip_list", "min_interval_hours": 0, "expire_after_days": days,
                "params": {"source": "shared", "threat_type": "x", "tags": [], "confidence": 50}}
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "feeds.yaml"
        path.write_text(yaml.safe_dump({"defaults": {}, "feeds": [feed("short", "https://x/s.txt", 3),
                                                                   feed("long", "https://x/l.txt", 30)]}))
        def go(short, long, now):
            with mock.patch("src.main.fetch", side_effect=fake({"https://x/s.txt": short, "https://x/l.txt": long}, [])):
                return {r["indicator"] for r in m.run(config_path=str(path), data_dir=f"{tmp}/data", now=now)}
        assert go("1.1.1.1\n2.2.2.2\n", "2.2.2.2\n", T0) == {"1.1.1.1", "2.2.2.2"}
        # five days later neither feed lists them any more: the 3-day-only IP is gone, the 30-day one stays
        assert go("9.9.9.9\n", "9.9.9.9\n", T0 + timedelta(days=5)) == {"2.2.2.2", "9.9.9.9"}


def test_services_seen_in_real_data_are_skipped_and_more_tenants_are_kept():
    shared = [rec("https://1rpc.io/eth"), rec("https://rpc.mevblocker.io/"), rec("https://f005.backblazeb2.com/file/b/x"),
              rec("https://spoo.me/abc"), rec("https://goo.su/xyz")]
    assert derive_host_indicators(shared) == []
    tenants = [rec("https://colis.bolt.host/"), rec("https://acme.screenconnect.com/"), rec("https://bolt.host/")]
    assert sorted(r["indicator"] for r in derive_host_indicators(tenants)) == ["acme.screenconnect.com", "colis.bolt.host"]
