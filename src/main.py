import argparse
import logging
import os
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml
from dotenv import load_dotenv

from src.cache import FeedCache
from src.correlate import derive_host_indicators
from src.db import Store
from src.fetch import fetch, fetch_paginated
from src.parsers import PARSERS
from src.ranges import annotate_ranges
from src.storage import save_csv, save_json

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("aggregator")

DEFAULT_MIN_INTERVAL_HOURS = 1   # never refetch a feed sooner than this unless the feed says otherwise
DEFAULT_MAX_STALE_HOURS = 72     # how old a cached copy may be when a fetch fails
DEFAULT_EXPIRE_AFTER_DAYS = 30   # an indicator stays active this long after a feed last listed it


def _clean_weights(raw) -> dict[str, float]:
    """Keep only sensible {source: number >= 0} entries; warn about the rest."""
    weights = {}
    for source, w in (raw or {}).items():
        if isinstance(w, (int, float)) and not isinstance(w, bool) and w >= 0:
            weights[str(source)] = float(w)
        else:
            log.warning("source_weights: ignoring %r: %r (must be a number >= 0)", source, w)
    return weights


def _clean_groups(raw) -> list[list[str]]:
    """Keep only groups that are a list of at least two source names; warn about the rest."""
    groups = []
    for g in raw or []:
        if isinstance(g, list) and len(g) >= 2 and all(isinstance(x, str) for x in g):
            groups.append(list(g))
        else:
            log.warning("independence_groups: ignoring %r (need a list of 2+ source names)", g)
    return groups


def _download(feed: dict, now: datetime) -> str:
    headers = {}
    if feed.get("auth_env"):
        key = os.getenv(feed["auth_env"])
        if not key:
            raise RuntimeError(f"{feed['auth_env']} not set in .env")
        headers[feed.get("auth_header", "Auth-Key")] = key   # OTX uses X-OTX-API-KEY
    if feed.get("paginate") is not None:                      # paged JSON API (OTX)
        params = dict(feed.get("query") or {})
        if feed.get("since_days"):
            params["modified_since"] = (now - timedelta(days=feed["since_days"])).isoformat(timespec="seconds")
        return fetch_paginated(
            feed["url"], headers=headers, params=params,
            max_pages=(feed["paginate"] or {}).get("max_pages", 10),
        )
    return fetch(
        feed["url"],
        headers=headers,
        json_body=feed.get("body"),   # JSON POST (ThreatFox)
        form_body=feed.get("form"),   # form-encoded POST (MalwareBazaar)
    )


def _load_feed(feed, cache, now, force, interval, max_stale):
    """Return (records, how) with how in {"fetched", "cached", "stale"} or None.

    Records always carry the time their DATA was fetched, not now: a cached copy
    must not pretend to be fresh.
    """
    name, parser, params = feed["name"], PARSERS[feed["parser"]], feed.get("params", {})
    age = cache.age_hours(name, now)

    def from_cache(how):
        return parser(cache.read(name), cache.fetched_at(name), **params), how

    # 1) cache is fresh enough -> don't touch the network
    if not force and age is not None and age < interval:
        try:
            records, how = from_cache("cached")
            log.info("%s: cached (%.1fh old, refetch after %sh)", name, age, interval)
            return records, how
        except Exception:
            log.exception("%s: cached copy unreadable, refetching", name)

    # 2) fetch + parse; only a copy that parses is allowed into the cache
    raw = None
    try:
        raw = _download(feed, now)
        stamp = now.isoformat()
        records = parser(raw, stamp, **params)
    except Exception as e:
        if raw is not None:
            cache.save_failed(name, raw)  # keep the bad payload for debugging
        log.warning("%s: fetch/parse failed: %s", name, e)
    else:
        cache.write(name, raw, stamp)
        return records, "fetched"

    # 3) fall back to an older copy rather than losing the feed
    if age is not None and age <= max_stale:
        try:
            records, how = from_cache("stale")
            log.warning("%s: using stale cache (%.1fh old)", name, age)
            return records, how
        except Exception:
            log.exception("%s: stale cache unreadable", name)
    log.warning("%s: no usable data, skipping", name)
    return None


def run(force=False, config_path="config/feeds.yaml", data_dir="data", now=None, prune_days=None) -> list[dict]:
    load_dotenv()
    now = now or datetime.now(timezone.utc)
    cfg = yaml.safe_load(Path(config_path).read_text())
    defaults = cfg.get("defaults") or {}
    default_interval = defaults.get("min_interval_hours", DEFAULT_MIN_INTERVAL_HOURS)
    max_stale = defaults.get("max_stale_hours", DEFAULT_MAX_STALE_HOURS)
    default_expire = defaults.get("expire_after_days", DEFAULT_EXPIRE_AFTER_DAYS)
    weights = _clean_weights(cfg.get("source_weights"))
    groups = _clean_groups(cfg.get("independence_groups"))
    corr = cfg.get("correlation") or {}
    cache = FeedCache(data_dir)

    all_records: list[dict] = []
    stats = Counter()
    for feed in cfg["feeds"]:
        if not feed.get("enabled", True):
            continue
        interval = feed.get("min_interval_hours", default_interval)
        result = _load_feed(feed, cache, now, force, interval, max_stale)
        if result is None:
            stats["skipped"] += 1
            continue
        records, how = result
        stats[how] += 1
        log.info("%s: %d indicators (%s)", feed["name"], len(records), how)
        all_records.extend(records)
        ttl = feed.get("expire_after_days", default_expire)
        for r in records:
            r["expire_days"] = ttl  # per feed; db.py keeps the longest among the feeds that listed an indicator

    # Cross-type correlation (URL hosts -> domain / IP indicators) is computed when the output is
    # built, from the ACTIVE stored URLs, so rule changes apply at once and nothing derived is stored.
    derive, derived_counts = None, []
    if corr.get("url_hosts", True):
        def derive(records):
            out = derive_host_indicators(
                records,
                confidence_factor=corr.get("confidence_factor", 0.5),
                extra_ignore_domains=corr.get("extra_ignore_domains") or [],
                extra_tenant_platforms=corr.get("extra_tenant_platforms") or [],
            )
            derived_counts.append(len(out))
            return out

    # Persist this run, then build the output from the database (so earlier runs count too)
    t0 = time.perf_counter()
    with Store(Path(data_dir) / "threat_intel.db") as store:
        db = store.record_run(all_records, None, default_expire)
        t_write = time.perf_counter() - t0
        if prune_days is not None:
            log.info("db: pruned %d sightings not seen for %s days", store.prune(prune_days, now), prune_days)
        t1 = time.perf_counter()
        merged = store.export_active(now, weights, derive, groups)
        t_export = time.perf_counter() - t1
        total = store.count()
    if derived_counts:
        log.info("correlation: %d host indicators derived from active URL indicators", derived_counts[-1])

    t2 = time.perf_counter()
    in_range = annotate_ranges(merged)  # tag IPs inside listed network ranges
    multi = sum(1 for r in merged if r["source_count"] > 1)
    save_json(merged, f"{data_dir}/output/indicators.json")
    save_csv(merged, f"{data_dir}/output/indicators.csv")
    log.info("timing: database write %.1fs, export + correlation %.1fs, ranges + files %.1fs",
             t_write, t_export, time.perf_counter() - t2)
    log.info("feeds: %d fetched, %d cached, %d stale, %d skipped",
             stats["fetched"], stats["cached"], stats["stale"], stats["skipped"])
    log.info("db: %d new, %d updated, %d unchanged sightings (%d stored in total)",
             db["new"], db["updated"], db["unchanged"], total)
    log.info("%d raw this run -> %d active indicators (%d seen in 2+ feeds, %d IPs inside listed ranges)",
             len(all_records), len(merged), multi, in_range)
    return merged


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Threat feed aggregator")
    ap.add_argument("--force", action="store_true", help="ignore the cache and fetch every feed now")
    ap.add_argument("--prune-days", type=float, metavar="N",
                    help="delete database history not observed for more than N days")
    args = ap.parse_args()
    run(force=args.force, prune_days=args.prune_days)
