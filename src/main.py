import argparse
import logging
import os
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import yaml
from dotenv import load_dotenv

from src.cache import FeedCache
from src.dedupe import merge
from src.fetch import fetch
from src.parsers import PARSERS
from src.ranges import annotate_ranges
from src.storage import save_csv, save_json

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("aggregator")

DEFAULT_MIN_INTERVAL_HOURS = 1   # never refetch a feed sooner than this unless the feed says otherwise
DEFAULT_MAX_STALE_HOURS = 72     # how old a cached copy may be when a fetch fails

def _download(feed: dict) -> str:
    headers = {}
    if feed.get("auth_env"):
        key = os.getenv(feed["auth_env"])
        if not key:
            raise RuntimeError(f"{feed['auth_env']} not set in .env")
        headers["Auth-Key"] = key
    return fetch(
        feed["url"],
        headers=headers,
        json_body=feed.get("body"),   # JSON POST (ThreatFox)
        form_body=feed.get("form"),   # form-encoded POST (MalwareBazaar)
    )


def _load_feed(feed, cache, now, force, interval, max_stale):
    """Return (records, how) with how in {"fetched", "cached", "stale"} or None.

    Records always carry the time their DATA was fetched, not now: a cached copy
    must not pretend to be fresh (plain-list feeds use it as last_seen).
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
        raw = _download(feed)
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


def run(force=False, config_path="config/feeds.yaml", data_dir="data", now=None) -> list[dict]:
    load_dotenv()
    now = now or datetime.now(timezone.utc)
    cfg = yaml.safe_load(Path(config_path).read_text())
    defaults = cfg.get("defaults") or {}
    default_interval = defaults.get("min_interval_hours", DEFAULT_MIN_INTERVAL_HOURS)
    max_stale = defaults.get("max_stale_hours", DEFAULT_MAX_STALE_HOURS)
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

    merged = merge(all_records)
    in_range = annotate_ranges(merged)  # tag IPs inside listed network ranges
    multi = sum(1 for r in merged if r["source_count"] > 1)
    save_json(merged, f"{data_dir}/output/indicators.json")
    save_csv(merged, f"{data_dir}/output/indicators.csv")
    log.info(
        "feeds: %d fetched, %d cached, %d stale, %d skipped",
        stats["fetched"], stats["cached"], stats["stale"], stats["skipped"],
    )
    log.info(
        "%d raw -> %d unique indicators (%d seen in 2+ feeds, %d IPs inside listed ranges)",
        len(all_records), len(merged), multi, in_range,
    )
    return merged


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Threat feed aggregator")
    ap.add_argument("--force", action="store_true", help="ignore the cache and fetch every feed now")
    run(force=ap.parse_args().force)
