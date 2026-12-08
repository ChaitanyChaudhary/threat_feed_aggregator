import logging
import os
from datetime import datetime, timezone
from pathlib import Path

import yaml
from dotenv import load_dotenv

from src.dedupe import merge
from src.fetch import fetch
from src.parsers import PARSERS
from src.ranges import annotate_ranges
from src.storage import save_csv, save_json

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("aggregator")


def run() -> list[dict]:
    load_dotenv()
    cfg = yaml.safe_load(Path("config/feeds.yaml").read_text())
    fetched_at = datetime.now(timezone.utc).isoformat()
    all_records: list[dict] = []

    for feed in cfg["feeds"]:
        if not feed.get("enabled", True):
            continue
        name = feed["name"]
        headers = {}
        if feed.get("auth_env"):
            key = os.getenv(feed["auth_env"])
            if not key:
                log.warning("%s: %s not set in .env, skipping", name, feed["auth_env"])
                continue
            headers["Auth-Key"] = key
        try:
            raw = fetch(
                feed["url"],
                headers=headers,
                json_body=feed.get("body"),   # JSON POST (ThreatFox)
                form_body=feed.get("form"),   # form-encoded POST (MalwareBazaar)
            )
            Path(f"data/raw/{name}.txt").write_text(raw, encoding="utf-8")  # keep raw copy for debugging
            records = PARSERS[feed["parser"]](raw, fetched_at, **feed.get("params", {}))
            log.info("%s: %d indicators", name, len(records))
            all_records.extend(records)
        except Exception:
            log.exception("%s failed, continuing with other feeds", name)

    merged = merge(all_records)
    in_range = annotate_ranges(merged)  # tag IPs inside listed network ranges
    multi = sum(1 for r in merged if r["source_count"] > 1)
    save_json(merged, "data/output/indicators.json")
    save_csv(merged, "data/output/indicators.csv")
    log.info(
        "%d raw -> %d unique indicators (%d seen in 2+ feeds, %d IPs inside listed ranges)",
        len(all_records), len(merged), multi, in_range,
    )
    return merged


if __name__ == "__main__":
    run()
