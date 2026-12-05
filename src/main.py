import logging
import os
from datetime import datetime, timezone
from pathlib import Path

import yaml
from dotenv import load_dotenv

from src.fetch import fetch
from src.parsers import PARSERS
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
            raw = fetch(feed["url"], headers=headers)
            Path(f"data/raw/{name}.txt").write_text(raw, encoding="utf-8")  # keep raw copy for debugging
            records = PARSERS[feed["parser"]](raw, fetched_at)
            log.info("%s: %d indicators", name, len(records))
            all_records.extend(records)
        except Exception:
            log.exception("%s failed, continuing with other feeds", name)

    save_json(all_records, "data/output/indicators.json")
    save_csv(all_records, "data/output/indicators.csv")
    log.info("Saved %d total indicators", len(all_records))
    return all_records


if __name__ == "__main__":
    run()
