import csv
import json
from pathlib import Path

from src.models import MERGED_FIELDS


def save_json(records: list[dict], path: str) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(records, f, indent=2)


def save_csv(records: list[dict], path: str, fields: list[str] = MERGED_FIELDS) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for r in records:
            # list fields (tags, sources) -> "a;b;c" for CSV
            w.writerow({k: ";".join(v) if isinstance(v, list) else v for k, v in r.items()})
