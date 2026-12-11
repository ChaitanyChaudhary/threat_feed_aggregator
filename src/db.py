"""SQLite store: remembers every sighting across runs.

One row per (type, indicator, SOURCE): "feed X has listed indicator Y". Keeping it
per source lets us rebuild the merged view (sources, confidence bonus) at any time
by reusing merge().

Per sighting we track:
  first_seen / last_seen       the feed's own dates when it gives them, otherwise OUR
                               observation times; the earliest / latest across runs
  first_observed / last_observed   when WE first / last saw the feed list it
  times_seen                   number of genuinely new observations (re-reading a cached
                               copy does not count: same fetch time = same observation)
An indicator is ACTIVE while some source last listed it within that source's
expire_after_days. Expired rows stay in the DB (history) until you prune.
"""
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from src.correlate import DERIVED_TAG
from src.dedupe import merge

SCHEMA_VERSION = 2   # v2: derived host indicators are recomputed on export, not stored
_SCHEMA = """
CREATE TABLE IF NOT EXISTS sightings (
    type           TEXT    NOT NULL,
    indicator      TEXT    NOT NULL,
    source         TEXT    NOT NULL,
    threat_type    TEXT,
    malware_family TEXT,
    first_seen     TEXT    NOT NULL,
    last_seen      TEXT    NOT NULL,
    first_observed TEXT    NOT NULL,
    last_observed  TEXT    NOT NULL,
    times_seen     INTEGER NOT NULL,
    confidence     INTEGER NOT NULL,
    tags           TEXT    NOT NULL,
    expire_days    REAL    NOT NULL,
    PRIMARY KEY (type, indicator, source)
);
CREATE INDEX IF NOT EXISTS idx_sightings_last_observed ON sightings (last_observed);
"""


def _dt(s: str) -> datetime:
    dt = datetime.fromisoformat(s)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _norm(s):
    """Canonical UTC timestamp ('2026-01-01T12:00:00+00:00') so strings compare correctly."""
    return _dt(s).astimezone(timezone.utc).isoformat(timespec="seconds") if s else None


def _collapse(records: list[dict]) -> dict:
    """Merge duplicates inside ONE run for the same (type, indicator, source), e.g. an IP
    listed on five Blocklist.de lists is still one sighting, observed once."""
    groups = {}
    for r in records:
        obs = _norm(r["fetched_at"])
        first, last = _norm(r["first_seen"]) or obs, _norm(r["last_seen"]) or obs
        key = (r["type"], r["indicator"], r["source"])
        g = groups.get(key)
        if g is None:
            groups[key] = {
                "type": r["type"], "indicator": r["indicator"], "source": r["source"],
                "threat_type": r["threat_type"], "malware_family": r["malware_family"],
                "first_seen": first, "last_seen": last, "observed": obs,
                "confidence": r["confidence"] or 0, "tags": list(dict.fromkeys(r["tags"] or [])),
                "expire_days": r.get("expire_days"),   # set per feed by main.py
            }
        else:
            g["first_seen"], g["last_seen"] = min(g["first_seen"], first), max(g["last_seen"], last)
            g["observed"] = max(g["observed"], obs)
            g["confidence"] = max(g["confidence"], r["confidence"] or 0)
            g["threat_type"] = g["threat_type"] or r["threat_type"]
            g["malware_family"] = g["malware_family"] or r["malware_family"]
            g["tags"] = list(dict.fromkeys(g["tags"] + list(r["tags"] or [])))
            if r.get("expire_days") is not None:   # listed by several feeds: the longest expiry wins
                g["expire_days"] = max(g["expire_days"] or 0, r["expire_days"])
    return groups


class Store:
    def __init__(self, path):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(path))
        if self.conn.execute("PRAGMA user_version").fetchone()[0] > SCHEMA_VERSION:
            raise RuntimeError("database was created by a newer version of this tool")
        version = self.conn.execute("PRAGMA user_version").fetchone()[0]
        self.conn.executescript(_SCHEMA)
        if version < 2:  # drop derived rows stored by v1; they are rebuilt (under current rules) on export
            with self.conn:
                self.conn.execute("DELETE FROM sightings WHERE tags LIKE ?", (f"%{DERIVED_TAG}%",))
        self.conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        self.conn.close()

    def count(self) -> int:
        return self.conn.execute("SELECT COUNT(*) FROM sightings").fetchone()[0]

    def record_run(self, records, expire_days_by_source=None, default_expire_days=30) -> dict:
        """Upsert this run's records. Returns {"new": n, "updated": n, "unchanged": n}."""
        ttl = expire_days_by_source or {}
        stats = {"new": 0, "updated": 0, "unchanged": 0}
        with self.conn:  # one transaction: all or nothing
            for g in _collapse(records).values():
                key = (g["type"], g["indicator"], g["source"])
                # Expiry comes from the FEED(S) that listed it in this run (record level), so feeds that
                # share one source can still differ; fall back to a per-source map, then the default.
                expire = g["expire_days"] if g["expire_days"] is not None else ttl.get(g["source"], default_expire_days)
                old = self.conn.execute(
                    "SELECT threat_type, malware_family, first_seen, last_seen, first_observed,"
                    " last_observed, times_seen, confidence, tags FROM sightings"
                    " WHERE type=? AND indicator=? AND source=?", key,
                ).fetchone()
                if old is None:
                    self.conn.execute(
                        "INSERT INTO sightings (type, indicator, source, threat_type, malware_family,"
                        " first_seen, last_seen, first_observed, last_observed, times_seen,"
                        " confidence, tags, expire_days) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (*key, g["threat_type"], g["malware_family"], g["first_seen"], g["last_seen"],
                         g["observed"], g["observed"], 1, g["confidence"], json.dumps(g["tags"]), expire),
                    )
                    stats["new"] += 1
                    continue
                o_tt, o_fam, o_first, o_last, o_fo, o_lo, o_n, o_conf, o_tags = old
                newer = g["observed"] > o_lo   # a genuinely newer observation?
                first, last = min(o_first, g["first_seen"]), max(o_last, g["last_seen"])
                fo = min(o_fo, g["observed"])
                if newer:   # latest observation wins for descriptive fields
                    tt, fam = g["threat_type"] or o_tt, g["malware_family"] or o_fam
                    conf, tags, lo, n = g["confidence"], json.dumps(g["tags"]), g["observed"], o_n + 1
                else:       # same or older data (e.g. re-reading a cached copy): don't overwrite
                    tt, fam, conf, tags, lo, n = o_tt, o_fam, o_conf, o_tags, o_lo, o_n
                self.conn.execute(
                    "UPDATE sightings SET threat_type=?, malware_family=?, first_seen=?, last_seen=?,"
                    " first_observed=?, last_observed=?, times_seen=?, confidence=?, tags=?, expire_days=?"
                    " WHERE type=? AND indicator=? AND source=?",
                    (tt, fam, first, last, fo, lo, n, conf, tags, expire, *key),
                )
                changed = newer or (first, last, fo) != (o_first, o_last, o_fo)
                stats["updated" if changed else "unchanged"] += 1
        return stats

    def export_active(self, now: datetime, weights: dict | None = None, derive=None,
                      independence_groups=None) -> list[dict]:
        """Merged view of every indicator that some source listed within its expiry window.

        weights: {source: multiplier} applied to that source's confidence before merging
        (1.0 = unchanged). The database keeps the raw feed score, so changing a weight in
        the config takes effect immediately, without refetching anything.

        derive: optional function(records) -> extra records (URL-host indicators). It runs on the
        ACTIVE records, before weights, so derived rows follow their URLs' expiry and the
        correlation rules apply immediately, with nothing derived stored in the database."""
        weights = weights or {}
        records = []
        rows = self.conn.execute(
            "SELECT type, indicator, source, threat_type, malware_family, first_seen, last_seen,"
            " last_observed, confidence, tags, expire_days FROM sightings"
        )
        for t, ind, src, tt, fam, first, last, lo, conf, tags, days in rows:
            if _dt(lo) < now - timedelta(days=days):
                continue  # expired
            records.append({
                "indicator": ind, "type": t, "source": src, "threat_type": tt,
                "malware_family": fam, "first_seen": first, "last_seen": last,
                "confidence": conf,
                "tags": json.loads(tags), "fetched_at": lo,
            })
        if derive:
            records = records + derive(records)
        for r in records:
            r["confidence"] = max(0, min(100, round(r["confidence"] * weights.get(r["source"], 1.0))))
        return merge(records, independence_groups)

    def prune(self, older_than_days: float, now: datetime) -> int:
        """Delete sightings not observed for more than N days. Returns rows deleted."""
        cutoff = _norm((now - timedelta(days=older_than_days)).isoformat())
        with self.conn:
            return self.conn.execute("DELETE FROM sightings WHERE last_observed < ?", (cutoff,)).rowcount
