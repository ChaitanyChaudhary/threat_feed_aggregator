"""Local cache of each feed's last raw response + when it was fetched.

Layout (inside the data dir):
    raw/<feed>.txt             last successful raw response
    raw/<feed>.failed.txt      last response that could not be parsed (for debugging)
    raw/_fetch_state.json      {"<feed>": {"fetched_at": "<ISO UTC>"}}
Everything lives under data/raw/, which is already in .gitignore.
"""
import json
import os
from datetime import datetime
from pathlib import Path


class FeedCache:
    def __init__(self, data_dir):
        self.raw_dir = Path(data_dir) / "raw"
        self.raw_dir.mkdir(parents=True, exist_ok=True)
        self.state_path = self.raw_dir / "_fetch_state.json"
        self._state = self._load()

    def _load(self) -> dict:
        try:
            state = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return state if isinstance(state, dict) else {}

    def _raw_path(self, name: str) -> Path:
        return self.raw_dir / f"{name}.txt"

    def fetched_at(self, name: str):
        entry = self._state.get(name)
        return entry.get("fetched_at") if isinstance(entry, dict) else None

    def age_hours(self, name: str, now: datetime):
        """Hours since the cached copy was fetched or None if there is no usable cache
        (missing file/state, unreadable timestamp or a timestamp in the future)."""
        ts = self.fetched_at(name)
        if not ts or not self._raw_path(name).exists():
            return None
        try:
            age = (now - datetime.fromisoformat(ts)).total_seconds() / 3600
        except (ValueError, TypeError):
            return None
        return age if age >= 0 else None

    def read(self, name: str) -> str:
        return self._raw_path(name).read_text(encoding="utf-8")

    def write(self, name: str, raw: str, fetched_at: str) -> None:
        self._raw_path(name).write_text(raw, encoding="utf-8")
        self._state[name] = {"fetched_at": fetched_at}
        tmp = self.state_path.with_suffix(".tmp")  # write-then-rename so a crash can't corrupt the state
        tmp.write_text(json.dumps(self._state, indent=2), encoding="utf-8")
        os.replace(tmp, self.state_path)

    def save_failed(self, name: str, raw: str) -> None:
        (self.raw_dir / f"{name}.failed.txt").write_text(raw, encoding="utf-8")
