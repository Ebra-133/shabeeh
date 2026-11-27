"""
Live monitor: read domains from a source, analyse each one, and raise alerts.

Alerts are printed and appended to a JSON-lines file (one alert per line), so
later phases (Telegram bot, dashboard, monthly report) can read them.
"""

from __future__ import annotations

import json
import time
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path
from typing import AsyncIterator, Callable

from .detector import Result, analyze, split_domain


class SeenCache:
    """Remember the last N domains so the same one is not alerted twice."""

    def __init__(self, size: int = 200_000):
        self.size = size
        self._data: OrderedDict[str, None] = OrderedDict()

    def add(self, item: str) -> bool:
        """Return True if the item is new."""
        if item in self._data:
            self._data.move_to_end(item)
            return False
        self._data[item] = None
        if len(self._data) > self.size:
            self._data.popitem(last=False)
        return True


class AlertWriter:
    def __init__(self, path: Path | None):
        self.path = path
        if path:
            path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, r: Result, source: str):
        if not self.path:
            return
        record = {"time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                  "source": source, **r.to_dict()}
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")


class Stats:
    def __init__(self):
        self.start = time.time()
        self.seen = self.unique = self.alerts = self.duplicates = 0
        self.by_level = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}

    def line(self) -> str:
        elapsed = max(1e-9, time.time() - self.start)
        return (f"[i] {self.unique:,} domains checked ({self.unique / elapsed:.0f}/s) | "
                f"alerts: HIGH {self.by_level['HIGH']}  "
                f"MEDIUM {self.by_level['MEDIUM']}  LOW {self.by_level['LOW']}"
                + (f" | {self.duplicates} repeats hidden" if self.duplicates else ""))


async def run_monitor(source: AsyncIterator[str], protected: list[str],
                      allowlist: list[str], min_score: int,
                      on_alert: Callable[[Result], None],
                      writer: AlertWriter, source_name: str,
                      stats_every: float = 15.0) -> Stats:
    stats = Stats()
    seen = SeenCache()
    alerted = SeenCache(50_000)   # one alert per registrable domain
    last_report = time.time()
    try:
        async for domain in source:
            stats.seen += 1
            if not seen.add(domain):
                continue
            stats.unique += 1
            r = analyze(domain, protected, allowlist)
            if not r.official and r.score >= min_score:
                if not alerted.add(split_domain(r.unicode).registrable):
                    stats.duplicates += 1
                    continue
                stats.alerts += 1
                stats.by_level[r.level] = stats.by_level.get(r.level, 0) + 1
                on_alert(r)
                writer.write(r, source_name)
            if time.time() - last_report >= stats_every:
                print(stats.line(), flush=True)
                last_report = time.time()
    finally:
        print(stats.line(), flush=True)
    return stats
