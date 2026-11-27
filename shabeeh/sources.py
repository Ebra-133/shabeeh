"""
Where new domains come from (Phase 2).

1. certstream  - a live WebSocket feed of every new TLS certificate published
                 to Certificate Transparency logs (hundreds per second).
2. crt.sh      - search the CT logs for certificates that contain a brand name
                 ("hunt" mode). Slower, but needs no server.
3. demo        - replays fake + real domains so you can try the monitor offline.
"""

from __future__ import annotations

import asyncio
import json
import random
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import AsyncIterator, Iterable

# Public server run by the certstream project. It is not always online; see
# README for running your own server with Docker (one command).
DEFAULT_CERTSTREAM_URL = "wss://certstream.calidog.io/"


def clean_domain(name: str) -> str | None:
    """Normalise a certificate name: drop wildcards, spaces, emails."""
    name = name.strip().lower().rstrip(".")
    if name.startswith("*."):
        name = name[2:]
    if not name or "@" in name or " " in name or "." not in name:
        return None
    return name


def domains_from_certstream_message(raw: str) -> list[str]:
    """Supports both the full feed and the lighter /domains-only feed."""
    try:
        msg = json.loads(raw)
    except (ValueError, TypeError):
        return []
    kind = msg.get("message_type")
    data = msg.get("data")
    if kind == "certificate_update" and isinstance(data, dict):
        names = data.get("leaf_cert", {}).get("all_domains", [])
    elif kind == "dns_entries" and isinstance(data, list):
        names = data
    else:  # heartbeat or unknown
        return []
    return [d for d in (clean_domain(n) for n in names if isinstance(n, str)) if d]


async def certstream_source(url: str = DEFAULT_CERTSTREAM_URL,
                            reconnect_delay: float = 5.0,
                            silence_timeout: float = 60.0) -> AsyncIterator[str]:
    """Yield domains forever, reconnecting automatically if the feed drops."""
    try:
        import websockets
    except ImportError as exc:  # pragma: no cover
        raise SystemExit("Live mode needs the 'websockets' package:\n"
                         "    pip install websockets") from exc

    while True:
        try:
            async with websockets.connect(url, max_size=2 ** 22,
                                          ping_interval=20) as ws:
                print(f"[+] Connected to {url}", flush=True)
                while True:
                    try:
                        raw = await asyncio.wait_for(ws.recv(), silence_timeout)
                    except asyncio.TimeoutError:
                        print(f"[!] No data for {silence_timeout:.0f}s - this server "
                              "looks dead. Try the default source instead:\n"
                              "    python -m shabeeh monitor", flush=True)
                        break
                    for d in domains_from_certstream_message(raw):
                        yield d
            print(f"[!] Feed closed by server - reconnecting in "
                  f"{reconnect_delay:.0f}s", flush=True)
            await asyncio.sleep(reconnect_delay)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # network errors, server restarts ...
            print(f"[!] Feed error: {exc!r} - reconnecting in "
                  f"{reconnect_delay:.0f}s", flush=True)
            await asyncio.sleep(reconnect_delay)


async def demo_source(sample_file: Path, rate: float = 20.0) -> AsyncIterator[str]:
    """Offline demo: mixes suspicious samples with harmless random domains."""
    samples = [l.split("#")[0].strip()
               for l in sample_file.read_text(encoding="utf-8").splitlines()]
    samples = [s for s in samples if s]
    words = ["cloud", "shop", "blog", "tech", "news", "dev", "home", "food",
             "travel", "data", "smart", "green", "city", "art", "my", "best"]
    tlds = ["com", "net", "org", "io", "app", "xyz", "online", "store"]
    for _ in range(400):
        if random.random() < 0.08:
            yield random.choice(samples)
        else:
            yield f"{random.choice(words)}{random.choice(words)}{random.randint(1, 999)}.{random.choice(tlds)}"
        await asyncio.sleep(1 / rate)


# ---------------------------------------------------------------------------
# crt.sh (hunt mode)
# ---------------------------------------------------------------------------
def parse_crtsh_json(payload: str, since: datetime | None = None) -> set[str]:
    try:
        rows = json.loads(payload)
    except ValueError:
        return set()
    found = set()
    for row in rows:
        stamp = row.get("entry_timestamp") or row.get("not_before") or ""
        if since and stamp:
            try:
                when = datetime.fromisoformat(stamp[:19]).replace(tzinfo=timezone.utc)
                if when < since:
                    continue
            except ValueError:
                pass
        for name in str(row.get("name_value", "")).splitlines():
            d = clean_domain(name)
            if d:
                found.add(d)
    return found


def crtsh_search(keyword: str, days: int = 7, timeout: int = 60) -> set[str]:
    """Certificates whose names contain `keyword`, issued in the last `days`."""
    query = urllib.parse.quote(f"%{keyword}%")
    url = f"https://crt.sh/?q={query}&output=json&exclude=expired"
    req = urllib.request.Request(url, headers={"User-Agent": "shabeeh/0.2"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        payload = resp.read().decode("utf-8", "replace")
    since = datetime.now(timezone.utc) - timedelta(days=days)
    return parse_crtsh_json(payload, since)


def hunt_keywords(protected: Iterable[str], min_len: int = 5) -> list[str]:
    """Brand names long enough to search on crt.sh without drowning in results."""
    from .detector import split_domain
    words = []
    for p in protected:
        core = split_domain(p).core
        if core.isascii() and len(core) >= min_len and core not in words:
            words.append(core)
    return words
