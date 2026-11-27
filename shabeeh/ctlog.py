"""
Direct Certificate Transparency log reader (RFC 6962) - no middle-man server.

How it works:
1. Download Google's official list of trusted CT logs.
2. Pick the logs that are currently accepting certificates.
3. Every few seconds ask each log for its size (get-sth); fetch the new
   entries (get-entries) and pull the domain names out of each certificate.

Only the Python standard library is used. Certificates are parsed with a tiny
DER reader that extracts the Subject Alternative Name (SAN) extension.
"""

from __future__ import annotations

import asyncio
import base64
import json
import time
import urllib.request
from datetime import datetime, timezone
from typing import AsyncIterator

from .sources import clean_domain

LOG_LIST_URL = "https://www.gstatic.com/ct/log_list/v3/log_list.json"
USER_AGENT = "shabeeh/0.4 (+https://github.com/)"

SAN_OID = bytes.fromhex("0603551d11")  # OID 2.5.29.17 subjectAltName


# --------------------------------------------------------------------------- #
# Minimal DER parsing
# --------------------------------------------------------------------------- #
def _read_tlv(buf: bytes, i: int) -> tuple[int, int, int]:
    """Return (tag, value_start, value_length) of the TLV at position i."""
    tag = buf[i]
    length = buf[i + 1]
    i += 2
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(buf[i:i + n], "big")
        i += n
    return tag, i, length


def san_dns_names(der: bytes) -> list[str]:
    """Extract dNSName entries from the SAN extension of a cert / TBS cert."""
    pos = der.find(SAN_OID)
    if pos < 0:
        return []
    try:
        i = pos + len(SAN_OID)
        tag, start, length = _read_tlv(der, i)
        if tag == 0x01:                          # optional "critical" BOOLEAN
            i = start + length
            tag, start, length = _read_tlv(der, i)
        if tag != 0x04:                          # OCTET STRING
            return []
        tag, start, length = _read_tlv(der, start)
        if tag != 0x30:                          # SEQUENCE OF GeneralName
            return []
        names, i, end = [], start, start + length
        while i < end:
            tag, vstart, vlen = _read_tlv(der, i)
            if tag == 0x82:                      # [2] dNSName
                names.append(der[vstart:vstart + vlen].decode("ascii", "replace"))
            i = vstart + vlen
        return names
    except (IndexError, ValueError):
        return []


def domains_from_leaf(leaf_input_b64: str) -> list[str]:
    """Parse an RFC 6962 MerkleTreeLeaf and return the certificate's domains."""
    try:
        leaf = base64.b64decode(leaf_input_b64)
    except (ValueError, TypeError):
        return []
    if len(leaf) < 15 or leaf[0] != 0 or leaf[1] != 0:  # v1, timestamped_entry
        return []
    entry_type = int.from_bytes(leaf[10:12], "big")
    if entry_type == 0:                     # x509_entry: <len:3><cert DER>
        start = 15
        length = int.from_bytes(leaf[12:15], "big")
    elif entry_type == 1:                   # precert_entry: <hash:32><len:3><TBS>
        start = 47
        length = int.from_bytes(leaf[44:47], "big")
    else:
        return []
    der = leaf[start:start + length]
    out = []
    for name in san_dns_names(der):
        d = clean_domain(name)
        if d and d not in out:
            out.append(d)
    return out


# --------------------------------------------------------------------------- #
# Log list
# --------------------------------------------------------------------------- #
def _http_json(url: str, timeout: int = 20):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def choose_logs(log_list: dict, now: datetime | None = None,
                max_logs: int = 8) -> list[dict]:
    """Pick usable RFC 6962 logs whose time window covers new certificates."""
    now = now or datetime.now(timezone.utc)
    picked = []
    for op in log_list.get("operators", []):
        for log in op.get("logs", []):          # "tiled_logs" use another API
            if "usable" not in (log.get("state") or {}):
                continue
            window = log.get("temporal_interval") or {}
            try:
                end = datetime.fromisoformat(window["end_exclusive"].replace("Z", "+00:00"))
                start = datetime.fromisoformat(window["start_inclusive"].replace("Z", "+00:00"))
            except (KeyError, ValueError):
                continue
            # New certificates expire 1-13 months from now.
            if end <= now or (start - now).days > 400:
                continue
            picked.append({"operator": op.get("name", "?"),
                           "name": log.get("description", log.get("url")),
                           "url": log["url"].rstrip("/") + "/"})
    # Spread across operators first, so one slow operator does not dominate.
    picked.sort(key=lambda l: l["operator"])
    by_op, ordered = {}, []
    for l in picked:
        by_op.setdefault(l["operator"], []).append(l)
    while any(by_op.values()) and len(ordered) < max_logs:
        for op in list(by_op):
            if by_op[op] and len(ordered) < max_logs:
                ordered.append(by_op[op].pop(0))
    return ordered


# --------------------------------------------------------------------------- #
# Polling
# --------------------------------------------------------------------------- #
async def _follow_log(log: dict, queue: asyncio.Queue, interval: float,
                      batch: int, max_lag: int):
    url = log["url"]
    position = None
    backoff = interval
    while True:
        try:
            sth = await asyncio.to_thread(_http_json, url + "ct/v1/get-sth")
            size = int(sth["tree_size"])
            if position is None:
                position = size                 # only certificates from now on
                print(f"[+] Following {log['name']}", flush=True)
            if size - position > max_lag:       # too far behind: skip ahead
                position = size - batch
            while position < size:
                end = min(size - 1, position + batch - 1)
                data = await asyncio.to_thread(
                    _http_json, f"{url}ct/v1/get-entries?start={position}&end={end}")
                entries = data.get("entries", [])
                if not entries:
                    break
                for e in entries:
                    for d in domains_from_leaf(e.get("leaf_input", "")):
                        await queue.put(d)
                position += len(entries)        # logs may return fewer than asked
            backoff = interval
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            # Slow down on errors, especially "429 Too Many Requests".
            backoff = min(backoff * 2, 120)
            print(f"[!] {log['name']}: {exc.__class__.__name__}: {exc} "
                  f"- waiting {backoff:.0f}s", flush=True)
            await asyncio.sleep(backoff)
        await asyncio.sleep(interval)


async def ctlog_source(log_list_url: str = LOG_LIST_URL, max_logs: int = 6,
                       interval: float = 5.0, batch: int = 256,
                       max_lag: int = 20_000) -> AsyncIterator[str]:
    print(f"[i] Downloading CT log list ...", flush=True)
    log_list = await asyncio.to_thread(_http_json, log_list_url)
    logs = choose_logs(log_list, max_logs=max_logs)
    if not logs:
        raise SystemExit("[!] No usable CT logs found in the log list.")
    print(f"[i] Watching {len(logs)} logs: "
          + ", ".join(l["name"] for l in logs), flush=True)

    queue: asyncio.Queue[str] = asyncio.Queue(maxsize=50_000)
    tasks = [asyncio.create_task(_follow_log(l, queue, interval, batch, max_lag))
             for l in logs]
    try:
        while True:
            yield await queue.get()
    finally:
        for t in tasks:
            t.cancel()
