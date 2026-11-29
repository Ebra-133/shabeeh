"""
Optional online checks (used with --online):

* Domain age via RDAP, the standard successor of WHOIS. The IANA bootstrap
  file says which registry answers for each TLD; we ask it for the domain's
  "registration" event. Only the domain name is sent.
* Phishing blocklists, downloaded whole and matched locally, so the domains
  you check are never sent anywhere:
    - Shabeeh mirror of the phishunt.io blocklist (CC0), refreshed by a
      GitHub Action in this repository
    - OpenPhish community feed (non-commercial use, see openphish.com/terms)
    - Phishing.Database active phishing domains (MIT License)

Only the standard library is used.
"""

from __future__ import annotations

import json
import re
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from .detector import split_domain, to_unicode

USER_AGENT = "shabeeh/0.6 (+https://github.com/Ebra-133/shabeeh)"
RDAP_BOOTSTRAP = "https://data.iana.org/rdap/dns.json"
RDAP_FALLBACK = "https://rdap.org/domain/"
FEEDS = {
    "shabeeh-mirror": "https://raw.githubusercontent.com/Ebra-133/shabeeh/main/docs/feeds/phishing-domains.txt",
    "openphish": "https://openphish.com/feed.txt",
    "phishing-database": "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt",
}
CACHE = Path.home() / ".cache" / "shabeeh"
FEED_MAX_AGE = 3600


def _get(url: str, timeout: int = 15) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT,
                                               "Accept": "application/rdap+json, application/json, text/plain"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


# --------------------------------------------------------------------------- #
# Blocklists
# --------------------------------------------------------------------------- #
def parse_feed(text: str) -> set[str]:
    """Accepts plain domains, hosts-file lines or full URLs, one per line."""
    out = set()
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        token = line.split()[-1]                      # "0.0.0.0 evil.com" -> evil.com
        token = re.sub(r"^[a-z]+://", "", token, flags=re.I).split("/")[0].split(":")[0]
        token = token.lower().strip(".")
        if token.startswith("www."):
            token = token[4:]
        if "." in token and not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", token):
            out.add(to_unicode(token))
    return out


def load_blocklist(refresh: bool = False, verbose: bool = True) -> set[str]:
    """Download (or reuse a cache under 6 hours old) every feed and merge them."""
    CACHE.mkdir(parents=True, exist_ok=True)
    merged: set[str] = set()
    for name, url in FEEDS.items():
        path = CACHE / f"{name}.txt"
        fresh = path.exists() and time.time() - path.stat().st_mtime < FEED_MAX_AGE
        if refresh or not fresh:
            try:
                path.write_bytes(_get(url, timeout=30))
            except Exception as exc:
                if verbose:
                    print(f"[!] Could not download {name}: {exc}")
        if path.exists():
            merged |= parse_feed(path.read_text(encoding="utf-8", errors="replace"))
    return merged


# --------------------------------------------------------------------------- #
# Domain age (RDAP)
# --------------------------------------------------------------------------- #
_bootstrap: dict[str, str] | None = None


def _rdap_base(tld: str) -> str | None:
    global _bootstrap
    if _bootstrap is None:
        _bootstrap = {}
        try:
            data = json.loads(_get(RDAP_BOOTSTRAP))
            for tlds, urls in data.get("services", []):
                base = next((u for u in urls if u.startswith("https://")), urls[0])
                for t in tlds:
                    _bootstrap[t.lower()] = base.rstrip("/") + "/"
        except Exception:
            pass
    return _bootstrap.get(tld)


def registration_date(rdap: dict) -> datetime | None:
    for ev in rdap.get("events", []):
        if ev.get("eventAction") == "registration" and ev.get("eventDate"):
            try:
                return datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
            except ValueError:
                return None
    return None


def domain_age_days(domain: str, now: datetime | None = None) -> int | None:
    """Days since registration of the registrable domain, or None if unknown."""
    reg = split_domain(to_unicode(domain)).registrable
    try:
        ascii_name = reg.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    tld = ascii_name.rsplit(".", 1)[-1]
    urls = []
    base = _rdap_base(tld)
    if base:
        urls.append(f"{base}domain/{ascii_name}")
    urls.append(RDAP_FALLBACK + ascii_name)
    for url in urls:
        try:
            created = registration_date(json.loads(_get(url)))
        except Exception:
            continue
        if created:
            now = now or datetime.now(timezone.utc)
            if created.tzinfo is None:
                created = created.replace(tzinfo=timezone.utc)
            return max(0, (now - created).days)
    return None
