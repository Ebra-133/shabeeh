"""
Refresh docs/feeds/phishing-domains.txt from phishunt.io (CC0 1.0).

Run by .github/workflows/update-feeds.yml every 6 hours. The website and the
browser extension download this one file and match it locally, so the sites
people visit are never sent anywhere.
"""

import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from shabeeh.online import parse_feed  # noqa: E402

SOURCE = "https://phishunt.io/blocklist/domains.txt"
OUT = Path(__file__).resolve().parent.parent / "docs" / "feeds" / "phishing-domains.txt"


def main():
    req = urllib.request.Request(SOURCE, headers={"User-Agent": "shabeeh-feed-mirror (+https://github.com/Ebra-133/shabeeh)"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        domains = sorted(parse_feed(resp.read().decode("utf-8", "replace")))
    if len(domains) < 10:
        sys.exit(f"Only {len(domains)} domains downloaded - keeping the old file.")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    header = (f"# Shabeeh phishing-domain mirror - {len(domains)} domains\n"
              f"# Source: {SOURCE} (CC0 1.0 Universal)\n"
              f"# Updated: {datetime.now(timezone.utc).isoformat(timespec='minutes')}\n")
    OUT.write_text(header + "\n".join(domains) + "\n", encoding="utf-8")
    print(f"wrote {len(domains)} domains to {OUT}")


if __name__ == "__main__":
    main()
