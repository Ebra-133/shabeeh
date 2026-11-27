"""
Download the official Unicode confusables list (≈ 6,000 lookalike pairs)
into data/confusables.txt. Shabeeh loads it automatically if present.

    python tools/fetch_confusables.py
"""

import urllib.request
from pathlib import Path

URL = "https://www.unicode.org/Public/security/latest/confusables.txt"
DEST = Path(__file__).resolve().parent.parent / "data" / "confusables.txt"


def main():
    DEST.parent.mkdir(exist_ok=True)
    print(f"Downloading {URL} ...")
    with urllib.request.urlopen(URL, timeout=30) as resp:
        DEST.write_bytes(resp.read())
    print(f"Saved to {DEST} ({DEST.stat().st_size // 1024} KB)")


if __name__ == "__main__":
    main()
