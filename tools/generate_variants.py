"""
Generate lookalike variants of a domain - useful to build test data and to
check which fake domains of YOUR brand are still unregistered (defensive).

    python tools/generate_variants.py paypal.com
    python tools/generate_variants.py الراجحي.السعودية --punycode
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from shabeeh.confusables import ARABIC_LOOKALIKES, LATIN_LOOKALIKES  # noqa: E402
from shabeeh.detector import split_domain, to_unicode  # noqa: E402

# reverse maps: real letter -> list of lookalikes
REVERSE = {}
for fake, real in {**LATIN_LOOKALIKES, **ARABIC_LOOKALIKES}.items():
    REVERSE.setdefault(real, []).append(fake)
REVERSE.setdefault("l", []).extend(["1", "i"])
REVERSE.setdefault("o", []).append("0")
REVERSE.setdefault("ي", []).append("ـي")  # tatweel before yeh


def variants(core: str):
    out = set()
    for i, ch in enumerate(core):
        for fake in REVERSE.get(ch, []):
            out.add(core[:i] + fake + core[i + 1:])          # homoglyph
        if i < len(core) - 1:
            out.add(core[:i] + core[i + 1] + core[i] + core[i + 2:])  # swap
        out.add(core[:i] + core[i + 1:])                      # omission
        out.add(core[:i] + ch + core[i:])                     # repetition
    out.discard(core)
    return sorted(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("domain")
    ap.add_argument("--punycode", action="store_true",
                    help="print the xn-- form of non-ASCII variants")
    args = ap.parse_args()

    parts = split_domain(to_unicode(args.domain))
    for v in variants(parts.core):
        d = f"{v}.{parts.suffix}"
        if args.punycode and not d.isascii():
            try:
                d = d.encode("idna").decode()
            except UnicodeError:
                continue
        print(d)


if __name__ == "__main__":
    main()
