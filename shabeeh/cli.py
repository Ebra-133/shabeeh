"""
Command-line interface.

    python -m shabeeh check xn--pple-43d.com alrajhibank-login.com
    python -m shabeeh scan sample_domains.txt --min-score 30
    python -m shabeeh scan sample_domains.txt --json > report.json
    python -m shabeeh skeleton "аpple.com"
"""

import argparse
import json
import sys
from pathlib import Path

from .detector import analyze, load_protected, skeleton

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PROTECTED = ROOT / "protected_domains.txt"
DEFAULT_ALLOWLIST = ROOT / "allowlist.txt"

COLORS = {"HIGH": "\033[91m", "MEDIUM": "\033[93m", "LOW": "\033[96m",
          "NONE": "\033[92m", "OFFICIAL": "\033[92m"}
RESET = "\033[0m"


def paint(text: str, level: str, enabled: bool) -> str:
    return f"{COLORS.get(level, '')}{text}{RESET}" if enabled else text


def print_result(r, color: bool):
    if r.official:
        print(paint(f"[OFFICIAL] {r.unicode}", "OFFICIAL", color)
              + f"  (belongs to {r.target})")
        return
    shown = r.domain if r.domain == r.unicode else f"{r.domain} -> {r.unicode}"
    target = f"  imitates: {r.target}" if r.target else ""
    print(paint(f"[{r.level:<6} {r.score:>3}] {shown}", r.level, color) + target)
    for f in r.findings:
        print(f"      - {f.kind} (+{f.points}): {f.detail}")
    age = getattr(r, "age_days", None)
    if age is not None:
        print(f"      · domain age: {age} days")


def read_domains(path: str):
    src = sys.stdin if path == "-" else open(path, encoding="utf-8")
    with src:
        for line in src:
            line = line.split("#")[0].strip()
            if line:
                yield line


def make_online(args):
    """Return a function that adds blocklist and domain-age evidence to a result."""
    from .detector import enrich, is_listed, split_domain
    from .online import domain_age_days, load_blocklist
    print("[i] Online mode: downloading phishing blocklists ...", file=sys.stderr)
    blocklist = load_blocklist()
    print(f"[i] {len(blocklist):,} known phishing domains loaded", file=sys.stderr)
    ages: dict = {}

    def apply(r):
        if r.official:
            return r
        reg = split_domain(r.unicode).registrable
        if reg not in ages:
            ages[reg] = domain_age_days(reg)
        out = enrich(r, listed=is_listed(r.unicode, blocklist), age_days=ages[reg])
        out.age_days = ages[reg]
        return out
    return apply


def emit(r, args, color):
    if args.json:
        print(json.dumps(r.to_dict(), ensure_ascii=False), flush=True)
    else:
        print_result(r, color)
        sys.stdout.flush()


def cmd_monitor(args, protected, allow, color):
    import asyncio

    from .monitor import AlertWriter, run_monitor
    from .sources import DEFAULT_CERTSTREAM_URL, certstream_source, demo_source

    if args.demo:
        source, name = demo_source(ROOT / "sample_domains.txt"), "demo"
        print("[i] DEMO mode: simulated traffic, no internet needed")
    elif args.source == "certstream" or args.url:
        url = args.url or DEFAULT_CERTSTREAM_URL
        source, name = certstream_source(url), "certstream"
        print(f"[i] Connecting to {url} ...")
    else:
        from .ctlog import ctlog_source
        source, name = ctlog_source(max_logs=args.logs), "ctlog"
    print(f"[i] Protecting {len(protected)} domains, alert threshold "
          f"{args.min_score}. Press Ctrl+C to stop.\n")

    writer = AlertWriter(Path(args.out) if args.out else None)
    try:
        asyncio.run(run_monitor(source, protected, allow, args.min_score,
                                lambda r: emit(r, args, color), writer, name))
    except KeyboardInterrupt:
        print("\n[i] Stopped.")
    if args.out:
        print(f"[i] Alerts saved to {args.out}")
    return 0


def cmd_hunt(args, protected, allow, color):
    from .sources import crtsh_search, hunt_keywords

    keywords = args.keyword or hunt_keywords(protected)
    print(f"[i] Searching crt.sh (last {args.days} days) for: {', '.join(keywords)}")
    print("[i] crt.sh can be slow; each search may take up to a minute.\n")
    found = 0
    for kw in keywords:
        try:
            domains = crtsh_search(kw, days=args.days)
        except Exception as exc:
            hint = " (crt.sh is overloaded; try later or a more specific --keyword)" \
                if "502" in str(exc) or "503" in str(exc) or "timed out" in str(exc) else ""
            print(f"[!] '{kw}': crt.sh error ({exc}){hint} - skipped")
            continue
        hits = [r for r in (analyze(d, protected, allow) for d in sorted(domains))
                if not r.official and r.score >= args.min_score]
        print(f"[+] '{kw}': {len(domains)} certificate names, {len(hits)} suspicious")
        for r in sorted(hits, key=lambda r: -r.score):
            emit(r, args, color)
        found += len(hits)
    print(f"\n[i] Done. {found} suspicious domains found.")
    return 0


def cmd_email(args, protected, allow, color):
    from .email_check import analyze_email, describe
    for path in args.files:
        raw = sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8", errors="replace")
        r = analyze_email(raw, protected, allow)
        if args.json:
            print(json.dumps({"file": path, **r.to_dict()}, ensure_ascii=False))
            continue
        print(paint(f"[{r.level:<6} {r.score:>3}] {path}", r.level, color)
              + (f"  imitates: {r.target}" if r.target else ""))
        if r.has_headers:
            s = r.sender
            print(f"      From:    {s['name'] + ' ' if s['name'] else ''}<{s['address']}>")
            if r.reply_to.get("address"):
                print(f"      Reply-To: {r.reply_to['address']}")
            print(f"      Subject: {r.subject}")
            if r.auth:
                print("      Auth:    " + "  ".join(f"{k}={v}" for k, v in r.auth.items()))
        else:
            print("      (no headers: paste the full email for sender checks)")
        for f in r.findings:
            print(f"      - {f.kind} (+{f.points}): {describe(f)}")
        print()
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="shabeeh",
        description="Detect lookalike / homoglyph domains (Latin + Arabic).")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--protected", default=str(DEFAULT_PROTECTED),
                        help="file with official domains to protect")
    common.add_argument("--allowlist", default=str(DEFAULT_ALLOWLIST),
                        help="legit domains that should never be flagged")
    common.add_argument("--json", action="store_true", help="output JSON lines")
    common.add_argument("--no-color", action="store_true")
    common.add_argument("--online", action="store_true",
                        help="also check phishing blocklists and domain age (RDAP)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("check", parents=[common],
                       help="analyse one or more domains")
    c.add_argument("domains", nargs="+")

    s = sub.add_parser("scan", parents=[common],
                       help="analyse every domain in a file ('-' = stdin)")
    s.add_argument("file")
    s.add_argument("--min-score", type=int, default=1,
                   help="only show results with at least this score")

    k = sub.add_parser("skeleton", help="show the lookalike skeleton of a string")
    k.add_argument("text")

    m = sub.add_parser("monitor", parents=[common],
                       help="watch new TLS certificates live (CT logs)")
    m.add_argument("--source", choices=["ctlog", "certstream"], default="ctlog",
                   help="ctlog = read CT logs directly (default); "
                        "certstream = WebSocket feed")
    m.add_argument("--url", default=None,
                   help="certstream WebSocket URL (implies --source certstream)")
    m.add_argument("--logs", type=int, default=6,
                   help="how many CT logs to follow (ctlog source)")
    m.add_argument("--demo", action="store_true",
                   help="offline demo with simulated traffic")
    m.add_argument("--min-score", type=int, default=60,
                   help="alert threshold (default 60 = HIGH only)")
    m.add_argument("--out", default="alerts/alerts.jsonl",
                   help="file to append alerts to ('' to disable)")

    h = sub.add_parser("hunt", parents=[common],
                       help="search crt.sh for recent certificates of your brands")
    h.add_argument("--days", type=int, default=7)
    h.add_argument("--keyword", action="append",
                   help="search word (repeatable). Default: protected brand names")
    h.add_argument("--min-score", type=int, default=30)

    e = sub.add_parser("email", parents=[common],
                       help="analyse a phishing email (.eml file or pasted text, '-' = stdin)")
    e.add_argument("files", nargs="+")

    args = ap.parse_args(argv)
    if args.cmd == "skeleton":
        print(skeleton(args.text))
        return 0

    color = sys.stdout.isatty() and not args.no_color and not args.json

    protected = load_protected(args.protected)
    allow = load_protected(args.allowlist) if Path(args.allowlist).exists() else []
    online = make_online(args) if getattr(args, "online", False) else None

    if args.cmd == "monitor":
        return cmd_monitor(args, protected, allow, color)
    if args.cmd == "hunt":
        return cmd_hunt(args, protected, allow, color)
    if args.cmd == "email":
        return cmd_email(args, protected, allow, color)
    domains = args.domains if args.cmd == "check" else read_domains(args.file)
    min_score = getattr(args, "min_score", 0)

    flagged = total = 0
    for d in domains:
        total += 1
        r = analyze(d, protected, allow)
        if online:
            r = online(r)
        if args.cmd == "scan" and r.score < min_score:
            continue
        flagged += r.score > 0
        if args.json:
            print(json.dumps(r.to_dict(), ensure_ascii=False))
        else:
            print_result(r, color)

    if not args.json and args.cmd == "scan":
        print(f"\nScanned {total} domains, {flagged} flagged.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
