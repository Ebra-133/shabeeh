"""
Phishing-email analyzer.

    python -m shabeeh email message.eml
    python -m shabeeh email message.eml --json

Checks: sender lookalike domain, display name claiming a brand, Reply-To
going elsewhere, SPF/DKIM/DMARC failures, links whose text shows one site but
open another, lookalike link domains, pressure words, risky attachments.

The parser is deliberately small and mirrors web/email.js line for line, so
the website and the command line give identical results (see tests).
"""

from __future__ import annotations

import base64
import re
from dataclasses import asdict, dataclass, field

from .detector import analyze, skeleton, split_domain, to_unicode

FREEMAIL = {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com",
            "yahoo.com", "icloud.com", "aol.com", "proton.me", "protonmail.com",
            "gmx.com", "mail.com", "yandex.com", "mail.ru"}
PRESSURE = ["urgent", "immediately", "suspended", "verify your account", "confirm your",
            "24 hours", "48 hours", "password", "unusual activity", "locked", "limited",
            "update your", "final notice", "act now",
            "عاجل", "فورا", "فوراً", "تم إيقاف", "موقوف", "تعليق", "خلال 24 ساعة",
            "تحديث بياناتك", "تأكيد", "كلمة المرور", "الرقم السري", "نشاط غير معتاد", "سيتم إغلاق"]
BAD_EXT = {"exe": 40, "scr": 40, "js": 40, "vbs": 40, "bat": 40, "cmd": 40, "hta": 40,
           "jar": 40, "msi": 40, "lnk": 40, "iso": 40, "img": 40, "html": 35, "htm": 35,
           "zip": 15, "rar": 15, "7z": 15}
DECOY_EXT = {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "png"}


# --------------------------------------------------------------------------- #
# Decoding helpers
# --------------------------------------------------------------------------- #
def _str_to_bytes(s: str) -> bytes:
    out = bytearray()
    for ch in s:
        out += bytes([ord(ch)]) if ord(ch) < 256 else ch.encode("utf-8")
    return bytes(out)


def _decode_bytes(data: bytes, charset: str) -> str:
    try:
        return data.decode((charset or "utf-8").lower())
    except (LookupError, UnicodeDecodeError):
        return data.decode("utf-8", "replace")


def _b64(s: str) -> bytes:
    s = re.sub(r"[^A-Za-z0-9+/=]", "", s)
    try:
        return base64.b64decode(s + "=" * (-len(s) % 4))
    except ValueError:
        return b""


def _qp(s: str, header: bool) -> bytes:
    if header:
        s = s.replace("_", " ")
    s = re.sub(r"=\r?\n", "", s)
    s = re.sub(r"=([0-9A-Fa-f]{2})", lambda m: chr(int(m.group(1), 16)), s)
    return _str_to_bytes(s)


def decode_words(s: str) -> str:
    s = re.sub(r"\?=\s+=\?", "?==?", s)
    return re.sub(r"=\?([^?]+)\?([bBqQ])\?([^?]*)\?=",
                  lambda m: _decode_bytes(_b64(m.group(3)) if m.group(2).upper() == "B"
                                          else _qp(m.group(3), True), m.group(1)), s)


def _entities(s: str) -> str:
    s = (s.replace("&nbsp;", " ").replace("&lt;", "<").replace("&gt;", ">")
          .replace("&quot;", '"').replace("&#39;", "'"))
    s = re.sub(r"&#(\d+);", lambda m: chr(int(m.group(1))), s)
    s = re.sub(r"&#x([0-9a-fA-F]+);", lambda m: chr(int(m.group(1), 16)), s)
    return s.replace("&amp;", "&")


def strip_html(h: str) -> str:
    h = re.sub(r"<(style|script)\b.*?</\1>", " ", h, flags=re.I | re.S)
    h = re.sub(r"<[^>]+>", " ", h)
    return re.sub(r"\s+", " ", _entities(h)).strip()


def parse_headers(block: str) -> dict[str, list[str]]:
    headers: dict[str, list[str]] = {}
    last = None
    for line in re.split(r"\r?\n", block):
        if re.match(r"^[ \t]", line) and last:
            headers[last][-1] += " " + line.strip()
            continue
        m = re.match(r"^([A-Za-z0-9-]+):\s?(.*)$", line)
        if m:
            last = m.group(1).lower()
            headers.setdefault(last, []).append(m.group(2))
    return headers


def _param(value: str, name: str) -> str:
    m = re.search(name + r'\*?=\s*"?([^";]+)"?', value or "", re.I)
    return m.group(1).strip() if m else ""


def _split(raw: str) -> tuple[str, str]:
    m = re.search(r"\r?\n\r?\n", raw)
    return (raw[:m.start()], raw[m.end():]) if m else (raw, "")


def _walk(headers: dict, body: str, acc: dict):
    ct = headers.get("content-type", ["text/plain"])[0]
    ctype = ct.split(";")[0].strip().lower()
    disp = headers.get("content-disposition", [""])[0]
    fname = decode_words(_param(disp, "filename") or _param(ct, "name"))
    if ctype.startswith("multipart/"):
        boundary = _param(ct, "boundary")
        if not boundary:
            return
        for part in body.split("--" + boundary)[1:]:
            if part.startswith("--"):
                break
            h, b = _split(re.sub(r"^\r?\n", "", part))
            _walk(parse_headers(h), b, acc)
        return
    if fname or re.match(r"^attachment", disp, re.I):
        acc["attachments"].append(fname or "(unnamed)")
        return
    cte = headers.get("content-transfer-encoding", [""])[0].strip().lower()
    charset = _param(ct, "charset") or "utf-8"
    text = body
    if cte == "base64":
        text = _decode_bytes(_b64(body), charset)
    elif cte == "quoted-printable":
        text = _decode_bytes(_qp(body, False), charset)
    if ctype == "text/html":
        acc["html"].append(text)
    elif ctype == "text/plain":
        acc["text"].append(text)


def parse(raw: str) -> dict:
    raw = raw.lstrip("﻿")
    stripped = raw.lstrip()
    first = re.split(r"\r?\n", stripped)[0] if stripped else ""
    acc = {"text": [], "html": [], "attachments": []}
    headers: dict = {}
    if re.match(r"^[A-Za-z0-9-]+:\s", first):
        h, b = _split(stripped)
        headers = parse_headers(h)
        _walk(headers, b, acc)
    else:
        acc["text"].append(raw)
    return {"headers": headers, "has_headers": "from" in headers, **acc}


def address(value: str) -> dict:
    value = decode_words(value or "").strip()
    m = re.match(r"^(.*?)<\s*([^<>\s]+@[^<>\s]+)\s*>", value)
    name = m.group(1).strip().strip('"').strip() if m else ""
    if m:
        addr = m.group(2)
    else:
        found = re.search(r'[^\s<>"]+@[^\s<>"]+', value)
        addr = found.group(0) if found else ""
    addr = addr.lower()
    return {"name": name, "address": addr, "domain": addr.split("@")[-1] if "@" in addr else ""}


def registrable(d: str) -> str:
    p = split_domain(to_unicode(d))
    return p.registrable


# --------------------------------------------------------------------------- #
# Analysis
# --------------------------------------------------------------------------- #
@dataclass
class EmailFinding:
    kind: str
    points: int
    info: dict


@dataclass
class EmailResult:
    score: int = 0
    level: str = "NONE"
    target: str | None = None
    findings: list[EmailFinding] = field(default_factory=list)
    sender: dict = field(default_factory=dict)
    reply_to: dict = field(default_factory=dict)
    subject: str = ""
    auth: dict = field(default_factory=dict)
    links: list[dict] = field(default_factory=list)
    attachments: list[str] = field(default_factory=list)
    has_headers: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


def analyze_email(raw: str, protected: list[str], allowlist: list[str] = ()) -> EmailResult:
    msg = parse(raw)
    H = msg["headers"]
    res = EmailResult(has_headers=msg["has_headers"], attachments=msg["attachments"])
    findings = res.findings
    cand: dict = {}
    sender = address(H.get("from", [""])[0])
    reply = address(H.get("reply-to", [""])[0])
    res.sender, res.reply_to = sender, reply
    res.subject = decode_words(H.get("subject", [""])[0])

    # SPF / DKIM / DMARC
    for m in re.finditer(r"\b(spf|dkim|dmarc)=([a-z]+)",
                         H.get("authentication-results", [""])[0], re.I):
        res.auth.setdefault(m.group(1).lower(), m.group(2).lower())
    failed = [f"{k}={v}" for k, v in res.auth.items() if v in ("fail", "softfail")]
    if failed:
        findings.append(EmailFinding("auth-fail", 30, {"checks": failed}))

    # Sender domain
    from_dom = to_unicode(sender["domain"]) if sender["domain"] else ""
    if from_dom:
        r = analyze(from_dom, protected, allowlist)
        if not r.official and r.score > 0:
            findings.append(EmailFinding("sender-lookalike", min(60, r.score),
                                         {"domain": r.unicode, "target": r.target}))
            cand["sender"] = r.target

    # Display name claiming a brand
    if sender["name"] and from_dom:
        norm = re.sub(r"[\s.,'\"()\[\]|:!]", "", skeleton(sender["name"]))
        words = [skeleton(w) for w in re.split(r"[\W_]+", sender["name"].lower()) if w]
        for p in protected:
            core = skeleton(split_domain(p).core)
            if len(core) >= 5:
                claims = core in norm or (len(norm) >= 6 and core.startswith(norm))
            else:
                claims = len(core) >= 3 and core in words
            if claims and not (from_dom == p or from_dom.endswith("." + p)):
                findings.append(EmailFinding("display-spoof", 45, {
                    "name": sender["name"], "brand": p, "domain": from_dom}))
                if from_dom in FREEMAIL:
                    findings.append(EmailFinding("freemail", 15, {"domain": from_dom}))
                cand["display"] = p
                break

    # Reply-To elsewhere
    if reply["domain"] and from_dom and registrable(reply["domain"]) != registrable(from_dom):
        findings.append(EmailFinding("reply-to", 25 if reply["domain"] in FREEMAIL else 20,
                                     {"reply": reply["address"], "from": sender["address"]}))

    # Links
    seen = set()

    def add(href: str, shown: str):
        if not re.match(r"^https?://", href, re.I) or href in seen:
            return
        seen.add(href)
        r = analyze(href, protected, allowlist)
        res.links.append({"href": href, "shown": shown, "host": r.unicode,
                          "score": 0 if r.official else r.score,
                          "level": "OFFICIAL" if r.official else r.level, "target": r.target})

    for h in msg["html"]:
        for m in re.finditer(r"""<a\b[^>]*?href\s*=\s*(["'])(.*?)\1[^>]*>(.*?)</a>""", h, re.I | re.S):
            add(_entities(m.group(2)).strip(), strip_html(m.group(3)))
    for t in msg["text"]:
        for m in re.finditer(r"""(?:https?://|www\.)[^\s<>"')\]]+""", t, re.I):
            url = re.sub(r"[.,;:!?]+$", "", m.group(0))
            add(re.sub(r"^www\.", "http://www.", url, flags=re.I), "")

    risky_links = sorted((l for l in res.links if l["level"] != "OFFICIAL"),
                         key=lambda l: -l["score"])
    if risky_links and risky_links[0]["score"] >= 30:
        worst = risky_links[0]
        findings.append(EmailFinding("bad-link", min(60, worst["score"]),
                                     {"host": worst["host"], "target": worst["target"]}))
        cand["link"] = worst["target"]
    for l in res.links:
        m = re.match(r"^(?:https?://)?((?:(?:[^\W_]|-)+\.)+[^\W\d_]{2,})(?:[/\s]|$)",
                     l["shown"].strip())
        if m and registrable(m.group(1)) != registrable(l["host"]):
            findings.append(EmailFinding("link-mismatch", 40,
                                         {"shown": m.group(1).lower(), "real": l["host"]}))
            break
    if any(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", l["host"]) for l in res.links):
        findings.append(EmailFinding("ip-link", 30, {}))

    # Pressure words
    full = (res.subject + " " + " ".join(msg["text"]) + " "
            + " ".join(strip_html(h) for h in msg["html"])).lower()
    words = [w for w in PRESSURE if w in full]
    if words:
        findings.append(EmailFinding("pressure", min(20, 5 * len(words)), {"words": words}))

    # Attachments
    risky, att_pts = [], 0
    for name in msg["attachments"]:
        parts = name.lower().split(".")
        ext = parts.pop() if len(parts) > 1 else ""
        pts = BAD_EXT.get(ext, 0)
        if pts >= 35 and len(parts) > 1 and parts[-1] in DECOY_EXT:
            pts += 10                                  # invoice.pdf.html
        if pts:
            risky.append(name)
            att_pts = max(att_pts, pts)
    if risky:
        findings.append(EmailFinding("attachment", att_pts, {"files": risky}))

    res.target = cand.get("sender") or cand.get("link") or cand.get("display")
    res.score = min(100, sum(f.points for f in findings))
    res.level = ("HIGH" if res.score >= 60 else "MEDIUM" if res.score >= 30
                 else "LOW" if res.score > 0 else "NONE")
    return res


# --------------------------------------------------------------------------- #
# Human-readable reasons (English) for the command line
# --------------------------------------------------------------------------- #
def describe(f: EmailFinding) -> str:
    i = f.info
    return {
        "auth-fail": lambda: "Failed sender authentication: " + ", ".join(i["checks"]),
        "sender-lookalike": lambda: f"Sender domain {i['domain']} imitates {i['target']}",
        "display-spoof": lambda: f"Display name \"{i['name']}\" claims {i['brand']} but mail comes from {i['domain']}",
        "freemail": lambda: f"A brand writing from a free mailbox ({i['domain']})",
        "reply-to": lambda: f"Replies go to {i['reply']}, not {i['from']}",
        "bad-link": lambda: f"Link to {i['host']}" + (f", imitating {i['target']}" if i.get("target") else ""),
        "link-mismatch": lambda: f"Link text shows {i['shown']} but opens {i['real']}",
        "ip-link": lambda: "Link points to a bare IP address",
        "pressure": lambda: "Pressure words: " + ", ".join(i["words"]),
        "attachment": lambda: "Risky attachment: " + ", ".join(i["files"]),
    }.get(f.kind, lambda: f.kind)()
