"""
Shabeeh detection engine.

analyze(domain, protected) -> Result with a 0-100 risk score, the brand it most
likely imitates, and a list of human-readable findings.
"""

from __future__ import annotations

import codecs
import re
import unicodedata
from functools import lru_cache
from dataclasses import dataclass, field, asdict
from pathlib import Path

from . import confusables as cf

# Public suffixes with two labels that are common in the Gulf (extend as needed).
MULTI_LABEL_SUFFIXES = {
    "com.sa", "gov.sa", "net.sa", "org.sa", "edu.sa", "med.sa", "sch.sa",
    "co.ae", "gov.ae", "ac.ae", "net.ae", "org.ae",
    "com.kw", "gov.kw", "edu.kw", "com.qa", "gov.qa", "edu.qa",
    "com.bh", "gov.bh", "com.om", "gov.om", "co.om",
    "com.eg", "gov.eg", "com.jo", "gov.jo",
    "co.uk", "org.uk", "gov.uk", "com.au", "com.my", "gov.my",
}

# Words phishers bolt onto a brand name. English + Arabic.
PHISHING_KEYWORDS = {
    "login", "signin", "secure", "security", "update", "verify", "verification",
    "account", "support", "help", "service", "billing", "payment", "pay",
    "confirm", "auth", "wallet", "refund", "reward", "gift", "bonus", "online",
    "portal", "app", "customer", "alert", "unlock", "track", "delivery",
    "تحديث", "دخول", "تسجيل", "حساب", "تفعيل", "تحقق", "دفع", "خدمة", "بنك",
}


# --------------------------------------------------------------------------- #
# Data model
# --------------------------------------------------------------------------- #
@dataclass
class Finding:
    kind: str
    points: int
    detail: str


@dataclass
class Result:
    domain: str            # as received
    unicode: str           # decoded / normalised form
    score: int = 0
    level: str = "NONE"
    target: str | None = None
    official: bool = False
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class DomainParts:
    full: str
    subdomains: list[str]
    core: str      # the label people actually read, e.g. "alrajhibank"
    suffix: str    # "com.sa"

    @property
    def registrable(self) -> str:
        return f"{self.core}.{self.suffix}" if self.suffix else self.core


# --------------------------------------------------------------------------- #
# Normalisation helpers
# --------------------------------------------------------------------------- #
def to_unicode(domain: str) -> str:
    """Lower-case, strip, and decode any punycode (xn--) labels."""
    domain = domain.strip().strip(".").lower()
    domain = re.sub(r"^[a-z]+://", "", domain)
    domain = re.split(r"[/?#]", domain)[0]
    domain = domain.rsplit("@", 1)[-1].split(":")[0].strip(".")
    labels = []
    for label in domain.split("."):
        if label.startswith("xn--"):
            try:
                label = codecs.decode(label[4:].encode("ascii"), "punycode")
            except Exception:
                pass  # leave invalid punycode as-is; it is suspicious anyway
        labels.append(label)
    return ".".join(labels)


@lru_cache(maxsize=4096)
def split_domain(domain: str) -> DomainParts:
    labels = [l for l in domain.split(".") if l]
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_LABEL_SUFFIXES:
        return DomainParts(domain, labels[:-3], labels[-3], ".".join(labels[-2:]))
    if len(labels) >= 2:
        return DomainParts(domain, labels[:-2], labels[-2], labels[-1])
    return DomainParts(domain, [], labels[0] if labels else "", "")


def strip_invisible(text: str) -> str:
    return "".join(
        ch for ch in text
        if ch not in cf.INVISIBLE_CHARS and ch != cf.TATWEEL
        and not cf.is_arabic_diacritic(ch)
    )


@lru_cache(maxsize=65536)
def skeleton(text: str) -> str:
    """Collapse lookalike characters so visually identical strings match."""
    text = unicodedata.normalize("NFKC", text).lower()
    text = strip_invisible(text)
    text = "".join(cf.CHAR_MAP.get(ch, ch) for ch in text)
    text = "".join(cf.ASCII_LOOKALIKES.get(ch, ch) for ch in text)
    for seq, repl in cf.MULTI_CHAR_LOOKALIKES:
        text = text.replace(seq, repl)
    text = text.replace("-", "").replace("_", "")
    return text


def char_script(ch: str) -> str | None:
    if not ch.isalpha():
        return None
    name = unicodedata.name(ch, "")
    return name.split(" ")[0] if name else "UNKNOWN"


def digit_system(ch: str) -> str | None:
    cp = ord(ch)
    if "0" <= ch <= "9":
        return "ASCII"
    if 0x0660 <= cp <= 0x0669:
        return "ARABIC-INDIC"
    if 0x06F0 <= cp <= 0x06F9:
        return "PERSIAN"
    return None


def edit_distance(a: str, b: str) -> int:
    """Damerau-Levenshtein (optimal string alignment): swapping two adjacent
    letters ("bnak" vs "bank") counts as ONE edit, like a real typo."""
    if a == b:
        return 0
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = a[i - 1] != b[j - 1]
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[-1][-1]


# --------------------------------------------------------------------------- #
# Checks
# --------------------------------------------------------------------------- #
def userinfo_part(raw: str) -> str | None:
    """'https://paypal.com@evil.com' opens evil.com: the part before @ is ignored."""
    auth = re.split(r"[/?#]", re.sub(r"^[a-z]+://", "", raw.strip(), flags=re.I))[0]
    return auth.rsplit("@", 1)[0] if "@" in auth else None


def structural_checks(raw: str, decoded: str) -> list[Finding]:
    """Red flags that do not depend on which brand is being imitated."""
    out: list[Finding] = []

    if "xn--" in raw.lower():
        out.append(Finding("punycode", 10,
                           f"Uses punycode; real form is '{decoded}'"))

    hidden = [f"U+{ord(c):04X}" for c in decoded if c in cf.INVISIBLE_CHARS]
    if hidden:
        out.append(Finding("invisible-chars", 40,
                           "Contains invisible characters: " + ", ".join(hidden)))

    for label in decoded.split("."):
        scripts = {s for s in map(char_script, label) if s}
        if len(scripts) > 1:
            out.append(Finding("mixed-scripts", 35,
                               f"Label '{label}' mixes alphabets: "
                               + ", ".join(sorted(scripts))))
        digits = {d for d in map(digit_system, label) if d}
        if len(digits) > 1:
            out.append(Finding("mixed-digits", 25,
                               f"Label '{label}' mixes digit systems: "
                               + ", ".join(sorted(digits))))
        if cf.TATWEEL in label:
            out.append(Finding("tatweel", 15,
                               f"Label '{label}' contains tatweel (ـ) stretching"))
        persian = sorted({c for c in label if c in cf.PERSIAN_VARIANT_LETTERS})
        if persian and "ARABIC" in scripts:
            out.append(Finding("persian-variant", 15,
                               f"Label '{label}' uses Persian/Urdu letter forms: "
                               + " ".join(persian)))
    return out


def keyword_bonus(text: str) -> tuple[int, list[str]]:
    tokens = set(re.split(r"[-_.\d]+", text))
    hits = sorted(k for k in PHISHING_KEYWORDS
                  if k in tokens or (len(k) >= 5 and k in text))
    return min(15, 5 * len(hits)), hits


def match_target(cand: DomainParts, prot: DomainParts) -> Finding | None:
    """Return the strongest impersonation finding of cand against one brand."""
    c_core, p_core = cand.core, prot.core
    c_skel, p_skel = skeleton(c_core), skeleton(p_core)
    best: Finding | None = None

    def keep(f: Finding):
        nonlocal best
        if best is None or f.points > best.points:
            best = f

    if c_skel and c_skel == p_skel:
        if c_core != p_core:
            keep(Finding("homoglyph", 60,
                         f"'{c_core}' is visually identical to '{p_core}'"))
        elif cand.suffix != prot.suffix:
            keep(Finding("tld-swap", 35,
                         f"Same name as {prot.registrable} but ends in "
                         f".{cand.suffix}"))
    elif len(p_skel) >= 5:  # short names: one edit makes another real word
        dist = edit_distance(c_skel, p_skel)
        if dist == 1:
            keep(Finding("typosquat", 45,
                         f"'{c_core}' is one character away from '{p_core}'"))
        elif dist == 2 and len(p_skel) >= 8:
            keep(Finding("typosquat", 30,
                         f"'{c_core}' is two characters away from '{p_core}'"))

    # Brand name embedded with extra words: alrajhibank-login.com
    tokens = {skeleton(t) for t in re.split(r"[-_]", c_core) if t}
    if c_skel != p_skel and len(p_skel) >= 3 and (
            p_skel in tokens or (len(p_skel) >= 6 and p_skel in c_skel)):
        keep(Finding("combosquat", 35,
                     f"Embeds the brand '{p_core}' inside '{c_core}'"))

    # Brand used as a subdomain of someone else's domain:
    # alrajhibank.com.sa.verify-now.xyz
    sub_skel = [skeleton(s) for s in cand.subdomains]
    if len(p_skel) >= 3 and p_skel in sub_skel and c_skel != p_skel:
        keep(Finding("subdomain-abuse", 45,
                     f"Puts '{p_core}' in the subdomain of {cand.registrable}"))
    return best


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #
def load_protected(path: str | Path) -> list[str]:
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    return [to_unicode(l) for l in (x.split("#")[0].strip() for x in lines) if l]


def level_for(score: int) -> str:
    if score >= 60:
        return "HIGH"
    if score >= 30:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "NONE"


def analyze(domain: str, protected: list[str],
            allowlist: list[str] = ()) -> Result:
    decoded = to_unicode(domain)
    result = Result(domain=domain, unicode=decoded)

    # 1) Official / allow-listed domain or one of its subdomains -> safe.
    for p in list(protected) + list(allowlist):
        if decoded == p or decoded.endswith("." + p):
            result.official, result.target = True, p
            return result

    # 2) Generic red flags.
    findings = structural_checks(domain, decoded)
    fake = userinfo_part(domain)
    at_brand = None
    if fake:
        fu = to_unicode(fake)
        at_brand = next((p for p in protected
                         if fu == p or fu.endswith("." + p)), None)
        findings.append(Finding("at-trick", 60 if at_brand else 40,
                                f"Text before '@' ({fake}) is ignored; "
                                f"the link really opens {decoded}"))

    # 3) Which brand does it imitate best?
    cand = split_domain(decoded)  # keep hidden chars: skeleton() removes them
    best: Finding | None = None
    for p in protected:
        f = match_target(cand, split_domain(p))
        if f and (best is None or f.points > best.points):
            best, result.target = f, p

    if best:
        bonus, words = keyword_bonus(decoded)
        if best.kind == "combosquat" and not words:
            # A brand name plus neutral words ("microsoft-int", "paypalcasino")
            # is often the company itself or a harmless business. Without bait
            # words it is only LOW risk; very short brands ("stc") are skipped.
            if len(split_domain(result.target).core) <= 3:
                best, result.target = None, None
            else:
                best.points = 25
        if best:
            findings.append(best)
        if best and bonus:
            findings.append(Finding("phishing-keywords", bonus,
                                    "Bait words: " + ", ".join(words)))
    if at_brand and not best:
        result.target = at_brand
    if not best and not at_brand:
        # Structural flags with no brand match are only mildly suspicious.
        for f in findings:
            f.points = f.points // 2

    result.findings = findings
    result.score = min(100, sum(f.points for f in findings))
    result.level = level_for(result.score)
    return result


# --------------------------------------------------------------------------- #
# Online evidence (see shabeeh/online.py) - mirrors enrich() in web/engine.js
# --------------------------------------------------------------------------- #
def is_listed(host: str, blocklist: set[str]) -> bool:
    """Is the host, or one of its parent domains, on a phishing blocklist?"""
    if not blocklist:
        return False
    labels = re.sub(r"^www\.", "", to_unicode(host)).split(".")
    return any(".".join(labels[i:]) in blocklist for i in range(len(labels) - 1))


def enrich(r: Result, listed: bool = False, age_days: int | None = None) -> Result:
    """Return a copy of r with blocklist / domain-age findings added."""
    if r.official:
        return r
    out = Result(domain=r.domain, unicode=r.unicode, target=r.target,
                 findings=[Finding(f.kind, f.points, f.detail) for f in r.findings])
    if listed:
        out.findings.append(Finding("blocklisted", 80, "Listed as a known phishing site"))
    if age_days is not None and age_days >= 0:
        if age_days < 30:
            out.findings.append(Finding("new-domain", 30, f"Registered {age_days} days ago"))
        elif age_days < 90:
            out.findings.append(Finding("new-domain", 15, f"Registered {age_days} days ago"))
    out.score = min(100, sum(f.points for f in out.findings))
    out.level = level_for(out.score)
    return out
