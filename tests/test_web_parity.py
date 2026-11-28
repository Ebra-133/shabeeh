"""The browser engine (web/engine.js) must give the same results as Python."""
import json
import shutil
import subprocess
import unittest
from pathlib import Path

from shabeeh.detector import analyze, load_protected

ROOT = Path(__file__).resolve().parent.parent
DOMAINS = ["xn--pple-43d.com", "paypa1.com", "rnicrosoft.com", "pay​pal.com",
           "alrajhibnak.com.sa", "alrajhibank.com", "absher-update.net",
           "alrajhibank.com.sa.verify-now.xyz", "https://paypal.com@evil-login.com",
           "الراجحى.السعودية", "الراجحی.السعودية", "الراجـحي.السعودية",
           "moon.church", "stc-plumblng.com", "www.paypal.com", "example.org"]
NAMES = {"invisible-chars": "invisible", "persian-variant": "persian",
         "subdomain-abuse": "subdomain", "phishing-keywords": "keywords"}
JS = """
const S = require(process.argv[1]); const [prot, doms] = JSON.parse(process.argv[2]);
console.log(JSON.stringify(doms.map(d => { const r = S.analyze(d, prot.map(S.toUnicode));
  return [r.score, r.target, r.findings.map(f => f.kind + ":" + f.pts).sort()]; })));
"""


@unittest.skipUnless(shutil.which("node"), "Node.js not installed")
class TestWebParity(unittest.TestCase):
    def test_same_results(self):
        prot = load_protected(ROOT / "protected_domains.txt")
        out = subprocess.run(["node", "-e", JS, str(ROOT / "web" / "engine.js"),
                              json.dumps([prot, DOMAINS])],
                             capture_output=True, text=True, check=True).stdout
        for d, js in zip(DOMAINS, json.loads(out)):
            r = analyze(d, prot)
            py = [r.score, r.target,
                  sorted(NAMES.get(f.kind, f.kind) + ":" + str(f.points) for f in r.findings)]
            self.assertEqual(py, js, d)


class TestExtensionEngine(unittest.TestCase):
    def test_extension_uses_same_engine(self):
        web = (ROOT / "web" / "engine.js").read_text(encoding="utf-8")
        ext = (ROOT / "extension" / "engine.js").read_text(encoding="utf-8")
        self.assertEqual(web, ext, "run: python web/build.py")


ENRICH_JS = """
const S = require(process.argv[1]); const cases = JSON.parse(process.argv[2]);
console.log(JSON.stringify(cases.map(([d, listed, age]) => { const r = S.enrich(S.analyze(d, ["paypal.com"]), {listed, ageDays: age});
  return [r.score, r.level, r.findings.map(f => f.kind + ":" + f.pts)]; })));
"""


@unittest.skipUnless(shutil.which("node"), "Node.js not installed")
class TestEnrichParity(unittest.TestCase):
    def test_online_scoring_matches(self):
        from shabeeh.detector import enrich
        cases = [["evil.xyz", True, 2], ["evil.xyz", False, 45], ["evil.xyz", False, 400],
                 ["paypa1.com", False, 10], ["www.paypal.com", True, 1], ["paypal-login.top", True, None]]
        out = subprocess.run(["node", "-e", ENRICH_JS, str(ROOT / "web" / "engine.js"), json.dumps(cases)],
                             capture_output=True, text=True, check=True).stdout
        for (d, listed, age), js in zip(cases, json.loads(out)):
            r = enrich(analyze(d, ["paypal.com"]), listed=listed, age_days=age)
            self.assertEqual([r.score, r.level, [f"{NAMES.get(f.kind, f.kind)}:{f.points}" for f in r.findings]], js, d)
