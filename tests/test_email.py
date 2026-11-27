import glob
import json
import shutil
import subprocess
import unittest
from pathlib import Path

from shabeeh.detector import load_protected
from shabeeh.email_check import analyze_email, decode_words, parse

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples" / "emails"
PROTECTED = load_protected(ROOT / "protected_domains.txt")
ALLOW = load_protected(ROOT / "allowlist.txt")


def check(name):
    return analyze_email((SAMPLES / name).read_text(encoding="utf-8"), PROTECTED, ALLOW)


def kinds(r):
    return {f.kind for f in r.findings}


class TestEmailParsing(unittest.TestCase):
    def test_rfc2047_arabic(self):
        self.assertEqual(decode_words("=?utf-8?b?2YXYtdix2YEg2KfZhNix2KfYrNit2Yo=?="), "مصرف الراجحي")

    def test_multipart_base64_and_qp(self):
        msg = parse((SAMPLES / "arabic_bank_phish.eml").read_text(encoding="utf-8"))
        self.assertTrue(msg["has_headers"])
        self.assertIn("تم إيقاف بطاقتك", msg["text"][0])
        self.assertIn("<a href=", msg["html"][0])

    def test_pasted_body_without_headers(self):
        msg = parse("حسابك موقوف https://absher-update.net")
        self.assertFalse(msg["has_headers"])


class TestEmailDetection(unittest.TestCase):
    def test_arabic_bank_phish(self):
        r = check("arabic_bank_phish.eml")
        self.assertEqual(r.level, "HIGH")
        self.assertTrue({"auth-fail", "display-spoof", "reply-to", "link-mismatch"} <= kinds(r))

    def test_paypal_phish(self):
        r = check("paypal_limited_phish.eml")
        self.assertEqual(r.target, "paypal.com")
        self.assertTrue({"sender-lookalike", "ip-link", "attachment"} <= kinds(r))
        self.assertEqual(r.attachments, ["invoice.pdf.html"])

    def test_freemail_brand(self):
        r = check("absher_gmail_phish.eml")
        self.assertEqual(r.target, "absher.sa")
        self.assertIn("freemail", kinds(r))

    def test_genuine_email_is_clean(self):
        r = check("paypal_genuine.eml")
        self.assertEqual(r.score, 0)
        self.assertEqual(r.auth, {"spf": "pass", "dkim": "pass", "dmarc": "pass"})

    def test_pasted_text(self):
        r = check("pasted_body.txt")
        self.assertFalse(r.has_headers)
        self.assertIn("bad-link", kinds(r))


JS = """
global.Shabeeh = require(process.argv[1]); const E = require(process.argv[2]); const fs = require("fs");
const [prot, allow, files] = JSON.parse(process.argv[3]);
console.log(JSON.stringify(files.map(f => { const r = E.analyzeEmail(fs.readFileSync(f, "utf8"), prot, allow);
  return [r.score, r.target, r.findings.map(x => [x.kind, x.pts, x.info]), r.links.map(l => [l.href, l.host, l.score])]; })));
"""


@unittest.skipUnless(shutil.which("node"), "Node.js not installed")
class TestEmailParity(unittest.TestCase):
    def test_same_results_as_javascript(self):
        files = sorted(glob.glob(str(SAMPLES / "*")))
        out = subprocess.run(["node", "-e", JS, str(ROOT / "web" / "engine.js"),
                              str(ROOT / "web" / "email.js"), json.dumps([PROTECTED, ALLOW, files])],
                             capture_output=True, text=True, check=True).stdout
        for f, js in zip(files, json.loads(out)):
            r = analyze_email(Path(f).read_text(encoding="utf-8"), PROTECTED, ALLOW)
            py = [r.score, r.target, [[x.kind, x.points, x.info] for x in r.findings],
                  [[l["href"], l["host"], l["score"]] for l in r.links]]
            self.assertEqual(py, js, f)


if __name__ == "__main__":
    unittest.main()
