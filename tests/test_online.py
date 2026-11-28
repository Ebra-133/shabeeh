"""Online checks against a local fake RDAP registry and fake feeds (no internet)."""
import json
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from shabeeh import online
from shabeeh.detector import analyze, enrich, is_listed

NOW = datetime(2026, 11, 28, tzinfo=timezone.utc)


class FakeInternet(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send_json(self, obj, ctype="application/rdap+json"):
        body = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        port = self.server.server_address[1]
        if self.path == "/bootstrap.json":
            self.send_json({"services": [[["com", "net"], [f"http://127.0.0.1:{port}/rdap/"]]]}, "application/json")
        elif self.path == "/rdap/domain/paypa1-login.com":
            self.send_json({"events": [{"eventAction": "registration", "eventDate": "2026-11-25T08:00:00Z"},
                                       {"eventAction": "expiration", "eventDate": "2027-11-25T08:00:00Z"}]})
        elif self.path == "/rdap/domain/example.net":
            self.send_json({"events": [{"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"}]})
        elif self.path == "/mirror.txt":
            self.send_response(200); self.end_headers()
            self.wfile.write(b"# phishing domains\nevil-bank.xyz\n0.0.0.0 alrajhi-verify.top\n")
        elif self.path == "/openphish.txt":
            self.send_response(200); self.end_headers()
            self.wfile.write(b"https://www.secure-paypa1.com/login\nhttp://185.2.3.4/x\n")
        else:
            self.send_response(404); self.end_headers()


class TestOnline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeInternet)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        cls.saved = (online.RDAP_BOOTSTRAP, online.RDAP_FALLBACK, dict(online.FEEDS), online.CACHE)
        online.RDAP_BOOTSTRAP = base + "/bootstrap.json"
        online.RDAP_FALLBACK = base + "/nothing/"
        online.FEEDS.clear()
        online.FEEDS.update({"mirror": base + "/mirror.txt", "openphish": base + "/openphish.txt"})
        online.CACHE = Path(tempfile.mkdtemp())
        online._bootstrap = None

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        online.RDAP_BOOTSTRAP, online.RDAP_FALLBACK, feeds, online.CACHE = cls.saved
        online.FEEDS.clear(); online.FEEDS.update(feeds)
        online._bootstrap = None

    def test_domain_age(self):
        self.assertEqual(online.domain_age_days("login.paypa1-login.com", now=NOW), 2)
        self.assertGreater(online.domain_age_days("example.net", now=NOW), 10000)
        self.assertIsNone(online.domain_age_days("unknown.org", now=NOW))

    def test_blocklist(self):
        bl = online.load_blocklist(refresh=True, verbose=False)
        self.assertEqual(bl, {"evil-bank.xyz", "alrajhi-verify.top", "secure-paypa1.com"})
        self.assertTrue(is_listed("www.login.evil-bank.xyz", bl))
        self.assertFalse(is_listed("evil-bank.xyz.example.com", bl))

    def test_enrich_scores(self):
        r = analyze("evil-bank.xyz", ["paypal.com"])
        self.assertEqual(r.score, 0)
        e = enrich(r, listed=True, age_days=2)
        self.assertEqual((e.score, e.level), (100, "HIGH"))
        self.assertEqual([f.kind for f in e.findings], ["blocklisted", "new-domain"])
        self.assertEqual(enrich(r, age_days=60).score, 15)
        self.assertEqual(enrich(r, age_days=400).score, 0)

    def test_official_is_never_enriched(self):
        r = analyze("www.paypal.com", ["paypal.com"])
        self.assertIs(enrich(r, listed=True, age_days=1), r)


if __name__ == "__main__":
    unittest.main()
