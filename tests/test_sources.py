import json
import unittest
from datetime import datetime, timezone

from shabeeh.monitor import SeenCache
from shabeeh.sources import (clean_domain, domains_from_certstream_message,
                             hunt_keywords, parse_crtsh_json)


class TestSources(unittest.TestCase):
    def test_clean_domain(self):
        self.assertEqual(clean_domain("*.Example.COM."), "example.com")
        self.assertIsNone(clean_domain("admin@example.com"))
        self.assertIsNone(clean_domain("localhost"))

    def test_full_certstream_message(self):
        msg = json.dumps({"message_type": "certificate_update", "data": {
            "leaf_cert": {"all_domains": ["*.paypa1.com", "paypa1.com"]}}})
        self.assertEqual(domains_from_certstream_message(msg),
                         ["paypa1.com", "paypa1.com"])

    def test_domains_only_message(self):
        msg = json.dumps({"message_type": "dns_entries", "data": ["a.example.com"]})
        self.assertEqual(domains_from_certstream_message(msg), ["a.example.com"])

    def test_heartbeat_and_garbage_are_ignored(self):
        self.assertEqual(domains_from_certstream_message('{"message_type":"heartbeat"}'), [])
        self.assertEqual(domains_from_certstream_message("not json"), [])

    def test_parse_crtsh_filters_by_date(self):
        payload = json.dumps([
            {"name_value": "absher-login.com\n*.absher-login.com",
             "entry_timestamp": "2026-11-20T10:00:00.000"},
            {"name_value": "old-absher.com",
             "entry_timestamp": "2020-01-01T00:00:00"},
        ])
        since = datetime(2026, 11, 1, tzinfo=timezone.utc)
        self.assertEqual(parse_crtsh_json(payload, since), {"absher-login.com"})

    def test_hunt_keywords_skip_short_and_arabic(self):
        kws = hunt_keywords(["paypal.com", "stc.com.sa", "الراجحي.السعودية",
                             "alrajhibank.com.sa"])
        self.assertEqual(kws, ["paypal", "alrajhibank"])

    def test_seen_cache(self):
        c = SeenCache(size=2)
        self.assertTrue(c.add("a"))
        self.assertFalse(c.add("a"))
        c.add("b"); c.add("c")          # "a" is evicted
        self.assertTrue(c.add("a"))


if __name__ == "__main__":
    unittest.main()


class TestMonitorDedup(unittest.TestCase):
    def test_one_alert_per_registrable_domain(self):
        import asyncio
        from shabeeh.monitor import AlertWriter, run_monitor

        async def source():
            for d in ["a.paypal.evil-login.com", "b.paypal.evil-login.com",
                      "c.paypal.evil-login.com", "paypa1.com"]:
                yield d

        alerts = []
        asyncio.run(run_monitor(source(), ["paypal.com"], [], 30, alerts.append,
                                AlertWriter(None), "test", stats_every=999))
        self.assertEqual([r.unicode for r in alerts],
                         ["a.paypal.evil-login.com", "paypa1.com"])
