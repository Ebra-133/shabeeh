import unittest

from shabeeh.detector import (analyze, edit_distance, skeleton, split_domain,
                              to_unicode)

PROTECTED = [to_unicode(d) for d in [
    "paypal.com", "apple.com", "google.com", "microsoft.com",
    "alrajhibank.com.sa", "absher.sa", "aramex.com", "noon.com", "stc.com.sa",
    "الراجحي.السعودية",
]]


def kinds(result):
    return {f.kind for f in result.findings}


class TestHelpers(unittest.TestCase):
    def test_punycode_decoding(self):
        self.assertEqual(to_unicode("xn--pple-43d.com"), "аpple.com")

    def test_url_is_cleaned(self):
        self.assertEqual(to_unicode("https://PayPal.com/login?x=1"), "paypal.com")

    def test_split_multi_label_suffix(self):
        p = split_domain("online.alrajhibank.com.sa")
        self.assertEqual((p.core, p.suffix, p.subdomains),
                         ("alrajhibank", "com.sa", ["online"]))

    def test_skeleton_latin(self):
        self.assertEqual(skeleton("paypa1"), skeleton("paypal"))
        self.assertEqual(skeleton("rnicrosoft"), skeleton("microsoft"))

    def test_skeleton_arabic(self):
        self.assertEqual(skeleton("الراجحى"), skeleton("الراجحي"))   # ى / ي
        self.assertEqual(skeleton("الراجحی"), skeleton("الراجحي"))   # ی / ي
        self.assertEqual(skeleton("الراجـحي"), skeleton("الراجحي"))  # tatweel
        self.assertEqual(skeleton("مدرسة"), skeleton("مدرسه"))       # ة / ه
        self.assertEqual(skeleton("بنك٤"), skeleton("بنك۴"))         # digits

    def test_transposition_is_one_edit(self):
        self.assertEqual(edit_distance("bank", "bnak"), 1)


class TestDetection(unittest.TestCase):
    def test_official_domain_is_safe(self):
        r = analyze("www.paypal.com", PROTECTED)
        self.assertTrue(r.official)
        self.assertEqual(r.score, 0)

    def test_cyrillic_homoglyph(self):
        r = analyze("xn--pple-43d.com", PROTECTED)
        self.assertEqual(r.level, "HIGH")
        self.assertEqual(r.target, "apple.com")
        self.assertIn("mixed-scripts", kinds(r))

    def test_digit_homoglyph(self):
        r = analyze("paypa1.com", PROTECTED)
        self.assertIn("homoglyph", kinds(r))

    def test_invisible_char(self):
        r = analyze("pay​pal.com", PROTECTED)
        self.assertEqual(r.level, "HIGH")
        self.assertIn("invisible-chars", kinds(r))

    def test_typosquat(self):
        self.assertIn("typosquat", kinds(analyze("arammex.com", PROTECTED)))
        self.assertIn("typosquat", kinds(analyze("alrajhibnak.com.sa", PROTECTED)))

    def test_tld_swap(self):
        self.assertIn("tld-swap", kinds(analyze("alrajhibank.net", PROTECTED)))

    def test_combosquat_with_keywords(self):
        r = analyze("absher-update.net", PROTECTED)
        self.assertEqual(r.target, "absher.sa")
        self.assertIn("combosquat", kinds(r))
        self.assertIn("phishing-keywords", kinds(r))

    def test_at_sign_trick(self):
        r = analyze("https://paypal.com@evil-login.com/x", PROTECTED)
        self.assertEqual(r.unicode, "evil-login.com")
        self.assertIn("at-trick", kinds(r))
        self.assertEqual(r.target, "paypal.com")
        self.assertEqual(r.level, "HIGH")

    def test_subdomain_abuse(self):
        r = analyze("alrajhibank.com.sa.verify-now.xyz", PROTECTED)
        self.assertIn("subdomain-abuse", kinds(r))

    def test_arabic_alef_maksura(self):
        r = analyze("الراجحى.السعودية", PROTECTED)
        self.assertEqual(r.level, "HIGH")
        self.assertEqual(r.target, "الراجحي.السعودية")

    def test_arabic_persian_yeh(self):
        r = analyze("الراجحی.السعودية", PROTECTED)
        self.assertIn("persian-variant", kinds(r))
        self.assertIn("homoglyph", kinds(r))

    def test_arabic_punycode_input(self):
        puny = "الراجحى.السعودية".encode("idna").decode()
        self.assertTrue(puny.startswith("xn--"))
        self.assertEqual(analyze(puny, PROTECTED).level, "HIGH")

    def test_unrelated_domains_are_clean(self):
        for d in ["example.org", "wikipedia.org", "bestcar.com", "applebees.com"]:
            self.assertEqual(analyze(d, PROTECTED).score, 0, d)


class TestFalsePositives(unittest.TestCase):
    """Real false alarms seen during live monitoring, kept as regressions."""

    def test_short_brand_typo_is_ignored(self):
        self.assertEqual(analyze("moon.church", PROTECTED).score, 0)

    def test_short_brand_combo_without_bait_is_ignored(self):
        self.assertEqual(analyze("stc-plumblng.com", PROTECTED).score, 0)

    def test_short_brand_combo_with_bait_is_flagged(self):
        r = analyze("stc-pay-verify.com", PROTECTED)
        self.assertEqual(r.target, "stc.com.sa")
        self.assertGreaterEqual(r.score, 30)

    def test_brand_plus_neutral_word_is_low(self):
        r = analyze("ze0.graphql.fabric.microsoft-int.com", PROTECTED)
        self.assertEqual(r.level, "LOW")

    def test_real_catch_still_flagged(self):
        r = analyze("www.alrajhibwank.ph", PROTECTED)
        self.assertEqual(r.target, "alrajhibank.com.sa")
        self.assertEqual(r.level, "MEDIUM")


if __name__ == "__main__":
    unittest.main()
