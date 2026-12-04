import unittest

from backend.url_risk import classify


class BrandRuleTests(unittest.TestCase):
    def test_service_domains_and_unrelated_words(self):
        for host in ("accounts.google.com", "fonts.googleapis.com", "www.gstatic.com",
                     "lh3.googleusercontent.com", "www.google.ru", "www.google.co.uk",
                     "pineapple.test"):
            with self.subTest(host=host):
                self.assertEqual(classify("https://" + host + "/")[1]["score"], 0)

    def test_lookalikes_and_foreign_suffixes(self):
        for host in ("google-login.test", "accounts.google.com.example.test",
                     "fonts.googleapis.com.example.test", "paypa1.test", "gооgle.test"):
            with self.subTest(host=host):
                self.assertGreaterEqual(classify("https://" + host)[1]["score"], 3)

    def test_other_indicators_still_apply_to_service_domains(self):
        self.assertGreater(classify("https://user@fonts.googleapis.com/")[1]["score"], 0)
