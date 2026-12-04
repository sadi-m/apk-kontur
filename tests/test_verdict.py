import io
import unittest
import zipfile
from unittest.mock import patch

from backend.scanner import analyze


def sample_apk(text, extra=b""):
    fixture = io.BytesIO()
    with zipfile.ZipFile(fixture, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"")
        archive.writestr("assets/links.txt", text)
        if extra:
            archive.writestr("assets/extra.bin", extra)
    return fixture.getvalue()


class VerdictTests(unittest.TestCase):
    def test_flag_is_explained_and_located(self):
        result = analyze(sample_apk("https://paypal.test/verify"))
        self.assertEqual(result["verdict"], "detected")
        self.assertEqual(result["flagged"], 1)
        row = result["rows"][0]
        self.assertIn("paypal", row["reasons"][0])
        self.assertEqual(row["paths"], ["assets/links.txt"])

    def test_no_flags_in_ordinary_or_password_reset_link(self):
        for path in ("help", "password"):
            with self.subTest(path=path):
                result = analyze(sample_apk("https://example.test/" + path))
                self.assertEqual(result["verdict"], "not_detected")
                self.assertEqual(result["checked"], 1)
                self.assertEqual(result["rows"][0]["reasons"], [])

    def test_no_checkable_links(self):
        for text in ("", "http://schemas.android.com/apk/res/android"):
            with self.subTest(text=text):
                result = analyze(sample_apk(text))
                self.assertEqual(result["verdict"], "no_links")
                self.assertEqual(result["checked"], 0)

    def test_partial_verdict_preserves_positive_evidence(self):
        with patch("backend.scanner.MAX_SCAN", 64):
            for url, expected in (("https://paypal.test", "detected"),
                                  ("https://example.test", "inconclusive")):
                with self.subTest(url=url):
                    result = analyze(sample_apk(url, extra=b"x" * 100))
                    self.assertEqual(result["skipped"], 1)
                    self.assertEqual(result["verdict"], expected)

    def test_stopped_scan_is_inconclusive(self):
        with patch("backend.scanner.MAX_CANDIDATES", 0):
            result = analyze(sample_apk("https://example.test"))
        self.assertTrue(result["capped"])
        self.assertEqual(result["verdict"], "inconclusive")
