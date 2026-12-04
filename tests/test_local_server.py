import http.client
import io
import json
import threading
import unittest
import zipfile

from backend.scanner import MAX_UPLOAD
from backend.server import LocalServer


class LocalAccessTests(unittest.TestCase):
    def setUp(self):
        self.server = LocalServer()
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.prefix = "/" + self.server.session + "/"

    def request(self, method, path, body=b"", **headers):
        default = {"Origin": "http://" + self.server.authority, "Content-Type": "application/octet-stream"}
        client = http.client.HTTPConnection(self.server.authority, timeout=15)
        try:
            client.request(method, path, body, {**default, **headers})
            response = client.getresponse()
            return response.status, response.read()
        finally:
            client.close()

    def test_only_local_session_is_accepted(self):
        for path in ("", "css/style.css", "js/app.js"):
            self.assertEqual(self.request("GET", self.prefix + path)[0], 200)
            self.assertEqual(self.request("GET", "/" + path)[0], 404)
        self.assertEqual(self.request("GET", self.prefix, Host="localhost")[0], 404)
        self.assertEqual(self.request("POST", "/analyze")[0], 404)
        self.assertEqual(self.request("POST", self.prefix+"analyze", Origin="https://example.org")[0], 403)

    def test_file_validation(self):
        endpoint = self.prefix + "analyze"
        self.assertEqual(self.request("POST", endpoint, b"invalid archive")[0], 400)
        self.assertEqual(self.request("POST", endpoint, **{"Content-Length": str(MAX_UPLOAD + 1)})[0], 413)

    def test_control_apk(self):
        fixture = io.BytesIO()
        with zipfile.ZipFile(fixture, "w") as archive:
            archive.writestr("AndroidManifest.xml", "http://schemas.android.com/apk/res/android")
            archive.writestr("assets/urls.txt", "https://paypal.test/verify")
            archive.writestr("res/raw/mirror.txt", "https://paypal.test/verify")
        status, data = self.request("POST", self.prefix+"analyze", fixture.getvalue())
        self.assertEqual(status, 200)
        rows = json.loads(data)["rows"]
        self.assertEqual(len(rows), 2)
        self.assertGreaterEqual(rows[0]["score"], 3)
        self.assertEqual(rows[0]["paths"], ["assets/urls.txt", "res/raw/mirror.txt"])
        self.assertEqual(rows[1]["kind"], "namespace")
