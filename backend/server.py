"""Локальный HTTP-сервер. Закрытая ссылка действует до остановки программы."""

import http.server
import json
import secrets
import tempfile
import threading
import time
import webbrowser
import zipfile
from pathlib import Path

from .scanner import BLOCK_SIZE, MAX_UPLOAD, analyze

FRONTEND = Path(__file__).resolve().parents[1] / "frontend"
ASSETS = {
    "": ("index.html", "text/html; charset=utf-8"),
    "css/style.css": ("css/style.css", "text/css; charset=utf-8"),
    "js/app.js": ("js/app.js", "text/javascript; charset=utf-8"),
}


class LocalServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = False

    def __init__(self):
        self.session = secrets.token_urlsafe(32)
        self.workers = threading.BoundedSemaphore(12)
        self.analysis_slot = threading.Lock()
        super().__init__(("127.0.0.1", 0), Handler)
        self.authority = f"127.0.0.1:{self.server_port}"
        self.address = f"http://{self.authority}/{self.session}/"

    def process_request(self, request, client_address):
        if not self.workers.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            request.settimeout(15)
            super().process_request(request, client_address)
        except Exception:
            self.workers.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.workers.release()


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # Request paths contain the session secret.
        pass

    def reply(self, status, content_type, body):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'self'; style-src 'self'; "
                         "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(body)

    def json_reply(self, status, value):
        self.reply(status, "application/json; charset=utf-8", json.dumps(value).encode("ascii"))

    def route(self):
        parts = self.path.split("/", 2)
        if (self.headers.get_all("Host") == [self.server.authority]
                and len(parts) == 3 and parts[0] == ""
                and secrets.compare_digest(parts[1].encode("latin-1"), self.server.session.encode("ascii"))):
            return parts[2]
        return None

    def do_GET(self):
        asset = ASSETS.get(self.route())
        if not asset:
            self.json_reply(404, {"error": "Откройте страницу из окна запуска программы."})
            return
        name, content_type = asset
        self.reply(200, content_type, (FRONTEND / name).read_bytes())

    def do_POST(self):
        if self.route() != "analyze":
            self.json_reply(404, {"error": "Откройте страницу из окна запуска программы."})
            return
        if (self.headers.get_all("Origin") != [f"http://{self.server.authority}"]
                or self.headers.get_content_type() != "application/octet-stream"):
            self.json_reply(403, {"error": "Откройте файл через окно программы."})
            return
        lengths = self.headers.get_all("Content-Length", [])
        if (self.headers.get("Transfer-Encoding") is not None or len(lengths) != 1
                or not lengths[0].isascii() or not lengths[0].isdecimal() or len(lengths[0]) > 12):
            self.json_reply(400, {"error": "Не удалось определить размер файла."})
            return
        size = int(lengths[0])
        if not 0 < size <= MAX_UPLOAD:
            self.json_reply(413, {"error": "Выберите непустой APK размером до 400 МБ."})
            return
        if not self.server.analysis_slot.acquire(blocking=False):
            self.json_reply(429, {"error": "Уже идёт проверка. Дождитесь её завершения."})
            return
        try:
            with tempfile.TemporaryFile() as uploaded:
                deadline = time.monotonic() + 180
                remaining = size
                while remaining:
                    if time.monotonic() >= deadline:
                        raise TimeoutError
                    chunk = self.rfile.read1(min(remaining, BLOCK_SIZE))
                    if not chunk:
                        raise ValueError("Загрузка прервалась. Выберите APK ещё раз.")
                    uploaded.write(chunk)
                    remaining -= len(chunk)
                uploaded.seek(0)
                result = analyze(uploaded)
        except zipfile.BadZipFile:
            self.json_reply(400, {"error": "Не удалось прочитать APK. Проверьте целостность архива."})
        except TimeoutError:
            self.json_reply(408, {"error": "Время передачи истекло. Повторите загрузку."})
        except ValueError as exc:
            self.json_reply(400, {"error": str(exc)})
        except OSError:
            self.json_reply(400, {"error": "Не удалось принять файл. Проверьте свободное место на диске."})
        else:
            self.json_reply(200, result)
        finally:
            self.server.analysis_slot.release()


def run():
    with LocalServer() as server:
        print(f"APK Контур: {server.address}", flush=True)
        print("Оставьте это окно открытым. Для остановки нажмите Ctrl+C.", flush=True)
        threading.Timer(0.35, webbrowser.open, args=(server.address,)).start()
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
