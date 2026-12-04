import io
import re
import time
import zipfile
import zlib

from .url_risk import classify

MIB = 1024 * 1024
MAX_UPLOAD = 400 * MIB
MAX_SCAN = 2 * MAX_UPLOAD
BLOCK_SIZE = MIB
MAX_ENTRIES = 20_000
MAX_URLS = 10_000
MAX_REPORT_CHARS = 4 * MIB
MAX_CANDIDATES = 250_000
MAX_SCAN_SECONDS = 120
# Allow four bytes per character plus room for the scheme and terminator.
MAX_ADDRESS = 2048
LOOKAHEAD = 4 * (MAX_ADDRESS + 1)
START = re.compile(rb"https?://|h\x00t\x00t\x00p\x00(?:s\x00)?:\x00/\x00/")
URL = re.compile(r"""https?://[^\s<>"'\x00-\x1f\x7f-\x9f\ufffd]+""", re.IGNORECASE)


class ScanTimedOut(Exception):
    """Истёк бюджет времени обработки одного APK."""


def scan_block(data, limit, big_endian, deadline):
    if time.monotonic() > deadline:
        raise ScanTimedOut
    folded = data.lower()
    if b"http" not in folded and b"h\0t\0t\0p" not in folded:
        return
    for index, scheme in enumerate(START.finditer(folded)):
        if index % 128 == 0 and time.monotonic() > deadline:
            raise ScanTimedOut
        start = scheme.start()
        if start >= limit:
            break
        if data[start + 1] == 0:
            raw = data[start:start + LOOKAHEAD]
            if big_endian:
                # The prefix matcher starts at 'h', one byte into a BE code unit.
                value = (b"\0" + raw).decode("utf-16-be", errors="replace")
            else:
                value = (raw + b"\0").decode("utf-16-le", errors="replace")
        else:
            value = data[start:start + LOOKAHEAD].decode("utf-8", errors="replace")
        found = URL.match(value)
        if found and len(found.group()) <= MAX_ADDRESS:
            yield found.group().rstrip(".,;)]}")


def extract_urls(source, deadline):
    if isinstance(source, bytes):
        source = io.BytesIO(source)
    tail = b""
    big_endian = False
    first = True
    while True:
        chunk = source.read(BLOCK_SIZE)
        data = tail + chunk
        if first:
            big_endian = data.startswith(b"\xfe\xff") or data.startswith(b"\0h\0t")
            first = False
        # A match beginning just before this cut has its entire URL in view.
        limit = max(0, len(data) - LOOKAHEAD) if chunk else len(data)
        yield from scan_block(data, limit, big_endian, deadline)
        if not chunk:
            return
        tail = data[limit:]


def analyze(payload):
    deadline = time.monotonic() + MAX_SCAN_SECONDS
    source = io.BytesIO(payload) if isinstance(payload, bytes) else payload
    # ZipFile loads the central directory into RAM. Check its declared size first.
    directory = zipfile._EndRecData(source)
    if directory is None:
        raise zipfile.BadZipFile("Missing central directory")
    if directory[zipfile._ECD_SIZE] > 8 * MIB or directory[zipfile._ECD_ENTRIES_TOTAL] > MAX_ENTRIES:
        raise ValueError("Каталог APK слишком велик для локальной проверки.")
    findings = {}
    warnings = []
    total = 0
    scanned = 0
    report_chars = 0
    candidates = 0
    with zipfile.ZipFile(source) as archive:
        entries = archive.infolist()
        if not any(item.filename == "AndroidManifest.xml" for item in entries):
            raise ValueError("В архиве отсутствует AndroidManifest.xml. Выберите APK.")
        if len(entries) > MAX_ENTRIES:
            raise ValueError("В архиве слишком много файлов для локальной проверки.")
        for item in entries:
            if item.is_dir():
                continue
            if (total + item.file_size > MAX_SCAN or item.compress_type not in
                    (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)):
                warnings.append(item.filename)
                continue
            total += item.file_size
            try:
                with archive.open(item) as member:
                    for candidate in extract_urls(member, deadline):
                        candidates += 1
                        if candidates > MAX_CANDIDATES:
                            return report(findings, warnings, scanned, "Достигнут предел числа проверяемых совпадений.")
                        result = classify(candidate)
                        if result is None:
                            continue
                        key, row = result
                        if key not in findings:
                            if len(findings) >= MAX_URLS:
                                return report(findings, warnings, scanned, "Найдено более 10 000 уникальных адресов.")
                            report_chars += len(key) + len(candidate) + sum(map(len, row["reasons"]))
                        paths = findings.setdefault(key, row)["paths"]
                        if not paths or paths[-1] != item.filename:
                            report_chars += len(item.filename) + 32
                            paths.append(item.filename)
                        if report_chars > MAX_REPORT_CHARS:
                            return report(findings, warnings, scanned, "Достигнут предел размера отчёта.")
            except ScanTimedOut:
                return report(findings, warnings, scanned, "Истекли две минуты, отведённые на анализ APK.")
            except (OSError, RuntimeError, EOFError, ValueError, zipfile.BadZipFile, zlib.error):
                warnings.append(item.filename)
                continue
            scanned += 1
    return report(findings, warnings, scanned)


def report(findings, warnings, scanned, limit_reason=""):
    rows = sorted(findings.values(), key=lambda row: (-row["score"], row["host"], row["url"]))
    checked = sum(row.get("kind") != "namespace" for row in rows)
    flagged = sum(row["score"] > 0 for row in rows)
    if flagged:
        verdict = "detected"
    elif warnings or limit_reason:
        verdict = "inconclusive"
    elif checked == 0:
        verdict = "no_links"
    else:
        verdict = "not_detected"
    return {"verdict": verdict, "checked": checked, "flagged": flagged,
            "rows": rows, "warnings": warnings[:30], "skipped": len(warnings),
            "scanned": scanned, "capped": bool(limit_reason), "limit_reason": limit_reason}
