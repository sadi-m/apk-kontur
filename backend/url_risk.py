import ipaddress
import re
import unicodedata
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

XML_NAMESPACES = {
    "http://schemas.android.com/apk/res/android",
    "http://schemas.android.com/apk/res-auto",
    "http://schemas.android.com/tools",
    "http://www.w3.org/2000/svg",
    "http://www.w3.org/2001/XMLSchema",
    "http://www.w3.org/2001/XMLSchema-instance",
    "http://www.w3.org/1999/xlink",
    "http://www.w3.org/1999/xhtml",
}
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")

GOOGLE_COUNTRY_DOMAINS = Path(__file__).with_name("google_domains.txt").read_text(encoding="ascii").splitlines()
BRANDS = {
    # Service domains listed in the Android Enterprise network requirements.
    "google": frozenset(domain for domain in GOOGLE_COUNTRY_DOMAINS if domain.startswith("google.")) |
              {"googleapis.com", "googleusercontent.com", "gstatic.com", "google-analytics.com"},
    "microsoft": ("microsoft.com", "microsoftonline.com", "live.com"),
    "paypal": ("paypal.com",),
    "apple": ("apple.com", "icloud.com"),
    "telegram": ("telegram.org", "t.me"),
    "sberbank": ("sberbank.ru", "sber.ru"),
    "gosuslugi": ("gosuslugi.ru",),
}
KEYWORDS = re.compile(r"\b(?:verify|password|credential|recovery|confirm|otp)\b", re.I)
VISUAL_EQUIVALENTS = str.maketrans({
    "0": "o", "1": "l", "3": "e", "5": "s",
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i",
})
ACCOUNT_TERMS = ("account", "login", "signin", "support", "verify", "secure", "security", "auth")


def brand_indicator(host):
    labels = host.split(".")
    suffixes = {".".join(labels[index:]) for index in range(len(labels))}
    outside = {brand: domains for brand, domains in BRANDS.items() if suffixes.isdisjoint(domains)}
    for label in labels[:-1]:
        try:
            readable = label.encode("ascii").decode("idna")
        except UnicodeError:
            continue
        words = unicodedata.normalize("NFKC", readable).casefold().translate(VISUAL_EQUIVALENTS).split("-")
        for brand in outside:
            matches = brand in words or any(
                word == brand + term or word == term + brand for word in words for term in ACCOUNT_TERMS
            )
            if matches:
                return f"Часть домена «{readable}» похожа на «{brand}». Хост {host} вне списка доменов этого сервиса."
    pairs = {a + "." + b for a, b in zip(labels[:-2], labels[1:-1])}
    for brand, domains in outside.items():
        if not pairs.isdisjoint(domains):
            return f"Домен сервиса {brand} указан внутри имени другого хоста: {host}."
    return None


def classify(address):
    try:
        parts = urlsplit(address)
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname or "\\" in address:
            return None
        host = parts.hostname.encode("idna").decode("ascii").lower().rstrip(".")
        port = parts.port
    except (ValueError, UnicodeError):
        return None
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
        if len(host) > 253 or not all(DNS_LABEL.fullmatch(label) for label in host.split(".")):
            return None

    scheme = parts.scheme.lower()
    authority = f"[{host}]" if ":" in host else host
    if port is not None and port != {"http": 80, "https": 443}[scheme]:
        authority += f":{port}"
    if "@" in parts.netloc:
        authority = parts.netloc.rsplit("@", 1)[0] + "@" + authority
    key = urlunsplit(parts._replace(scheme=scheme, netloc=authority))
    if key in XML_NAMESPACES:
        return key, {"url": address, "host": host, "risk": "Идентификатор XML", "kind": "namespace",
                     "score": 0, "reasons": ["Служебное обозначение формата XML."], "paths": []}
    reasons = []
    score = 0
    if is_ip:
        reasons.append(f"Вместо доменного имени указан IP-адрес {host}.")
        score += 1
    if parts.username is not None:
        reasons.append(f"В адресе есть часть до @. Фактический хост — {host}.")
        score += 2
    indicator = brand_indicator(host)
    if indicator:
        reasons.append(indicator)
        score += 3
    words = dict.fromkeys(word.lower() for word in KEYWORDS.findall(parts.path + " " + parts.query))
    if score and words:
        reasons.append("Слова в пути или параметрах: " + ", ".join(words) + ".")
        score += 1
    level = "Высокий" if score >= 3 else "Повышенный" if score else "Признаки не выявлены"
    return key, {"url": address, "host": host, "risk": level, "score": score, "reasons": reasons, "paths": []}
