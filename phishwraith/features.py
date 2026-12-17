"""Lexical URL feature extraction (fast, works offline, no network calls)."""
import math
import re
from collections import Counter
from urllib.parse import urlparse

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "work", "click", "link",
    "zip", "mov", "country", "kim", "loan", "men", "review", "support",
}
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc",
}
KEYWORDS = [
    "login", "signin", "verify", "update", "secure", "account", "banking",
    "confirm", "password", "wallet", "paypal", "invoice", "support", "free",
    "bonus", "suspend", "unlock", "billing",
]
MULTI_PART_TLDS = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "co.in", "ac.in",
    "gov.in", "co.jp", "com.br", "co.nz", "co.za",
}
SPECIAL_CHARS = set("@?=&%_~#!$*")

FEATURE_NAMES = [
    "url_length", "hostname_length", "path_length", "num_dots", "num_hyphens",
    "num_digits", "digit_ratio", "num_special_chars", "subdomain_count",
    "has_https", "has_ip_host", "has_at_symbol", "path_depth", "has_port",
    "suspicious_tld", "keyword_count", "host_entropy", "is_shortener",
    "has_punycode", "double_slash_in_path",
]

_IP_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")


def normalize(url: str) -> str:
    url = url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://", url):
        url = "http://" + url
    return url


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def split_host(host: str):
    """Return (subdomain_labels, registered_domain, tld) without external libs."""
    labels = [l for l in host.lower().split(".") if l]
    if len(labels) < 2:
        return [], host, ""
    last_two = ".".join(labels[-2:])
    if last_two in MULTI_PART_TLDS and len(labels) >= 3:
        return labels[:-3], ".".join(labels[-3:]), last_two
    return labels[:-2], ".".join(labels[-2:]), labels[-1]


def registered_domain(url: str) -> str:
    host = (urlparse(normalize(url)).hostname or "")
    return split_host(host)[1]


def extract_features(url: str) -> dict:
    raw = url.strip()
    parsed = urlparse(normalize(raw))
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    full = raw
    subs, _, tld = split_host(host)
    digits = sum(ch.isdigit() for ch in full)
    lowered = full.lower()

    return {
        "url_length": len(full),
        "hostname_length": len(host),
        "path_length": len(path) + len(parsed.query),
        "num_dots": full.count("."),
        "num_hyphens": full.count("-"),
        "num_digits": digits,
        "digit_ratio": digits / max(len(full), 1),
        "num_special_chars": sum(ch in SPECIAL_CHARS for ch in full),
        "subdomain_count": len(subs),
        "has_https": int(parsed.scheme == "https"),
        "has_ip_host": int(bool(_IP_RE.match(host))),
        "has_at_symbol": int("@" in full),
        "path_depth": len([p for p in path.split("/") if p]),
        "has_port": int(parsed.port not in (None, 80, 443)) if _safe_port(parsed) else 0,
        "suspicious_tld": int(tld.split(".")[-1] in SUSPICIOUS_TLDS),
        "keyword_count": sum(lowered.count(k) for k in KEYWORDS),
        "host_entropy": round(_entropy(host), 4),
        "is_shortener": int(host in SHORTENERS),
        "has_punycode": int("xn--" in host),
        "double_slash_in_path": int("//" in path),
    }


def _safe_port(parsed) -> bool:
    try:
        parsed.port
        return True
    except ValueError:
        return False


def feature_vector(url: str):
    f = extract_features(url)
    return [f[n] for n in FEATURE_NAMES]
