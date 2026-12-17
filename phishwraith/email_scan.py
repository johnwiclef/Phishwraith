"""Lightweight email analysis: pull out links and check for social-engineering cues."""
import re

URL_RE = re.compile(r"""(?i)\b((?:https?://|www\.)[^\s<>"')\]]+)""")

URGENCY = [
    "urgent", "immediately", "within 24 hours", "account suspended",
    "verify your account", "confirm your identity", "unusual activity",
    "click here", "act now", "password expires", "final notice", "limited time",
]


def extract_urls(text: str) -> list:
    seen, urls = set(), []
    for m in URL_RE.findall(text):
        u = m.rstrip(".,;:!?")
        if u not in seen:
            seen.add(u)
            urls.append(u)
    return urls


def email_signals(text: str) -> list:
    low = text.lower()
    return [f"Pressure/urgency phrase: \"{p}\"" for p in URGENCY if p in low]
