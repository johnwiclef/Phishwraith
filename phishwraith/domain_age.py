"""Optional WHOIS domain-age lookup.

Kept out of the ML model on purpose: WHOIS is slow and rate-limited, so it
cannot be computed for hundreds of thousands of training rows. Instead it is
applied at scan time as an extra, clearly-labelled risk signal.
"""
from datetime import datetime, timezone

from .features import registered_domain

try:
    import whois  # python-whois
except Exception:  # library missing or broken -> feature simply disabled
    whois = None


def domain_age_days(url: str):
    if whois is None:
        return None
    domain = registered_domain(url)
    if not domain:
        return None
    try:
        info = whois.whois(domain)
        created = info.creation_date
        if isinstance(created, list):
            created = created[0]
        if created is None:
            return None
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        return max((datetime.now(timezone.utc) - created).days, 0)
    except Exception:
        return None
