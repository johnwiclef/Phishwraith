"""Per-prediction explanations via occlusion against a 'typical legitimate URL'.

For each feature we replace its value with the median of legitimate training
URLs and measure how much the phishing probability drops. Features whose
neutralisation lowers the score the most are the top reasons for the flag.
This is model-agnostic, needs no extra dependency, and is faithful to the
actual model output.
"""
import numpy as np

from .features import FEATURE_NAMES, extract_features
from .model import predict_proba_phishing

REASONS = {
    "url_length": lambda v: f"Unusually long URL ({int(v)} characters)",
    "hostname_length": lambda v: f"Very long hostname ({int(v)} characters)",
    "path_length": lambda v: f"Long path/query string ({int(v)} characters)",
    "num_dots": lambda v: f"Many dots in the URL ({int(v)})",
    "num_hyphens": lambda v: f"Many hyphens in the URL ({int(v)}), common in lookalike domains",
    "num_digits": lambda v: f"Contains many digits ({int(v)})",
    "digit_ratio": lambda v: f"High share of digits ({v:.0%} of the URL)",
    "num_special_chars": lambda v: f"Many special characters ({int(v)}) such as @ ? = & %",
    "subdomain_count": lambda v: f"Deeply nested subdomains ({int(v)} levels)",
    "has_https": lambda v: "Does not use HTTPS" if not v else "Uses HTTPS",
    "has_ip_host": lambda v: "Host is a raw IP address instead of a domain name",
    "has_at_symbol": lambda v: "Contains '@', which can hide the real destination",
    "path_depth": lambda v: f"Deep path structure ({int(v)} folders)",
    "has_port": lambda v: "Uses a non-standard port",
    "suspicious_tld": lambda v: "Uses a top-level domain often abused for phishing",
    "keyword_count": lambda v: f"Contains {int(v)} sensitive keyword(s) like login/verify/secure",
    "host_entropy": lambda v: f"Random-looking hostname (entropy {v:.2f})",
    "is_shortener": lambda v: "Link shortener hides the real destination",
    "has_punycode": lambda v: "Punycode (xn--) hostname, possible lookalike characters",
    "double_slash_in_path": lambda v: "Contains '//' inside the path (redirect trick)",
}


def explain(bundle: dict, url: str, top_k: int = 3) -> list:
    feats = extract_features(url)
    x = np.array([feats[n] for n in FEATURE_NAMES], dtype=float)
    baseline = np.array(bundle["baseline"], dtype=float)

    variants = [x]
    for i in range(len(FEATURE_NAMES)):
        v = x.copy()
        v[i] = baseline[i]
        variants.append(v)
    probs = predict_proba_phishing(bundle, np.vstack(variants))
    base_p, neutral_p = probs[0], probs[1:]
    impact = base_p - neutral_p  # positive => feature pushes toward phishing

    order = np.argsort(-impact)  # strongest phishing push first
    out = []
    for i in order:
        if impact[i] <= 0.005 or len(out) >= top_k:
            break
        name = FEATURE_NAMES[i]
        out.append({
            "feature": name,
            "value": feats[name],
            "impact": round(float(impact[i]), 4),
            "reason": REASONS[name](feats[name]),
        })
    return out


def safe_signals(bundle: dict, url: str, top_k: int = 3) -> list:
    """For URLs judged safe: which features most reassured the model."""
    feats = extract_features(url)
    x = np.array([feats[n] for n in FEATURE_NAMES], dtype=float)
    baseline = np.array(bundle["baseline"], dtype=float)
    variants = [x]
    for i in range(len(FEATURE_NAMES)):
        v = x.copy()
        v[i] = baseline[i]
        variants.append(v)
    probs = predict_proba_phishing(bundle, np.vstack(variants))
    impact = probs[0] - probs[1:]
    order = np.argsort(impact)  # most negative = most reassuring
    out = []
    for i in order:
        if impact[i] >= -0.005 or len(out) >= top_k:
            break
        name = FEATURE_NAMES[i]
        out.append({
            "feature": name,
            "value": feats[name],
            "impact": round(float(impact[i]), 4),
            "reason": "Looks normal: " + name.replace("_", " "),
        })
    return out
