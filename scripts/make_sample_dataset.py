"""Generate a SYNTHETIC demo dataset so the app runs without downloading anything.

Accuracy on this data is NOT meaningful. Train on real PhishTank + Tranco data
(see prepare_data.py) before quoting any metric.
"""
import os
import random

import pandas as pd

rng = random.Random(7)
BRANDS = ["paypal", "amazon", "apple", "google", "microsoft", "netflix", "sbi", "hdfc", "icici", "facebook"]
WORDS = ["shop", "news", "blog", "cloud", "travel", "learn", "photo", "music", "garden", "tech", "food", "sport"]
TLDS = ["com", "org", "net", "in", "co.uk", "io", "edu"]
BAD_TLDS = ["tk", "ml", "xyz", "top", "click", "gq", "cf"]
KEYS = ["login", "verify", "secure", "update", "account", "confirm", "signin", "wallet"]


def rnd_str(n):
    return "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(n))


def legit():
    host = rng.choice(WORDS) + rng.choice(["", "-hub", "world", "ly"]) + "." + rng.choice(TLDS)
    if rng.random() < 0.3:
        host = "www." + host
    path = "/" + "/".join(rng.choice(WORDS) for _ in range(rng.randint(0, 2)))
    return ("https://" if rng.random() < 0.9 else "http://") + host + path


def phish():
    brand = rng.choice(BRANDS)
    kind = rng.randint(0, 4)
    if kind == 0:
        host = f"{brand}-{rng.choice(KEYS)}-{rnd_str(5)}.{rng.choice(BAD_TLDS)}"
    elif kind == 1:
        host = f"{rng.choice(KEYS)}.{brand}.{rng.choice(KEYS)}.{rnd_str(6)}.{rng.choice(TLDS)}"
    elif kind == 2:
        host = ".".join(str(rng.randint(1, 254)) for _ in range(4))
    elif kind == 3:
        host = f"{rnd_str(rng.randint(10, 18))}.{rng.choice(BAD_TLDS)}"
    else:
        host = f"{brand}.com@{rnd_str(7)}.{rng.choice(BAD_TLDS)}"
    path = f"/{rng.choice(KEYS)}/{rnd_str(8)}.php?id={rng.randint(1000,99999)}&session={rnd_str(12)}"
    return ("http://" if rng.random() < 0.7 else "https://") + host + path


rows = [(legit(), 0) for _ in range(4000)] + [(phish(), 1) for _ in range(4000)]
rng.shuffle(rows)
os.makedirs("data", exist_ok=True)
pd.DataFrame(rows, columns=["url", "label"]).to_csv("data/urls.csv", index=False)
print("Wrote data/urls.csv (synthetic, demo only)")
