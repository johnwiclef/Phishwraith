"""Build data/urls.csv from real public sources.

1. PhishTank:  https://phishtank.org/developer_info.php  -> verified_online.csv
              (needs a free account/API key; column `url` holds phishing URLs)
2. Legit URLs: Tranco top list  https://tranco-list.eu   -> top-1m.csv  (rank,domain)
              or any one-URL-per-line / CSV file of benign URLs.

Example:
    python scripts/prepare_data.py --phishtank verified_online.csv \
        --benign top-1m.csv --n 30000
"""
import argparse
import random

import pandas as pd


def load_benign(path, n, rng):
    df = pd.read_csv(path, header=None)
    col = df.iloc[:, -1].astype(str)  # last column = domain or url
    col = col.sample(min(n, len(col)), random_state=1).tolist()
    out = []
    for item in col:
        if "://" in item:
            out.append(item)
        else:
            # Tranco lists contain bare domains, so give them a scheme.
            out.append(("https://" if rng.random() < 0.9 else "http://") + item)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--phishtank", required=True)
    ap.add_argument("--benign", required=True)
    ap.add_argument("--n", type=int, default=30000, help="rows per class")
    ap.add_argument("--out", default="data/urls.csv")
    args = ap.parse_args()

    rng = random.Random(1)
    ph = pd.read_csv(args.phishtank)["url"].dropna().astype(str).drop_duplicates()
    ph = ph.sample(min(args.n, len(ph)), random_state=1).tolist()
    be = load_benign(args.benign, args.n, rng)

    df = pd.DataFrame({"url": ph + be, "label": [1] * len(ph) + [0] * len(be)})
    df = df.sample(frac=1, random_state=1).reset_index(drop=True)
    df.to_csv(args.out, index=False)
    print(f"Wrote {len(df)} rows to {args.out}")


if __name__ == "__main__":
    main()
