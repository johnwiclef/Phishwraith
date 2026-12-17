"""Train the Phishwraith Random Forest.

Usage:
    python train.py                     # uses data/urls.csv
    python train.py --data my.csv --trees 300
"""
import argparse
import json
import os

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split

from phishwraith.features import FEATURE_NAMES, feature_vector


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data/urls.csv")
    ap.add_argument("--out", default="models/phishwraith.joblib")
    ap.add_argument("--trees", type=int, default=300)
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    df = pd.read_csv(args.data).dropna(subset=["url", "label"]).drop_duplicates("url")
    df["label"] = df["label"].astype(int)
    print(f"Loaded {len(df)} URLs  (phishing={int(df.label.sum())}, legit={int((1-df.label).sum())})")

    X = np.array([feature_vector(u) for u in df["url"]], dtype=float)
    y = df["label"].values
    X_tr, X_te, y_tr, y_te = train_test_split(
        X, y, test_size=0.2, stratify=y, random_state=args.seed
    )

    clf = RandomForestClassifier(
        n_estimators=args.trees, class_weight="balanced",
        n_jobs=-1, random_state=args.seed,
    )
    clf.fit(X_tr, y_tr)
    pred = clf.predict(X_te)

    m = {
        "accuracy": round(accuracy_score(y_te, pred), 4),
        "precision": round(precision_score(y_te, pred), 4),
        "recall": round(recall_score(y_te, pred), 4),
        "f1": round(f1_score(y_te, pred), 4),
        "train_size": int(len(y_tr)),
        "test_size": int(len(y_te)),
    }
    print("Hold-out metrics:", json.dumps(m, indent=2))

    # typical legitimate URL -> baseline used by the explainer
    baseline = np.median(X_tr[y_tr == 0], axis=0).tolist()
    importances = dict(zip(FEATURE_NAMES, map(float, clf.feature_importances_)))

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    joblib.dump(
        {"model": clf, "baseline": baseline, "metrics": m, "importances": importances},
        args.out,
    )
    print(f"Saved model to {args.out}")


if __name__ == "__main__":
    main()
