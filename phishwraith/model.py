import json
import os

import joblib
import numpy as np

from .features import FEATURE_NAMES, feature_vector

MODEL_PATH = os.environ.get(
    "PHISHWRAITH_MODEL",
    os.path.join(os.path.dirname(__file__), "..", "models", "phishwraith.joblib"),
)


class ModelNotTrained(RuntimeError):
    pass


def load_bundle(path: str = MODEL_PATH) -> dict:
    if not os.path.exists(path):
        raise ModelNotTrained(
            "No trained model found. Run `python scripts/make_sample_dataset.py` "
            "(or prepare real data) and then `python train.py`."
        )
    return joblib.load(path)


def predict_proba_phishing(bundle: dict, X) -> np.ndarray:
    model = bundle["model"]
    classes = list(model.classes_)
    return model.predict_proba(np.asarray(X, dtype=float))[:, classes.index(1)]


def predict(bundle: dict, url: str) -> float:
    return float(predict_proba_phishing(bundle, [feature_vector(url)])[0])


def metrics(bundle: dict) -> dict:
    return bundle.get("metrics", {})
