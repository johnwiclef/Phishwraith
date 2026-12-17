import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest

if not os.path.exists(os.path.join(os.path.dirname(__file__), "..", "models", "phishwraith.joblib")):
    pytest.skip("train a model first (python train.py)", allow_module_level=True)

os.environ["PHISHWRAITH_DB"] = ":memory:" if False else os.path.join(os.path.dirname(__file__), "test.db")
from app import app


def test_scan_requires_input():
    assert app.test_client().post("/api/scan", json={}).status_code == 400


def test_scan_url_shape():
    r = app.test_client().post("/api/scan", json={"url": "http://paypal-login-x9.tk/verify.php?id=1"})
    d = r.get_json()
    assert r.status_code == 200
    assert d["verdict"] in {"safe", "phishing"} and 0 <= d["confidence"] <= 1
