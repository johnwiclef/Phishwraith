# Phishwraith

An **explainable** phishing URL and email detector. It doesn't just say "malicious" — it shows *why*.

- Extracts 20 lexical URL features (length, special characters, subdomain depth, HTTPS, IP hosts, TLD risk, keywords, entropy, ...)
- Random Forest predicts **safe / phishing** with a confidence score
- **"Why flagged" panel** lists the top 3 risk reasons for every detection (occlusion-based explanations, see `phishwraith/explain.py`)
- Email mode: extracts links, scans each, and adds urgency-language cues
- Optional WHOIS **domain-age** signal at scan time
- Scan history stored in SQLite, viewable in the dashboard
- REST API: `POST /api/scan`, `GET /api/history`, `GET /api/health`

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt

# 1) get data (pick one)
python scripts/make_sample_dataset.py               # synthetic demo data, runs instantly
# or real data, see "Real data" below

# 2) train
python train.py

# 3) run
python app.py                                       # http://127.0.0.1:5000
```

## Real data

1. Download **PhishTank** `verified_online.csv` (free account): https://phishtank.org/developer_info.php
2. Download the **Tranco** top-sites list for legitimate domains: https://tranco-list.eu
3. Build and train:

```bash
python scripts/prepare_data.py --phishtank verified_online.csv --benign top-1m.csv --n 30000
python train.py
```

`train.py` prints accuracy / precision / recall / F1 on a 20% hold-out set. **Quote the number you actually measure** on your resume.

> The UCI Phishing Websites dataset ships pre-extracted features (not raw URLs), so it can't be fed through this URL feature extractor. Use it as a separate benchmark if you want to compare models.

### Known data caveat
Tranco lists contain bare domains with no paths, while PhishTank URLs have paths. A model can latch onto "has a path = phishing". Reduce this by also adding legitimate URLs *with* paths (e.g. the ISCX-URL-2016 benign set) to `--benign`.

## API

```bash
curl -X POST http://127.0.0.1:5000/api/scan \
  -H "Content-Type: application/json" \
  -d '{"url": "http://paypal-verify-9x.tk/login.php?id=123"}'
```

```json
{
  "verdict": "phishing",
  "confidence": 0.97,
  "reasons": [
    {"feature": "suspicious_tld", "reason": "Uses a top-level domain often abused for phishing", "impact": 0.21},
    {"feature": "has_https", "reason": "Does not use HTTPS", "impact": 0.11},
    {"feature": "keyword_count", "reason": "Contains 3 sensitive keyword(s) like login/verify/secure", "impact": 0.09}
  ]
}
```

Send `{"email": "<full email text>"}` instead for email analysis. Add `"check_domain_age": true` for the WHOIS signal.

## Project layout

```
app.py                  Flask app + REST API
train.py                Train Random Forest, save model bundle
phishwraith/            features, model, explain, email_scan, domain_age, db
scripts/                prepare_data.py (real data), make_sample_dataset.py (demo)
static/                 plain HTML/CSS/JS dashboard
tests/                  pytest suite
```

## Tests

```bash
pytest -q
```

## Limitations

- Lexical features only: no page content, no live reputation feeds. It is a screening aid, not a replacement for a secure email gateway.
- Newly registered domains and compromised legitimate sites can evade URL-only models.
- Explanations show what drove the *model's* score, not proof of malicious intent.

## License
MIT
