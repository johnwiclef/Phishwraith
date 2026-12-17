import json
import os

from flask import Flask, jsonify, request, send_from_directory

from phishwraith import db
from phishwraith.domain_age import domain_age_days
from phishwraith.email_scan import email_signals, extract_urls
from phishwraith.explain import explain, safe_signals
from phishwraith.model import ModelNotTrained, load_bundle, metrics, predict

app = Flask(__name__, static_folder="static", static_url_path="/static")
db.init_db()

_bundle = None
THRESHOLD = 0.5
NEW_DOMAIN_DAYS = 90


def get_bundle():
    global _bundle
    if _bundle is None:
        _bundle = load_bundle()
    return _bundle


def scan_url(url: str, check_age: bool = False) -> dict:
    bundle = get_bundle()
    p = predict(bundle, url)
    is_phish = p >= THRESHOLD
    reasons = explain(bundle, url) if is_phish else []
    safe = [] if is_phish else safe_signals(bundle, url)

    age = domain_age_days(url) if check_age else None
    if age is not None and age < NEW_DOMAIN_DAYS:
        reasons.append({
            "feature": "domain_age", "value": age, "impact": None,
            "reason": f"Domain registered only {age} days ago (WHOIS)",
        })
    return {
        "url": url,
        "verdict": "phishing" if is_phish else "safe",
        "confidence": round(p if is_phish else 1 - p, 4),
        "phishing_probability": round(p, 4),
        "reasons": reasons[:3] if is_phish else [],
        "safe_signals": safe,
        "domain_age_days": age,
    }


@app.get("/")
def index():
    return send_from_directory("static", "index.html")


@app.get("/api/health")
def health():
    try:
        return jsonify(status="ok", metrics=metrics(get_bundle()))
    except ModelNotTrained as e:
        return jsonify(status="model_missing", detail=str(e)), 503


@app.post("/api/scan")
def api_scan():
    data = request.get_json(silent=True) or {}
    url = (data.get("url") or "").strip()
    email = (data.get("email") or "").strip()
    check_age = bool(data.get("check_domain_age", False))

    if not url and not email:
        return jsonify(error="Provide 'url' or 'email' in the JSON body."), 400
    try:
        if url:
            result = scan_url(url, check_age)
            result["kind"] = "url"
            target = url
        else:
            links = extract_urls(email)
            link_results = [scan_url(u, check_age) for u in links[:20]]
            cues = email_signals(email)
            worst = max(link_results, key=lambda r: r["phishing_probability"], default=None)
            score = worst["phishing_probability"] if worst else 0.0
            # urgency language nudges the score but never decides alone
            score = min(1.0, score + 0.05 * len(cues)) if worst else min(0.5, 0.1 * len(cues))
            is_phish = score >= THRESHOLD
            reasons = []
            if worst and worst["verdict"] == "phishing":
                reasons += [{"reason": f"Link {worst['url']}: {r['reason']}"} for r in worst["reasons"]]
            reasons += [{"reason": c} for c in cues]
            result = {
                "kind": "email",
                "verdict": "phishing" if is_phish else "safe",
                "confidence": round(score if is_phish else 1 - score, 4),
                "phishing_probability": round(score, 4),
                "reasons": reasons[:3] if is_phish else [],
                "safe_signals": [],
                "links": link_results,
                "urgency_cues": cues,
            }
            target = email[:200].replace("\n", " ")
    except ModelNotTrained as e:
        return jsonify(error=str(e)), 503

    result["id"] = db.save_scan(
        target, result["kind"], result["verdict"], result["confidence"],
        json.dumps(result["reasons"]),
    )
    return jsonify(result)


@app.get("/api/history")
def api_history():
    limit = min(int(request.args.get("limit", 50)), 200)
    rows = db.recent_scans(limit)
    for r in rows:
        r["reasons"] = json.loads(r["reasons"])
    return jsonify(rows)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)), debug=False)
