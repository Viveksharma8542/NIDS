"""
NIDS – Flask Prediction API
Endpoints:
  GET  /health          → service health + model info
  POST /predict         → single-sample prediction
  POST /batch-predict   → bulk predictions (up to 200 samples)
"""

import os
import json
import logging
import time
import traceback
from functools import lru_cache

import numpy as np
import joblib
from flask import Flask, request, jsonify
from flask_cors import CORS

# ── App Setup ──────────────────────────────────────────────────────────────────
app = Flask(__name__)
CORS(app)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  [%(levelname)s]  %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger(__name__)

MODEL_DIR = os.environ.get("MODEL_DIR", "./model")

# ── Artifact Loading ───────────────────────────────────────────────────────────
def load_artifacts():
    clf      = joblib.load(f"{MODEL_DIR}/rf_model.pkl")
    scaler   = joblib.load(f"{MODEL_DIR}/scaler.pkl")
    encoders = joblib.load(f"{MODEL_DIR}/encoders.pkl")

    with open(f"{MODEL_DIR}/feature_cols.json")    as f: feature_cols    = json.load(f)
    with open(f"{MODEL_DIR}/categorical_cols.json") as f: categorical_cols = json.load(f)

    log.info(f"✅ Model loaded  |  features: {len(feature_cols)}  |  "
             f"estimators: {clf.n_estimators}")
    return clf, scaler, encoders, feature_cols, categorical_cols


try:
    clf, scaler, encoders, feature_cols, categorical_cols = load_artifacts()
    MODEL_READY = True
except Exception as exc:
    log.error(f"❌ Could not load model: {exc}")
    log.error("   Run  python train.py  first.")
    clf = scaler = encoders = feature_cols = categorical_cols = None
    MODEL_READY = False

# ── Default feature values (NSL-KDD) ──────────────────────────────────────────
FEATURE_DEFAULTS = {
    "duration": 0, "protocol_type": "tcp", "service": "http", "flag": "SF",
    "src_bytes": 0, "dst_bytes": 0, "land": 0, "wrong_fragment": 0, "urgent": 0,
    "hot": 0, "num_failed_logins": 0, "logged_in": 0, "num_compromised": 0,
    "root_shell": 0, "su_attempted": 0, "num_root": 0, "num_file_creations": 0,
    "num_shells": 0, "num_access_files": 0, "num_outbound_cmds": 0,
    "is_host_login": 0, "is_guest_login": 0,
    "count": 1, "srv_count": 1,
    "serror_rate": 0.0, "srv_serror_rate": 0.0,
    "rerror_rate": 0.0, "srv_rerror_rate": 0.0,
    "same_srv_rate": 1.0, "diff_srv_rate": 0.0, "srv_diff_host_rate": 0.0,
    "dst_host_count": 1, "dst_host_srv_count": 1,
    "dst_host_same_srv_rate": 1.0, "dst_host_diff_srv_rate": 0.0,
    "dst_host_same_src_port_rate": 1.0, "dst_host_srv_diff_host_rate": 0.0,
    "dst_host_serror_rate": 0.0, "dst_host_srv_serror_rate": 0.0,
    "dst_host_rerror_rate": 0.0, "dst_host_srv_rerror_rate": 0.0,
}

# ── Preprocessing ──────────────────────────────────────────────────────────────
def preprocess_sample(raw: dict):
    """
    Merge with defaults, encode categoricals, scale, return (X, feature_vector).
    """
    merged = {**FEATURE_DEFAULTS, **raw}

    vector = []
    for col in feature_cols:
        val = merged.get(col, FEATURE_DEFAULTS.get(col, 0))

        if col in categorical_cols:
            le  = encoders[col]
            val = str(val)
            val = int(le.transform([val])[0]) if val in le.classes_ else 0

        vector.append(float(val))

    X = np.array([vector], dtype=np.float64)
    X_scaled = scaler.transform(X)
    return X_scaled, vector


def infer_attack_type(features: dict) -> str | None:
    """
    Heuristic on raw NSL-KDD features to label the attack category.
    The ML model gives binary prediction; this enriches the result for display.
    """
    serror      = float(features.get("serror_rate",      0))
    rerror      = float(features.get("rerror_rate",      0))
    count       = float(features.get("count",            0))
    dh_count    = float(features.get("dst_host_count",   0))
    dh_srv_rate = float(features.get("dst_host_same_srv_rate", 1))
    failed      = float(features.get("num_failed_logins", 0))
    root_shell  = float(features.get("root_shell",        0))
    num_root    = float(features.get("num_root",          0))

    if serror > 0.75 and count > 150:
        return "DoS"
    if dh_count > 150 and dh_srv_rate < 0.15:
        return "Probe"
    if rerror > 0.5 and count < 10:
        return "Probe"
    if failed > 2:
        return "R2L"
    if root_shell == 1 or num_root > 0:
        return "U2R"
    return "Unknown"


# ── Routes ─────────────────────────────────────────────────────────────────────

@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "status":    "ok" if MODEL_READY else "model_not_loaded",
        "model":     "RandomForestClassifier",
        "ready":     MODEL_READY,
        "features":  len(feature_cols) if MODEL_READY else 0,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    })


@app.route("/predict", methods=["POST"])
def predict():
    if not MODEL_READY:
        return jsonify({"error": "Model not loaded. Run  python train.py  first."}), 503

    body = request.get_json(silent=True)
    if not body or "features" not in body:
        return jsonify({"error": 'JSON body must contain a "features" object'}), 400

    try:
        t0 = time.perf_counter()
        X, fvec = preprocess_sample(body["features"])

        pred_int   = int(clf.predict(X)[0])
        proba      = clf.predict_proba(X)[0]
        confidence = float(proba[pred_int])

        prediction = "attack" if pred_int == 1 else "normal"
        attack_type = infer_attack_type(body["features"]) if prediction == "attack" else None

        latency_ms = (time.perf_counter() - t0) * 1000

        return jsonify({
            "prediction":  prediction,
            "attack_type": attack_type,
            "confidence":  round(confidence, 4),
            "probabilities": {
                "normal": round(float(proba[0]), 4),
                "attack": round(float(proba[1]), 4),
            },
            "processed_features": dict(zip(feature_cols, fvec)),
            "latency_ms":  round(latency_ms, 2),
        })

    except Exception as exc:
        log.error(f"[PREDICT] {exc}\n{traceback.format_exc()}")
        return jsonify({"error": str(exc)}), 500


@app.route("/batch-predict", methods=["POST"])
def batch_predict():
    if not MODEL_READY:
        return jsonify({"error": "Model not loaded"}), 503

    body = request.get_json(silent=True)
    if not body or "samples" not in body:
        return jsonify({"error": '"samples" array required'}), 400

    samples = body["samples"]
    if not isinstance(samples, list) or len(samples) == 0:
        return jsonify({"error": "samples must be a non-empty array"}), 400
    if len(samples) > 200:
        return jsonify({"error": "Maximum 200 samples per batch"}), 400

    try:
        t0 = time.perf_counter()

        # Build matrix
        rows = []
        fvecs = []
        for s in samples:
            features = s if isinstance(s, dict) else s.get("features", {})
            _, fvec = preprocess_sample(features)
            rows.append(fvec)
            fvecs.append(features)

        X_batch = scaler.transform(np.array(rows, dtype=np.float64))
        preds   = clf.predict(X_batch)
        probas  = clf.predict_proba(X_batch)

        results = []
        for i, (p, pr) in enumerate(zip(preds, probas)):
            prediction = "attack" if int(p) == 1 else "normal"
            attack_type = infer_attack_type(fvecs[i]) if prediction == "attack" else None
            results.append({
                "prediction":  prediction,
                "attack_type": attack_type,
                "confidence":  round(float(pr[int(p)]), 4),
            })

        return jsonify({
            "results":    results,
            "count":      len(results),
            "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
        })

    except Exception as exc:
        log.error(f"[BATCH] {exc}\n{traceback.format_exc()}")
        return jsonify({"error": str(exc)}), 500


@app.route("/feature-importance", methods=["GET"])
def feature_importance():
    if not MODEL_READY:
        return jsonify({"error": "Model not loaded"}), 503
    imp = sorted(
        zip(feature_cols, clf.feature_importances_.tolist()),
        key=lambda x: -x[1]
    )
    return jsonify([{"feature": k, "importance": round(v, 6)} for k, v in imp[:20]])


# ── Run ────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    port = int(os.environ.get("ML_PORT", 5000))
    log.info(f"🧠 NIDS ML API  →  http://0.0.0.0:{port}")
    app.run(host="0.0.0.0", port=port, debug=False, threaded=True)
