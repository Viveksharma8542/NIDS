"""
NIDS – ML Training Pipeline
Dataset  : NSL-KDD  (KDDTrain+.txt / KDDTest+.txt)
Model    : Random Forest Classifier (binary: normal vs attack)
Secondary: attack-type multi-class label for display
"""

import os
import json
import time

import numpy as np
import pandas as pd
import joblib

from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix,
    roc_auc_score,
)

# ── Column names (NSL-KDD has 43 columns) ─────────────────────────────────────
COLUMNS = [
    "duration", "protocol_type", "service", "flag",
    "src_bytes", "dst_bytes", "land", "wrong_fragment", "urgent",
    "hot", "num_failed_logins", "logged_in", "num_compromised",
    "root_shell", "su_attempted", "num_root", "num_file_creations",
    "num_shells", "num_access_files", "num_outbound_cmds",
    "is_host_login", "is_guest_login",
    "count", "srv_count",
    "serror_rate", "srv_serror_rate", "rerror_rate", "srv_rerror_rate",
    "same_srv_rate", "diff_srv_rate", "srv_diff_host_rate",
    "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate", "dst_host_srv_serror_rate",
    "dst_host_rerror_rate", "dst_host_srv_rerror_rate",
    "label", "difficulty_level",
]

CATEGORICAL_COLS = ["protocol_type", "service", "flag"]
DROP_COLS        = ["difficulty_level"]
LABEL_COL        = "label"

# ── Attack taxonomy ────────────────────────────────────────────────────────────
ATTACK_CATEGORY = {
    "normal":         "normal",
    # DoS
    "back":           "DoS", "land":       "DoS", "neptune":    "DoS",
    "pod":            "DoS", "smurf":      "DoS", "teardrop":   "DoS",
    "mailbomb":       "DoS", "apache2":    "DoS", "processtable": "DoS",
    "udpstorm":       "DoS",
    # Probe
    "ipsweep":        "Probe", "nmap":     "Probe", "portsweep": "Probe",
    "satan":          "Probe", "mscan":    "Probe", "saint":     "Probe",
    # R2L
    "ftp_write":      "R2L", "guess_passwd": "R2L", "imap":     "R2L",
    "multihop":       "R2L", "phf":        "R2L", "spy":       "R2L",
    "warezclient":    "R2L", "warezmaster": "R2L", "sendmail":  "R2L",
    "named":          "R2L", "snmpattack": "R2L", "snmpgetattack": "R2L",
    "worm":           "R2L", "xlock":      "R2L", "xsnoop":    "R2L",
    "httptunnel":     "R2L",
    # U2R
    "buffer_overflow": "U2R", "loadmodule": "U2R", "perl":      "U2R",
    "rootkit":        "U2R", "ps":         "U2R", "sqlattack": "U2R",
    "xterm":          "U2R",
}

OUTPUT_DIR = "./model"


# ── Data Loading ───────────────────────────────────────────────────────────────
def load_nslkdd(train_path: str, test_path: str = None) -> pd.DataFrame:
    print(f"[TRAIN] Loading {train_path} ...")
    df = pd.read_csv(train_path, names=COLUMNS, header=None)

    if test_path and os.path.exists(test_path):
        print(f"[TRAIN] Appending test data from {test_path} ...")
        df_test = pd.read_csv(test_path, names=COLUMNS, header=None)
        df = pd.concat([df, df_test], ignore_index=True)

    # Strip whitespace / trailing dots from labels
    df[LABEL_COL] = df[LABEL_COL].astype(str).str.strip().str.rstrip(".")
    print(f"[TRAIN] Total records: {len(df):,}")
    print(f"[TRAIN] Label distribution (top 10):\n{df[LABEL_COL].value_counts().head(10)}\n")
    return df


# ── Preprocessing ──────────────────────────────────────────────────────────────
def preprocess(
    df: pd.DataFrame,
    encoders: dict = None,
    scaler: StandardScaler = None,
    fit: bool = True,
):
    df = df.copy()
    df = df.drop(columns=DROP_COLS, errors="ignore")

    # --- Binary label ---
    df["binary_label"] = (df[LABEL_COL].str.strip() != "normal").astype(int)
    # Keep original for category mapping
    df["attack_category"] = df[LABEL_COL].map(ATTACK_CATEGORY).fillna("unknown")

    y_binary = df["binary_label"].values

    feature_df = df.drop(columns=[LABEL_COL, "binary_label", "attack_category"], errors="ignore")

    # --- Encode categoricals ---
    if fit:
        encoders = {}
        for col in CATEGORICAL_COLS:
            le = LabelEncoder()
            feature_df[col] = le.fit_transform(feature_df[col].astype(str))
            encoders[col] = le
    else:
        for col in CATEGORICAL_COLS:
            le = encoders[col]
            feature_df[col] = feature_df[col].astype(str).apply(
                lambda v: int(le.transform([v])[0]) if v in le.classes_ else 0
            )

    feature_cols = list(feature_df.columns)
    X = feature_df.values.astype(np.float64)

    # --- Scale ---
    if fit:
        scaler = StandardScaler()
        X = scaler.fit_transform(X)
    else:
        X = scaler.transform(X)

    return X, y_binary, encoders, scaler, feature_cols


# ── Model Training ─────────────────────────────────────────────────────────────
def train(X_train, y_train) -> RandomForestClassifier:
    print("[TRAIN] Fitting Random Forest (100 trees, balanced class weights)...")
    t0 = time.time()

    clf = RandomForestClassifier(
        n_estimators=100,
        max_depth=25,
        min_samples_split=5,
        min_samples_leaf=2,
        max_features="sqrt",
        class_weight="balanced",
        n_jobs=-1,
        random_state=42,
    )
    clf.fit(X_train, y_train)
    print(f"[TRAIN] Done in {time.time() - t0:.1f}s\n")
    return clf


# ── Evaluation ─────────────────────────────────────────────────────────────────
def evaluate(clf, X_test, y_test):
    y_pred  = clf.predict(X_test)
    y_proba = clf.predict_proba(X_test)[:, 1]

    acc  = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred, zero_division=0)
    rec  = recall_score(y_test, y_pred, zero_division=0)
    f1   = f1_score(y_test, y_pred, zero_division=0)
    auc  = roc_auc_score(y_test, y_proba)

    print("=" * 50)
    print(f"  Accuracy  : {acc:.4f}")
    print(f"  Precision : {prec:.4f}")
    print(f"  Recall    : {rec:.4f}")
    print(f"  F1 Score  : {f1:.4f}")
    print(f"  ROC-AUC   : {auc:.4f}")
    print("=" * 50)
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=["normal", "attack"]))
    print("Confusion Matrix:")
    print(confusion_matrix(y_test, y_pred))
    print()

    return {"accuracy": acc, "precision": prec, "recall": rec, "f1": f1, "roc_auc": auc}


# ── Persist Artifacts ──────────────────────────────────────────────────────────
def save_artifacts(clf, encoders, scaler, feature_cols, metrics):
    os.makedirs(OUTPUT_DIR, exist_ok=True)

    joblib.dump(clf,      f"{OUTPUT_DIR}/rf_model.pkl",   compress=3)
    joblib.dump(scaler,   f"{OUTPUT_DIR}/scaler.pkl",     compress=3)
    joblib.dump(encoders, f"{OUTPUT_DIR}/encoders.pkl",   compress=3)

    with open(f"{OUTPUT_DIR}/feature_cols.json", "w") as f:
        json.dump(feature_cols, f, indent=2)
    with open(f"{OUTPUT_DIR}/categorical_cols.json", "w") as f:
        json.dump(CATEGORICAL_COLS, f, indent=2)
    with open(f"{OUTPUT_DIR}/attack_category.json", "w") as f:
        json.dump(ATTACK_CATEGORY, f, indent=2)
    with open(f"{OUTPUT_DIR}/metrics.json", "w") as f:
        json.dump(metrics, f, indent=2)

    # Feature importances
    importances = clf.feature_importances_
    feat_imp = sorted(zip(feature_cols, importances), key=lambda x: -x[1])
    with open(f"{OUTPUT_DIR}/feature_importance.json", "w") as f:
        json.dump([{"feature": k, "importance": float(v)} for k, v in feat_imp], f, indent=2)

    print(f"[TRAIN] ✅ Artifacts saved to {OUTPUT_DIR}/")
    print(f"[TRAIN]    Files: rf_model.pkl, scaler.pkl, encoders.pkl,")
    print(f"[TRAIN]           feature_cols.json, metrics.json, feature_importance.json\n")


# ── Synthetic data fallback ────────────────────────────────────────────────────
def generate_synthetic_data(path: str, n: int = 8000):
    """Generate NSL-KDD-like synthetic data when real dataset is absent."""
    print(f"[TRAIN] ⚠  NSL-KDD not found — generating {n:,} synthetic samples for demo...")
    os.makedirs(os.path.dirname(path), exist_ok=True)

    rng = np.random.default_rng(42)
    rows = []

    attack_labels = ["neptune", "smurf", "portsweep", "satan", "back",
                     "ipsweep", "guess_passwd", "buffer_overflow"]

    for _ in range(n):
        is_attack = rng.random() < 0.42

        if is_attack:
            lbl = rng.choice(attack_labels)
            r = [
                0,
                rng.choice(["tcp", "udp", "icmp"]),
                rng.choice(["http", "ftp", "smtp"]),
                rng.choice(["S0", "REJ", "RSTO"]),
                int(rng.integers(0, 500)),
                0,
                0, 0, 0, 0,
                int(rng.integers(0, 6)), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                int(rng.integers(300, 511)),
                int(rng.integers(1, 50)),
                float(rng.uniform(0.8, 1.0)),
                float(rng.uniform(0.8, 1.0)),
                0.0, 0.0,
                float(rng.uniform(0.0, 0.1)),
                float(rng.uniform(0.0, 0.1)),
                float(rng.uniform(0.0, 0.1)),
                int(rng.integers(200, 255)),
                int(rng.integers(1, 50)),
                float(rng.uniform(0.0, 0.1)),
                float(rng.uniform(0.0, 0.5)),
                float(rng.uniform(0.0, 0.1)),
                float(rng.uniform(0.0, 0.1)),
                float(rng.uniform(0.7, 1.0)),
                float(rng.uniform(0.7, 1.0)),
                0.0, 0.0,
                lbl, 20,
            ]
        else:
            r = [
                int(rng.integers(0, 1000)),
                rng.choice(["tcp", "udp", "icmp"]),
                rng.choice(["http", "ftp", "smtp", "ssh", "telnet"]),
                "SF",
                int(rng.integers(100, 100_000)),
                int(rng.integers(100, 50_000)),
                0, 0, 0,
                int(rng.integers(0, 10)),
                0, 1, 0, 0, 0, 0,
                int(rng.integers(0, 4)),
                0, 0, 0, 0, 0,
                int(rng.integers(1, 100)),
                int(rng.integers(1, 100)),
                0.0, 0.0, 0.0, 0.0,
                float(rng.uniform(0.5, 1.0)),
                float(rng.uniform(0.0, 0.2)),
                float(rng.uniform(0.0, 0.1)),
                int(rng.integers(1, 255)),
                int(rng.integers(1, 255)),
                float(rng.uniform(0.5, 1.0)),
                float(rng.uniform(0.0, 0.2)),
                float(rng.uniform(0.5, 1.0)),
                float(rng.uniform(0.0, 0.1)),
                0.0, 0.0, 0.0, 0.0,
                "normal", 21,
            ]
        rows.append(r)

    pd.DataFrame(rows, columns=COLUMNS).to_csv(path, header=False, index=False)
    print(f"[TRAIN] Synthetic data written to {path}\n")


# ── Entry Point ────────────────────────────────────────────────────────────────
def main():
    TRAIN_PATH = "./data/KDDTrain+.txt"
    TEST_PATH  = "./data/KDDTest+.txt"

    # Download NSL-KDD instructions
    if not os.path.exists(TRAIN_PATH):
        print(
            "\n[INFO] To use the real NSL-KDD dataset:\n"
            "  1. Download from https://www.unb.ca/cic/datasets/nsl.html\n"
            "  2. Place KDDTrain+.txt and KDDTest+.txt in ./data/\n"
        )
        generate_synthetic_data(TRAIN_PATH)

    # --- Load ---
    df = load_nslkdd(TRAIN_PATH, TEST_PATH if os.path.exists(TEST_PATH) else None)

    # --- Preprocess ---
    X, y, encoders, scaler, feature_cols = preprocess(df, fit=True)
    print(f"[TRAIN] Feature matrix shape : {X.shape}")
    print(f"[TRAIN] Class balance — normal: {(y==0).sum():,}  attack: {(y==1).sum():,}\n")

    # --- Split ---
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )
    print(f"[TRAIN] Train: {len(X_train):,}   Test: {len(X_test):,}\n")

    # --- Train ---
    clf = train(X_train, y_train)

    # --- Evaluate ---
    print("[EVAL] Test-set metrics:")
    metrics = evaluate(clf, X_test, y_test)

    # --- Save ---
    save_artifacts(clf, encoders, scaler, feature_cols, metrics)


if __name__ == "__main__":
    main()
