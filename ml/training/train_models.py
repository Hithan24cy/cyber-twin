"""
CYBER TWIN — Reproducible AI/ML Training Pipeline
Generates synthetic virtual network telemetry across 5 traffic classes:
  - normal
  - brute_force
  - port_scan
  - ddos_traffic
  - data_exfiltration

Trains:
  1. Isolation Forest (unsupervised anomaly detection on normal baseline + validation split)
  2. Random Forest Classifier (supervised multi-class attack categorization)
Saves models to ml/models/ and evaluation metrics to ml/evaluation/metrics.json.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

FEATURE_COLUMNS = [
    "packet_rate",
    "failed_login_count",
    "connection_frequency",
    "unusual_port_count",
    "data_transfer_mb",
    "session_frequency",
    "behavior_deviation",
]

CLASSES = [
    "normal",
    "brute_force",
    "port_scan",
    "ddos_traffic",
    "data_exfiltration",
]


def generate_synthetic_dataset(seed: int = 42) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    rows = []

    # 1. Normal baseline traffic (1,400 samples)
    for _ in range(1400):
        rows.append(
            {
                "packet_rate": float(np.clip(rng.normal(65, 22), 10, 160)),
                "failed_login_count": int(np.clip(rng.poisson(0.4), 0, 3)),
                "connection_frequency": float(np.clip(rng.normal(14, 5), 2, 35)),
                "unusual_port_count": int(np.clip(rng.poisson(0.25), 0, 2)),
                "data_transfer_mb": float(np.clip(rng.normal(8.5, 4.0), 0.5, 28.0)),
                "session_frequency": float(np.clip(rng.normal(9.0, 3.2), 1.0, 24.0)),
                "behavior_deviation": float(np.clip(rng.normal(7.0, 4.0), 0.5, 22.0)),
                "label": "normal",
            }
        )

    # 2. Brute-force login simulation (450 samples)
    for _ in range(450):
        rows.append(
            {
                "packet_rate": float(np.clip(rng.normal(240, 65), 90, 520)),
                "failed_login_count": int(np.clip(rng.normal(48, 18), 12, 140)),
                "connection_frequency": float(np.clip(rng.normal(72, 20), 25, 160)),
                "unusual_port_count": int(np.clip(rng.poisson(1.2), 0, 4)),
                "data_transfer_mb": float(np.clip(rng.normal(12.0, 4.5), 2.0, 35.0)),
                "session_frequency": float(np.clip(rng.normal(85, 24), 30, 180)),
                "behavior_deviation": float(np.clip(rng.normal(64, 12), 35, 96)),
                "label": "brute_force",
            }
        )

    # 3. Port scanning simulation (450 samples)
    for _ in range(450):
        rows.append(
            {
                "packet_rate": float(np.clip(rng.normal(480, 140), 180, 1100)),
                "failed_login_count": int(np.clip(rng.poisson(1.4), 0, 6)),
                "connection_frequency": float(np.clip(rng.normal(160, 45), 60, 360)),
                "unusual_port_count": int(np.clip(rng.normal(38, 14), 10, 95)),
                "data_transfer_mb": float(np.clip(rng.normal(6.5, 3.0), 1.0, 22.0)),
                "session_frequency": float(np.clip(rng.normal(45, 14), 15, 110)),
                "behavior_deviation": float(np.clip(rng.normal(68, 11), 38, 95)),
                "label": "port_scan",
            }
        )

    # 4. DDoS-like traffic simulation (450 samples)
    for _ in range(450):
        rows.append(
            {
                "packet_rate": float(np.clip(rng.normal(4200, 1100), 1400, 9500)),
                "failed_login_count": int(np.clip(rng.poisson(2.2), 0, 10)),
                "connection_frequency": float(np.clip(rng.normal(920, 250), 320, 2200)),
                "unusual_port_count": int(np.clip(rng.poisson(2.8), 0, 9)),
                "data_transfer_mb": float(np.clip(rng.normal(310, 95), 90, 720)),
                "session_frequency": float(np.clip(rng.normal(480, 140), 160, 1100)),
                "behavior_deviation": float(np.clip(rng.normal(85, 8.5), 55, 100)),
                "label": "ddos_traffic",
            }
        )

    # 5. Suspicious data transfer / exfiltration simulation (450 samples)
    for _ in range(450):
        rows.append(
            {
                "packet_rate": float(np.clip(rng.normal(760, 210), 260, 1600)),
                "failed_login_count": int(np.clip(rng.poisson(1.5), 0, 6)),
                "connection_frequency": float(np.clip(rng.normal(48, 16), 14, 120)),
                "unusual_port_count": int(np.clip(rng.normal(5.5, 2.5), 1, 16)),
                "data_transfer_mb": float(np.clip(rng.normal(620, 175), 180, 1450)),
                "session_frequency": float(np.clip(rng.normal(28, 10), 8, 70)),
                "behavior_deviation": float(np.clip(rng.normal(74, 11), 44, 98)),
                "label": "data_exfiltration",
            }
        )

    df = pd.DataFrame(rows)
    return df.sample(frac=1.0, random_state=seed).reset_index(drop=True)


def train_and_save(base_dir: Path | None = None) -> Dict:
    if base_dir is None:
        base_dir = Path(__file__).resolve().parents[2]

    datasets_dir = base_dir / "ml" / "datasets"
    models_dir = base_dir / "ml" / "models"
    eval_dir = base_dir / "ml" / "evaluation"
    datasets_dir.mkdir(parents=True, exist_ok=True)
    models_dir.mkdir(parents=True, exist_ok=True)
    eval_dir.mkdir(parents=True, exist_ok=True)

    df = generate_synthetic_dataset(seed=42)
    dataset_path = datasets_dir / "cyber_twin_telemetry.csv"
    df.to_csv(dataset_path, index=False)

    X = df[FEATURE_COLUMNS].copy()
    y = df["label"].copy()

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    # Fit StandardScaler on training features
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    # 1. Isolation Forest trained primarily on normal baseline behaviour
    X_train_normal = X_train[y_train == "normal"]
    X_train_normal_scaled = scaler.transform(X_train_normal)
    iso_forest = IsolationForest(
        n_estimators=200,
        contamination=0.03,
        random_state=42,
        n_jobs=-1,
    )
    iso_forest.fit(X_train_normal_scaled)

    # Evaluate Isolation Forest as binary anomaly detector (normal=0, attack=1)
    y_test_binary = (y_test != "normal").astype(int)
    iso_raw_pred = iso_forest.predict(X_test_scaled)  # 1 normal, -1 anomaly
    iso_pred_binary = (iso_raw_pred == -1).astype(int)

    iso_metrics = {
        "accuracy": round(float(accuracy_score(y_test_binary, iso_pred_binary)), 4),
        "precision": round(float(precision_score(y_test_binary, iso_pred_binary, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test_binary, iso_pred_binary, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_test_binary, iso_pred_binary, zero_division=0)), 4),
    }

    # 2. Random Forest Classifier across all 5 categories
    rf_clf = RandomForestClassifier(
        n_estimators=220,
        max_depth=14,
        min_samples_split=4,
        random_state=42,
        n_jobs=-1,
    )
    rf_clf.fit(X_train_scaled, y_train)
    rf_preds = rf_clf.predict(X_test_scaled)

    rf_accuracy = float(accuracy_score(y_test, rf_preds))
    rf_f1_macro = float(f1_score(y_test, rf_preds, average="macro"))
    rf_report = classification_report(y_test, rf_preds, output_dict=True, zero_division=0)
    cm = confusion_matrix(y_test, rf_preds, labels=CLASSES).tolist()

    # Feature importances
    importances = {
        col: round(float(imp), 4)
        for col, imp in zip(FEATURE_COLUMNS, rf_clf.feature_importances_)
    }

    # Persist artifacts
    joblib.dump(scaler, models_dir / "feature_scaler.joblib")
    joblib.dump(iso_forest, models_dir / "isolation_forest.joblib")
    joblib.dump(rf_clf, models_dir / "random_forest_classifier.joblib")

    metrics = {
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "dataset_path": str(dataset_path.relative_to(base_dir)),
        "total_samples": int(len(df)),
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "feature_columns": FEATURE_COLUMNS,
        "classes": CLASSES,
        "class_distribution": {k: int(v) for k, v in df["label"].value_counts().items()},
        "isolation_forest": {
            "algorithm": "IsolationForest(n_estimators=200, contamination=0.03)",
            "training_scope": "Normal baseline traffic",
            "binary_detection_metrics": iso_metrics,
        },
        "random_forest": {
            "algorithm": "RandomForestClassifier(n_estimators=220, max_depth=14)",
            "accuracy": round(rf_accuracy, 4),
            "macro_f1": round(rf_f1_macro, 4),
            "feature_importances": importances,
            "confusion_matrix_labels": CLASSES,
            "confusion_matrix": cm,
            "per_class": {
                cls: {
                    "precision": round(float(rf_report[cls]["precision"]), 4),
                    "recall": round(float(rf_report[cls]["recall"]), 4),
                    "f1_score": round(float(rf_report[cls]["f1-score"]), 4),
                    "support": int(rf_report[cls]["support"]),
                }
                for cls in CLASSES
                if cls in rf_report
            },
        },
        "limitations": (
            "Models are trained on reproducible synthetic virtual-lab telemetry. "
            "Anomaly detection measures statistical deviation from baseline traffic and does not constitute proof of an active attack."
        ),
    }

    with open(eval_dir / "metrics.json", "w", encoding="utf-8") as f:
        json.dump(metrics, f, indent=2)

    return metrics


if __name__ == "__main__":
    summary = train_and_save()
    print(json.dumps(summary, indent=2))
