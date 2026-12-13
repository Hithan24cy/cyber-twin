from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List

import joblib
import numpy as np
import pandas as pd

from app.core.config import BASE_DIR, get_settings

FEATURE_COLUMNS = [
    "packet_rate",
    "failed_login_count",
    "connection_frequency",
    "unusual_port_count",
    "data_transfer_mb",
    "session_frequency",
    "behavior_deviation",
]

CATEGORY_LABELS = {
    "normal": "Normal Traffic",
    "brute_force": "Brute-Force Login Pattern",
    "port_scan": "Port Scanning Pattern",
    "ddos_traffic": "DDoS-Like Traffic Spike",
    "data_exfiltration": "Suspicious Data Transfer",
}

RECOMMENDED_ACTIONS = {
    "normal": "Maintain passive baseline monitoring; no immediate defensive intervention needed.",
    "brute_force": "Enable Account Lockout & Rate Limiting on authentication endpoints.",
    "port_scan": "Apply Firewall Port Filtering and restrict lateral connections.",
    "ddos_traffic": "Enable Traffic Filtering and Rate Limiting at the virtual gateway.",
    "data_exfiltration": "Isolate the affected virtual device and apply outbound Traffic Filtering.",
}


def risk_severity_from_score(score: float) -> str:
    if score >= 80.0:
        return "Critical"
    if score >= 60.0:
        return "High"
    if score >= 30.0:
        return "Medium"
    return "Low"


class ThreatDetectionEngine:
    """Loads Isolation Forest + Random Forest models and performs deterministic threat estimation."""

    def __init__(self) -> None:
        self.settings = get_settings()
        self.scaler = None
        self.iso_forest = None
        self.rf_clf = None
        self.metrics: Dict[str, Any] = {}
        self._load_or_train()

    def _load_or_train(self) -> None:
        models_dir = self.settings.ml_models_dir
        scaler_path = models_dir / "feature_scaler.joblib"
        iso_path = models_dir / "isolation_forest.joblib"
        rf_path = models_dir / "random_forest_classifier.joblib"
        eval_path = self.settings.ml_evaluation_dir / "metrics.json"

        if not (scaler_path.exists() and iso_path.exists() and rf_path.exists()):
            if str(BASE_DIR) not in sys.path:
                sys.path.insert(0, str(BASE_DIR))
            from ml.training.train_models import train_and_save

            self.metrics = train_and_save(BASE_DIR)

        self.scaler = joblib.load(scaler_path)
        self.iso_forest = joblib.load(iso_path)
        self.rf_clf = joblib.load(rf_path)

        if eval_path.exists():
            with open(eval_path, "r", encoding="utf-8") as f:
                self.metrics = json.load(f)

    def retrain(self) -> Dict[str, Any]:
        if str(BASE_DIR) not in sys.path:
            sys.path.insert(0, str(BASE_DIR))
        from ml.training.train_models import train_and_save

        self.metrics = train_and_save(BASE_DIR)
        models_dir = self.settings.ml_models_dir
        self.scaler = joblib.load(models_dir / "feature_scaler.joblib")
        self.iso_forest = joblib.load(models_dir / "isolation_forest.joblib")
        self.rf_clf = joblib.load(models_dir / "random_forest_classifier.joblib")
        return self.metrics

    def get_model_info(self) -> Dict[str, Any]:
        return {
            "engine_name": "CYBER TWIN Hybrid ML Engine",
            "models": {
                "anomaly_detector": "Scikit-learn Isolation Forest",
                "attack_classifier": "Scikit-learn Random Forest Classifier",
            },
            "feature_columns": FEATURE_COLUMNS,
            "risk_bands": [
                {"range": "0-29", "severity": "Low"},
                {"range": "30-59", "severity": "Medium"},
                {"range": "60-79", "severity": "High"},
                {"range": "80-100", "severity": "Critical"},
            ],
            "metrics": self.metrics,
            "disclaimer": (
                "CYBER TWIN estimates potential risk scores based on observed virtual telemetry and trained models. "
                "Anomaly detection highlights statistical deviation and is not definitive proof of a cyberattack."
            ),
        }

    def analyze(self, features: Dict[str, float]) -> Dict[str, Any]:
        row = {col: float(features.get(col, 0.0)) for col in FEATURE_COLUMNS}
        df = pd.DataFrame([row], columns=FEATURE_COLUMNS)
        scaled = self.scaler.transform(df)

        # Isolation Forest decision_function: >0 means inlier (normal), <0 means outlier (anomaly)
        raw_decision = float(self.iso_forest.decision_function(scaled)[0])
        iso_pred = int(self.iso_forest.predict(scaled)[0])  # -1 anomaly, 1 normal

        # Convert decision_function into normalized [0, 1] anomaly score (higher = more anomalous)
        anomaly_score = float(np.clip(0.5 - raw_decision * 2.2, 0.02, 0.99))

        # Random Forest probabilities
        probs = self.rf_clf.predict_proba(scaled)[0]
        classes = list(self.rf_clf.classes_)
        best_idx = int(np.argmax(probs))
        raw_category = str(classes[best_idx])
        classifier_confidence = float(probs[best_idx])

        # Attack probability = 1 - P(normal)
        normal_prob = float(probs[classes.index("normal")]) if "normal" in classes else 0.0
        attack_prob = float(np.clip(1.0 - normal_prob, 0.0, 1.0))

        # Compute deterministic behavioral intensity factor (0..1) from actual input metrics
        behavioral_intensity = float(
            np.clip(
                0.24 * min(row["packet_rate"] / 3500.0, 1.0)
                + 0.20 * min(row["failed_login_count"] / 50.0, 1.0)
                + 0.16 * min(row["unusual_port_count"] / 35.0, 1.0)
                + 0.18 * min(row["data_transfer_mb"] / 550.0, 1.0)
                + 0.12 * min(row["connection_frequency"] / 600.0, 1.0)
                + 0.10 * min(row["behavior_deviation"] / 100.0, 1.0),
                0.0,
                1.0,
            )
        )

        # Combine into 0-100 risk score
        is_anomalous = bool(iso_pred == -1 or raw_category != "normal" or anomaly_score >= 0.62)
        if raw_category == "normal" and iso_pred == 1:
            risk_score = round(float(np.clip(anomaly_score * 28.0 + behavioral_intensity * 22.0, 2.0, 28.0)), 1)
        else:
            category_weight = {
                "normal": 0.45,
                "port_scan": 0.78,
                "brute_force": 0.84,
                "data_exfiltration": 0.91,
                "ddos_traffic": 0.96,
            }.get(raw_category, 0.80)
            raw_risk = (
                100.0
                * (0.36 * anomaly_score + 0.38 * attack_prob + 0.26 * behavioral_intensity)
                * (0.72 + 0.28 * category_weight)
            )
            risk_score = round(float(np.clip(raw_risk, 31.0 if is_anomalous else 5.0, 99.0)), 1)

        severity = risk_severity_from_score(risk_score)
        explanation = self._build_explanation(row, raw_category, anomaly_score, classifier_confidence, is_anomalous)

        return {
            "is_anomalous": is_anomalous,
            "predicted_category": raw_category,
            "category_label": CATEGORY_LABELS.get(raw_category, raw_category),
            "risk_score": risk_score,
            "severity": severity,
            "anomaly_score": round(anomaly_score, 4),
            "classifier_confidence": round(classifier_confidence, 4),
            "class_probabilities": {
                cls: round(float(prob), 4) for cls, prob in zip(classes, probs)
            },
            "feature_snapshot": row,
            "explanation": explanation,
            "recommended_action": RECOMMENDED_ACTIONS.get(raw_category, RECOMMENDED_ACTIONS["normal"]),
            "limitation_note": "Statistical anomaly detection indicates elevated risk from simulated telemetry; it is not definitive proof of compromise.",
        }

    def _build_explanation(
        self,
        row: Dict[str, float],
        category: str,
        anomaly_score: float,
        confidence: float,
        is_anomalous: bool,
    ) -> str:
        drivers: List[str] = []
        if row["packet_rate"] > 300:
            drivers.append(f"elevated packet rate ({row['packet_rate']:.0f} pkt/s)")
        if row["failed_login_count"] >= 8:
            drivers.append(f"repeated failed logins ({int(row['failed_login_count'])})")
        if row["unusual_port_count"] >= 6:
            drivers.append(f"unusual port probes ({int(row['unusual_port_count'])} ports)")
        if row["data_transfer_mb"] >= 80:
            drivers.append(f"high data transfer volume ({row['data_transfer_mb']:.1f} MB)")
        if row["connection_frequency"] >= 80:
            drivers.append(f"high connection frequency ({row['connection_frequency']:.0f}/min)")
        if row["behavior_deviation"] >= 35:
            drivers.append(f"device behaviour deviation ({row['behavior_deviation']:.1f}%)")

        if not is_anomalous or not drivers:
            return (
                f"Telemetry aligns with baseline behaviour (Isolation Forest anomaly score {anomaly_score:.2f}; "
                f"Random Forest '{category}' confidence {confidence * 100:.1f}%)."
            )

        driver_text = ", ".join(drivers[:3])
        return (
            f"Detected {CATEGORY_LABELS.get(category, category)} driven by {driver_text}. "
            f"Isolation Forest anomaly score: {anomaly_score:.2f}; Random Forest confidence: {confidence * 100:.1f}%. "
            "Note: Anomaly detection indicates statistical deviation, not proof of an attack."
        )


_engine_instance: ThreatDetectionEngine | None = None


def get_threat_engine() -> ThreatDetectionEngine:
    global _engine_instance
    if _engine_instance is None:
        _engine_instance = ThreatDetectionEngine()
    return _engine_instance
