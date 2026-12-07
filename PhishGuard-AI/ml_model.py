"""
PhishGuard AI - Machine Learning Phishing Classifier Module
----------------------------------------------------------
Trains and serves a genuine Scikit-learn RandomForestClassifier on purely
lexical URL features extracted from a labelled CSV dataset.

IMPORTANT:
- This module is strictly separate from the rule-based engine in detector.py.
- It NEVER fetches or visits URLs; it only inspects URL text features.
- The included dataset is a starter demonstration dataset, not a full
  production threat intelligence feed.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split

from detector import (
    SUSPICIOUS_KEYWORDS,
    UNUSUAL_TLDS,
    _is_ip_address,
    shannon_entropy,
)

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_DATASET_PATH = BASE_DIR / "data" / "phishing_dataset.csv"
DEFAULT_MODEL_PATH = BASE_DIR / "models" / "url_classifier.joblib"
DEFAULT_METADATA_PATH = BASE_DIR / "models" / "model_metadata.json"

ML_METHOD_NAME = "Scikit-Learn RandomForestClassifier (Lexical Feature ML)"

FEATURE_COLUMNS: list[str] = [
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "dot_count",
    "hyphen_count",
    "digit_count",
    "digit_ratio",
    "special_char_count",
    "subdomain_count",
    "is_https",
    "is_ip",
    "has_at_symbol",
    "has_punycode",
    "suspicious_keyword_count",
    "unusual_tld",
    "hostname_entropy",
]


@dataclass
class MLResult:
    """Prediction output from the Scikit-learn classifier."""

    detection_method: str
    predicted_label: str  # "Phishing Pattern" or "Benign Pattern"
    phishing_probability: float
    ml_risk_score: int
    ml_risk_level: str
    extracted_features: dict[str, float | int]
    top_features: list[dict[str, Any]]
    model_metadata: dict[str, Any]


def extract_lexical_features(url: str) -> dict[str, float | int]:
    """
    Extract numerical lexical features from a URL string without any network activity.
    """
    cleaned = url.strip()
    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""

    is_ip, _ = _is_ip_address(hostname)
    host_labels = [lbl for lbl in hostname.split(".") if lbl] if not is_ip else []
    subdomain_count = max(0, len(host_labels) - 2) if len(host_labels) >= 2 else 0
    tld = host_labels[-1] if len(host_labels) >= 2 else ""

    digit_count = sum(ch.isdigit() for ch in cleaned)
    url_len = max(1, len(cleaned))
    special_chars = set("@?=&_%-~")
    special_char_count = sum(ch in special_chars for ch in cleaned)

    searchable = f"{hostname} {path.lower()} {query.lower()}"
    kw_count = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in searchable)

    has_punycode = int(
        any(lbl.startswith("xn--") for lbl in host_labels)
        or "xn--" in hostname
        or any(ord(ch) > 127 for ch in hostname)
    )

    return {
        "url_length": len(cleaned),
        "hostname_length": len(hostname),
        "path_length": len(path),
        "query_length": len(query),
        "dot_count": cleaned.count("."),
        "hyphen_count": hostname.count("-"),
        "digit_count": digit_count,
        "digit_ratio": round(digit_count / url_len, 4),
        "special_char_count": special_char_count,
        "subdomain_count": subdomain_count,
        "is_https": 1 if scheme == "https" else 0,
        "is_ip": 1 if is_ip else 0,
        "has_at_symbol": 1 if "@" in cleaned else 0,
        "has_punycode": has_punycode,
        "suspicious_keyword_count": kw_count,
        "unusual_tld": 1 if tld in UNUSUAL_TLDS else 0,
        "hostname_entropy": round(shannon_entropy(hostname.replace(".", "")), 4),
    }


def train_and_save_model(
    dataset_path: Path = DEFAULT_DATASET_PATH,
    model_path: Path = DEFAULT_MODEL_PATH,
    metadata_path: Path = DEFAULT_METADATA_PATH,
) -> dict[str, Any]:
    """
    Train a RandomForestClassifier on the labelled CSV dataset and persist
    both the trained model and evaluation metrics to disk.
    """
    df = pd.read_csv(dataset_path)
    if "url" not in df.columns or "label" not in df.columns:
        raise ValueError("Dataset CSV must contain 'url' and 'label' columns.")

    feature_rows = [extract_lexical_features(u) for u in df["url"].astype(str)]
    X = pd.DataFrame(feature_rows)[FEATURE_COLUMNS]
    y = df["label"].astype(int)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y
    )

    clf = RandomForestClassifier(
        n_estimators=150,
        max_depth=8,
        min_samples_split=2,
        random_state=42,
        class_weight="balanced",
    )
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    cm = confusion_matrix(y_test, y_pred).tolist()

    importances = {
        feat: round(float(imp), 4)
        for feat, imp in sorted(
            zip(FEATURE_COLUMNS, clf.feature_importances_),
            key=lambda item: item[1],
            reverse=True,
        )
    }

    metadata: dict[str, Any] = {
        "model_type": "RandomForestClassifier (scikit-learn)",
        "dataset_path": str(dataset_path.name),
        "total_samples": int(len(df)),
        "benign_samples": int((y == 0).sum()),
        "phishing_samples": int((y == 1).sum()),
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
        "confusion_matrix": cm,
        "feature_importances": importances,
        "feature_columns": FEATURE_COLUMNS,
        "note": (
            "Trained on a compact starter demonstration dataset of lexical URL examples "
            "for educational and hackathon evaluation purposes."
        ),
    }

    model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(clf, model_path)
    metadata_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    return metadata


def load_model_and_metadata(
    model_path: Path = DEFAULT_MODEL_PATH,
    metadata_path: Path = DEFAULT_METADATA_PATH,
) -> tuple[RandomForestClassifier, dict[str, Any]]:
    """Load the saved Scikit-learn model and metadata, training first if missing."""
    if not model_path.exists() or not metadata_path.exists():
        train_and_save_model(model_path=model_path, metadata_path=metadata_path)

    clf = joblib.load(model_path)
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    return clf, metadata


def predict_url_ml(
    url: str,
    model_path: Path = DEFAULT_MODEL_PATH,
    metadata_path: Path = DEFAULT_METADATA_PATH,
) -> MLResult:
    """
    Predict phishing pattern probability for a validated URL using the trained ML model.
    """
    clf, metadata = load_model_and_metadata(model_path=model_path, metadata_path=metadata_path)
    features = extract_lexical_features(url)
    X_row = pd.DataFrame([features])[FEATURE_COLUMNS]

    probs = clf.predict_proba(X_row)[0]
    phishing_prob = float(probs[1])
    ml_score = int(round(phishing_prob * 100))

    if ml_score <= 29:
        ml_level = "Low"
    elif ml_score <= 59:
        ml_level = "Medium"
    else:
        ml_level = "High"

    predicted_label = "Phishing Pattern" if phishing_prob >= 0.5 else "Benign Pattern"

    importances: dict[str, float] = metadata.get("feature_importances", {})
    top_features = [
        {
            "feature": feat,
            "importance": importances.get(feat, 0.0),
            "url_value": features[feat],
        }
        for feat in list(importances.keys())[:6]
    ]

    return MLResult(
        detection_method=ML_METHOD_NAME,
        predicted_label=predicted_label,
        phishing_probability=round(phishing_prob, 4),
        ml_risk_score=ml_score,
        ml_risk_level=ml_level,
        extracted_features=features,
        top_features=top_features,
        model_metadata=metadata,
    )


if __name__ == "__main__":
    info = train_and_save_model()
    print("Trained PhishGuard ML model:", json.dumps(info, indent=2))
