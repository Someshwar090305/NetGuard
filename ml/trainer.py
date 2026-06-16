"""Random Forest training pipeline."""

from __future__ import annotations

import argparse
import json
import sqlite3
from pathlib import Path

import joblib
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split

from config import (
    DATA_DIR,
    DB_PATH,
    ML_N_ESTIMATORS,
    ML_RANDOM_STATE,
    ML_TEST_SIZE,
    MODEL_PATH,
)
from db.schema import init_db
from ml.features import FEATURE_COLUMNS, engineer_features_for_windows

METRICS_PATH = DATA_DIR / "training_metrics.json"
IMPORTANCE_PLOT_PATH = DATA_DIR / "feature_importance.png"


def load_labeled_windows(labels_path: Path) -> list[dict]:
    """
    Load window labels from JSON file.

    Expected format:
    [
      {"window_start": "2026-06-16T10:00:00.000+00:00", "label": 0},
      {"window_start": "2026-06-16T10:05:00.000+00:00", "label": 1}
    ]
    """
    with open(labels_path, encoding="utf-8") as f:
        data = json.load(f)
    return data


def build_training_dataset(
    conn: sqlite3.Connection,
    labels: list[dict],
) -> pd.DataFrame:
    """Combine feature rows from labeled time windows."""
    frames = []
    for entry in labels:
        ws = entry["window_start"]
        label = int(entry["label"])
        df = engineer_features_for_windows(conn, [ws], label=label)
        if not df.empty:
            frames.append(df)
    if not frames:
        return pd.DataFrame()
    return pd.concat(frames, ignore_index=True)


def evaluate_model(
    y_true: np.ndarray, y_pred: np.ndarray
) -> dict[str, float]:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    return {
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "false_positive_rate": float(fpr),
    }


def plot_feature_importance(
    model: RandomForestClassifier, output_path: Path
) -> None:
    importances = model.feature_importances_
    indices = np.argsort(importances)[::-1]
    sorted_names = [FEATURE_COLUMNS[i] for i in indices]
    sorted_vals = importances[indices]

    fig, ax = plt.subplots(figsize=(10, 6))
    ax.barh(sorted_names[::-1], sorted_vals[::-1], color="#2563eb")
    ax.set_xlabel("Importance")
    ax.set_title("Random Forest Feature Importance")
    fig.tight_layout()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output_path, dpi=120)
    plt.close(fig)


def train_model(
    labels_path: Path | str,
    db_path: Path | str | None = None,
    model_path: Path | str | None = None,
) -> dict:
    """Train Random Forest on labeled windows and persist model + metrics."""
    labels = load_labeled_windows(Path(labels_path))
    conn = init_db(db_path or DB_PATH)
    dataset = build_training_dataset(conn, labels)
    conn.close()

    if dataset.empty or len(dataset) < 4:
        raise ValueError(
            "Insufficient training data. Capture traffic and label at least "
            "4 windows in data/labels.json before training."
        )

    X = dataset[FEATURE_COLUMNS].values
    y = dataset["label"].values

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=ML_TEST_SIZE,
        random_state=ML_RANDOM_STATE,
        stratify=y if len(np.unique(y)) > 1 else None,
    )

    model = RandomForestClassifier(
        n_estimators=ML_N_ESTIMATORS,
        random_state=ML_RANDOM_STATE,
        class_weight="balanced",
    )
    model.fit(X_train, y_train)
    y_pred = model.predict(X_test)

    metrics = evaluate_model(y_test, y_pred)
    report = classification_report(y_test, y_pred, zero_division=0)

    out_model = Path(model_path) if model_path else MODEL_PATH
    out_model.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, out_model)

    plot_feature_importance(model, IMPORTANCE_PLOT_PATH)

    metrics_payload = {
        **metrics,
        "train_samples": len(X_train),
        "test_samples": len(X_test),
        "classification_report": report,
    }
    METRICS_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(METRICS_PATH, "w", encoding="utf-8") as f:
        json.dump(metrics_payload, f, indent=2)

    print(f"Model saved to {out_model}")
    print(f"F1 Score: {metrics['f1']:.4f}")
    print(f"Precision: {metrics['precision']:.4f}")
    print(f"Recall: {metrics['recall']:.4f}")
    print(f"False Positive Rate: {metrics['false_positive_rate']:.4f}")
    print(report)

    return metrics_payload


def main() -> None:
    parser = argparse.ArgumentParser(description="NetGuard ML training pipeline")
    parser.add_argument(
        "--labels",
        default=str(DATA_DIR / "labels.json"),
        help="JSON file with labeled time windows",
    )
    parser.add_argument("--db", default=str(DB_PATH))
    parser.add_argument("--model", default=str(MODEL_PATH))
    args = parser.parse_args()
    train_model(labels_path=args.labels, db_path=args.db, model_path=args.model)


if __name__ == "__main__":
    main()
