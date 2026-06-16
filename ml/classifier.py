"""Real-time ML inference on traffic windows."""

from __future__ import annotations

import argparse
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import joblib

from config import DB_PATH, MODEL_PATH, WINDOW_SECONDS
from db.schema import init_db
from ml.features import FEATURE_COLUMNS, engineer_features

INSERT_ALERT_SQL = """
INSERT INTO alerts (
    timestamp, alert_type, severity, src_ip, description, source, confidence
) VALUES (?, 'ML_ANOMALY', ?, ?, ?, 'ML', ?)
"""

DEDUP_ALERT_SQL = """
SELECT id FROM alerts
WHERE alert_type = 'ML_ANOMALY' AND src_ip = ? AND timestamp >= ?
LIMIT 1
"""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _severity_from_confidence(confidence: float) -> str:
    if confidence >= 0.85:
        return "HIGH"
    if confidence >= 0.65:
        return "MEDIUM"
    return "LOW"


def load_model(model_path: Path | str | None = None):
    path = Path(model_path) if model_path else MODEL_PATH
    if not path.exists():
        raise FileNotFoundError(
            f"Model not found at {path}. Run ml/trainer.py first."
        )
    return joblib.load(path)


def run_inference_cycle(
    conn: sqlite3.Connection | None = None,
    model=None,
    db_path: Path | str | None = None,
    model_path: Path | str | None = None,
    confidence_threshold: float = 0.5,
    dedup_seconds: int = 60,
) -> list[dict]:
    """Run ML inference on the current window. Returns new alerts."""
    own_conn = conn is None
    if conn is None:
        conn = init_db(db_path or DB_PATH)
    if model is None:
        model = load_model(model_path)

    features_df = engineer_features(conn=conn)
    if features_df.empty:
        if own_conn:
            conn.close()
        return []

    X = features_df[FEATURE_COLUMNS].values
    proba = model.predict_proba(X)
    classes = list(model.classes_)
    attack_idx = classes.index(1) if 1 in classes else -1
    if attack_idx < 0:
        if own_conn:
            conn.close()
        return []

    attack_probs = proba[:, attack_idx]
    alerts = []
    cutoff = (
        datetime.now(timezone.utc) - timedelta(seconds=dedup_seconds)
    ).isoformat(timespec="milliseconds")

    for i, (_, row) in enumerate(features_df.iterrows()):
        confidence = float(attack_probs[i])
        if confidence < confidence_threshold:
            continue
        src_ip = row["src_ip"]
        existing = conn.execute(
            DEDUP_ALERT_SQL, (src_ip, cutoff)
        ).fetchone()
        if existing:
            continue

        severity = _severity_from_confidence(confidence)
        desc = (
            f"ML anomaly detected: {src_ip} behavioral profile matches "
            f"attack pattern (confidence={confidence:.2f})"
        )
        conn.execute(
            INSERT_ALERT_SQL,
            (_utc_now_iso(), severity, src_ip, desc, confidence),
        )
        alerts.append(
            {
                "alert_type": "ML_ANOMALY",
                "src_ip": src_ip,
                "severity": severity,
                "confidence": confidence,
            }
        )

    conn.commit()
    if own_conn:
        conn.close()
    return alerts


def run_inference_loop(
    interval_seconds: float = 10.0,
    db_path: Path | str | None = None,
    model_path: Path | str | None = None,
    confidence_threshold: float = 0.5,
) -> None:
    conn = init_db(db_path or DB_PATH)
    model = load_model(model_path)
    print(f"ML inference running (interval={interval_seconds}s)")
    try:
        while True:
            alerts = run_inference_cycle(
                conn=conn,
                model=model,
                confidence_threshold=confidence_threshold,
            )
            for a in alerts:
                print(
                    f"  [ML/{a['severity']}] {a['src_ip']} "
                    f"confidence={a['confidence']:.2f}"
                )
            time.sleep(interval_seconds)
    except KeyboardInterrupt:
        print("\nStopping ML inference...")
    finally:
        conn.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="NetGuard ML inference")
    parser.add_argument("--db", default=str(DB_PATH))
    parser.add_argument("--model", default=str(MODEL_PATH))
    parser.add_argument("--interval", type=float, default=10.0)
    parser.add_argument("--threshold", type=float, default=0.5)
    args = parser.parse_args()
    if args.interval <= 0:
        alerts = run_inference_cycle(
            db_path=args.db,
            model_path=args.model,
            confidence_threshold=args.threshold,
        )
        print(f"Inference complete: {len(alerts)} alert(s)")
    else:
        run_inference_loop(
            interval_seconds=args.interval,
            db_path=args.db,
            model_path=args.model,
            confidence_threshold=args.threshold,
        )


if __name__ == "__main__":
    main()
