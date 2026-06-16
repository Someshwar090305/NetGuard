"""Rule-based anomaly detection engine."""

from __future__ import annotations

import argparse
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from config import DB_PATH, DEFAULT_DETECTION_CONFIG, DetectionConfig
from db.schema import init_db

INSERT_ALERT_SQL = """
INSERT INTO alerts (
    timestamp, alert_type, severity, src_ip, description, source, confidence
) VALUES (?, ?, ?, ?, ?, 'RULE', NULL)
"""

DEDUP_ALERT_SQL = """
SELECT id FROM alerts
WHERE alert_type = ? AND src_ip = ? AND timestamp >= ?
LIMIT 1
"""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _window_start_iso(window_seconds: int) -> str:
    start = datetime.now(timezone.utc) - timedelta(seconds=window_seconds)
    return start.isoformat(timespec="milliseconds")


def _recent_duplicate(
    conn: sqlite3.Connection,
    alert_type: str,
    src_ip: str,
    dedup_seconds: int = 60,
) -> bool:
    cutoff = (
        datetime.now(timezone.utc) - timedelta(seconds=dedup_seconds)
    ).isoformat(timespec="milliseconds")
    row = conn.execute(
        DEDUP_ALERT_SQL, (alert_type, src_ip, cutoff)
    ).fetchone()
    return row is not None


def _insert_alert(
    conn: sqlite3.Connection,
    alert_type: str,
    severity: str,
    src_ip: str,
    description: str,
    dedup_seconds: int = 60,
) -> bool:
    if _recent_duplicate(conn, alert_type, src_ip, dedup_seconds):
        return False
    conn.execute(
        INSERT_ALERT_SQL,
        (_utc_now_iso(), alert_type, severity, src_ip, description),
    )
    return True


def detect_port_scans(
    conn: sqlite3.Connection,
    cfg: DetectionConfig,
    window_start: str,
) -> list[dict]:
    sql = """
    SELECT src_ip, COUNT(DISTINCT dst_port) AS distinct_ports
    FROM packets
    WHERE timestamp >= ?
      AND dst_port IS NOT NULL
    GROUP BY src_ip
    HAVING COUNT(DISTINCT dst_port) > ?
    """
    rows = conn.execute(
        sql, (window_start, cfg.port_scan_distinct_ports)
    ).fetchall()
    alerts = []
    for row in rows:
        src_ip = row["src_ip"]
        count = row["distinct_ports"]
        desc = (
            f"Port scan detected: {src_ip} contacted {count} distinct "
            f"destination ports in {cfg.window_seconds}s"
        )
        if _insert_alert(conn, "PORT_SCAN", "HIGH", src_ip, desc):
            alerts.append(
                {"alert_type": "PORT_SCAN", "src_ip": src_ip, "severity": "HIGH"}
            )
    return alerts


def detect_syn_floods(
    conn: sqlite3.Connection,
    cfg: DetectionConfig,
    window_start: str,
) -> list[dict]:
    sql = """
    SELECT src_ip,
           SUM(CASE
               WHEN tcp_flags LIKE '%SYN%' AND tcp_flags NOT LIKE '%ACK%'
               THEN 1 ELSE 0
           END) AS syn_only_count,
           SUM(CASE
               WHEN tcp_flags LIKE '%SYN%' AND tcp_flags LIKE '%ACK%'
               THEN 1 ELSE 0
           END) AS syn_ack_count
    FROM packets
    WHERE timestamp >= ?
      AND protocol = 'TCP'
    GROUP BY src_ip
    """
    rows = conn.execute(sql, (window_start,)).fetchall()
    alerts = []
    for row in rows:
        syn_only = row["syn_only_count"] or 0
        syn_ack = row["syn_ack_count"] or 0
        if syn_only <= cfg.syn_flood_syn_count:
            continue
        total_syn = syn_only + syn_ack
        completion = syn_ack / total_syn if total_syn else 0.0
        if completion >= cfg.syn_flood_ack_completion_ratio:
            continue
        src_ip = row["src_ip"]
        pct = completion * 100
        desc = (
            f"SYN flood detected: {src_ip} sent {syn_only} SYN packets "
            f"with only {pct:.1f}% handshake completion in "
            f"{cfg.window_seconds}s"
        )
        if _insert_alert(conn, "SYN_FLOOD", "HIGH", src_ip, desc):
            alerts.append(
                {"alert_type": "SYN_FLOOD", "src_ip": src_ip, "severity": "HIGH"}
            )
    return alerts


def detect_dns_anomalies(
    conn: sqlite3.Connection,
    cfg: DetectionConfig,
    window_start: str,
) -> list[dict]:
    alerts = []

    flood_sql = """
    SELECT src_ip, COUNT(*) AS dns_count
    FROM packets
    WHERE timestamp >= ?
      AND protocol = 'DNS'
    GROUP BY src_ip
    HAVING COUNT(*) > ?
    """
    for row in conn.execute(
        flood_sql, (window_start, cfg.dns_flood_query_count)
    ):
        src_ip = row["src_ip"]
        count = row["dns_count"]
        desc = (
            f"DNS flood detected: {src_ip} sent {count} DNS queries "
            f"in {cfg.window_seconds}s"
        )
        if _insert_alert(conn, "DNS_FLOOD", "MEDIUM", src_ip, desc):
            alerts.append(
                {"alert_type": "DNS_FLOOD", "src_ip": src_ip, "severity": "MEDIUM"}
            )

    tunnel_sql = """
    SELECT DISTINCT src_ip, dns_query, LENGTH(dns_query) AS query_len
    FROM packets
    WHERE timestamp >= ?
      AND protocol = 'DNS'
      AND dns_query IS NOT NULL
      AND LENGTH(dns_query) > ?
    """
    for row in conn.execute(
        tunnel_sql, (window_start, cfg.dns_tunnel_query_len)
    ):
        src_ip = row["src_ip"]
        qname = row["dns_query"]
        qlen = row["query_len"]
        desc = (
            f"DNS tunneling suspected: {src_ip} queried '{qname}' "
            f"({qlen} chars) — unusually long subdomain"
        )
        if _insert_alert(conn, "DNS_FLOOD", "HIGH", src_ip, desc):
            alerts.append(
                {"alert_type": "DNS_FLOOD", "src_ip": src_ip, "severity": "HIGH"}
            )

    return alerts


def run_detection_cycle(
    conn: sqlite3.Connection | None = None,
    cfg: DetectionConfig | None = None,
    db_path: Path | str | None = None,
) -> list[dict]:
    """Run all rule-based detectors once. Returns newly created alerts."""
    config = cfg or DEFAULT_DETECTION_CONFIG
    own_conn = conn is None
    if conn is None:
        conn = init_db(db_path or DB_PATH)

    window_start = _window_start_iso(config.window_seconds)
    all_alerts: list[dict] = []
    all_alerts.extend(detect_port_scans(conn, config, window_start))
    all_alerts.extend(detect_syn_floods(conn, config, window_start))
    all_alerts.extend(detect_dns_anomalies(conn, config, window_start))
    conn.commit()

    if own_conn:
        conn.close()
    return all_alerts


def run_detection_loop(
    interval_seconds: float = 10.0,
    db_path: Path | str | None = None,
    cfg: DetectionConfig | None = None,
) -> None:
    """Continuously run detection on a fixed interval."""
    conn = init_db(db_path or DB_PATH)
    print(f"Detection engine running (interval={interval_seconds}s)")
    try:
        while True:
            alerts = run_detection_cycle(conn=conn, cfg=cfg)
            if alerts:
                for a in alerts:
                    print(f"  [{a['severity']}] {a['alert_type']} from {a['src_ip']}")
            time.sleep(interval_seconds)
    except KeyboardInterrupt:
        print("\nStopping detection engine...")
    finally:
        conn.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="NetGuard rule-based detection")
    parser.add_argument("--db", default=str(DB_PATH), help="SQLite database path")
    parser.add_argument(
        "--interval",
        type=float,
        default=10.0,
        help="Seconds between detection cycles (0 = run once)",
    )
    args = parser.parse_args()
    if args.interval <= 0:
        alerts = run_detection_cycle(db_path=args.db)
        print(f"Detection complete: {len(alerts)} alert(s) generated")
    else:
        run_detection_loop(interval_seconds=args.interval, db_path=args.db)


if __name__ == "__main__":
    main()
