"""Feature engineering from packets table."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd

from config import DB_PATH, WINDOW_SECONDS

FEATURE_COLUMNS = [
    "packet_count",
    "unique_dst_ports",
    "unique_dst_ips",
    "avg_payload_size",
    "syn_ratio",
    "syn_ack_ratio",
    "rst_ratio",
    "icmp_ratio",
    "dns_ratio",
    "dns_query_max_len",
    "tcp_ratio",
    "bytes_per_second",
]


def _window_start_iso(window_seconds: int, end: datetime | None = None) -> str:
    end_time = end or datetime.now(timezone.utc)
    start = end_time - timedelta(seconds=window_seconds)
    return start.isoformat(timespec="milliseconds")


def _load_window_packets(
    conn: sqlite3.Connection,
    window_start: str,
    window_end: str | None = None,
) -> pd.DataFrame:
    if window_end:
        query = "SELECT * FROM packets WHERE timestamp >= ? AND timestamp < ?"
        df = pd.read_sql_query(query, conn, params=(window_start, window_end))
    else:
        query = "SELECT * FROM packets WHERE timestamp >= ?"
        df = pd.read_sql_query(query, conn, params=(window_start,))
    return df


def _compute_features_for_group(
    group: pd.DataFrame, window_seconds: int
) -> dict:
    total = len(group)
    if total == 0:
        return {}

    syn_only = (
        group["tcp_flags"].fillna("").str.contains("SYN")
        & ~group["tcp_flags"].fillna("").str.contains("ACK")
    ).sum()
    syn_ack_count = (
        group["tcp_flags"].fillna("").str.contains("SYN")
        & group["tcp_flags"].fillna("").str.contains("ACK")
    ).sum()
    rst_count = group["tcp_flags"].fillna("").str.contains("RST").sum()
    icmp_count = (group["protocol"] == "ICMP").sum()
    dns_count = (group["protocol"] == "DNS").sum()
    tcp_count = (group["protocol"] == "TCP").sum()

    dns_lengths = group.loc[group["dns_query"].notna(), "dns_query"].astype(str)
    dns_max_len = int(dns_lengths.str.len().max()) if len(dns_lengths) else 0

    return {
        "packet_count": total,
        "unique_dst_ports": int(group["dst_port"].nunique()),
        "unique_dst_ips": int(group["dst_ip"].nunique()),
        "avg_payload_size": float(group["payload_size"].mean()),
        "syn_ratio": float(syn_only / total),
        "syn_ack_ratio": float(syn_ack_count / total),
        "rst_ratio": float(rst_count / total),
        "icmp_ratio": float(icmp_count / total),
        "dns_ratio": float(dns_count / total),
        "dns_query_max_len": dns_max_len,
        "tcp_ratio": float(tcp_count / total),
        "bytes_per_second": float(group["payload_size"].sum() / window_seconds),
    }


def engineer_features(
    conn: sqlite3.Connection | None = None,
    db_path: Path | str | None = None,
    window_seconds: int = WINDOW_SECONDS,
    window_end: datetime | None = None,
) -> pd.DataFrame:
    """
    Aggregate packet-level data into one row per src_ip for the time window.
    Returns a DataFrame with src_ip + 12 feature columns.
    """
    own_conn = conn is None
    if conn is None:
        from db.schema import get_connection

        conn = get_connection(db_path or DB_PATH)

    end_time = window_end or datetime.now(timezone.utc)
    window_start = _window_start_iso(window_seconds, end_time)
    window_end_iso = end_time.isoformat(timespec="milliseconds")

    df = _load_window_packets(conn, window_start, window_end_iso)
    if df.empty:
        result = pd.DataFrame(columns=["src_ip"] + FEATURE_COLUMNS)
        if own_conn:
            conn.close()
        return result

    rows = []
    for src_ip, group in df.groupby("src_ip"):
        features = _compute_features_for_group(group, window_seconds)
        rows.append({"src_ip": src_ip, **features})

    result = pd.DataFrame(rows)
    if own_conn:
        conn.close()
    return result


def engineer_features_for_windows(
    conn: sqlite3.Connection,
    window_starts: list[str],
    window_seconds: int = WINDOW_SECONDS,
    label: int | None = None,
) -> pd.DataFrame:
    """
    Build feature rows for multiple historical windows (used in training).
    Each window_start defines the beginning of a 60s window.
    """
    all_rows = []
    for ws in window_starts:
        start_dt = datetime.fromisoformat(ws)
        end_dt = start_dt + timedelta(seconds=window_seconds)
        df = _load_window_packets(
            conn,
            ws,
            end_dt.isoformat(timespec="milliseconds"),
        )
        if df.empty:
            continue
        for src_ip, group in df.groupby("src_ip"):
            features = _compute_features_for_group(group, window_seconds)
            row = {"src_ip": src_ip, "window_start": ws, **features}
            if label is not None:
                row["label"] = label
            all_rows.append(row)

    if not all_rows:
        return pd.DataFrame(columns=["src_ip", "window_start"] + FEATURE_COLUMNS)
    return pd.DataFrame(all_rows)
