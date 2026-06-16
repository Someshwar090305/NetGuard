"""Plotly chart builders for the NetGuard dashboard."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go

SEVERITY_COLORS = {
    "HIGH": "#ef4444",
    "MEDIUM": "#f59e0b",
    "LOW": "#22c55e",
}


def protocol_breakdown_chart(conn: sqlite3.Connection) -> go.Figure:
    df = pd.read_sql_query(
        """
        SELECT protocol, COUNT(*) AS count
        FROM packets
        GROUP BY protocol
        ORDER BY count DESC
        """,
        conn,
    )
    if df.empty:
        fig = go.Figure()
        fig.update_layout(title="Protocol Breakdown", height=350)
        return fig

    fig = px.pie(
        df,
        values="count",
        names="protocol",
        title="Protocol Breakdown",
        color_discrete_sequence=px.colors.qualitative.Set2,
    )
    fig.update_layout(height=350, margin=dict(t=40, b=20, l=20, r=20))
    return fig


def packets_per_second_chart(
    conn: sqlite3.Connection, minutes: int = 5
) -> go.Figure:
    cutoff = (
        datetime.now(timezone.utc) - timedelta(minutes=minutes)
    ).isoformat(timespec="milliseconds")

    df = pd.read_sql_query(
        """
        SELECT timestamp FROM packets
        WHERE timestamp >= ?
        ORDER BY timestamp
        """,
        conn,
        params=(cutoff,),
    )

    fig = go.Figure()
    if df.empty:
        fig.update_layout(title="Packets per Second", height=350, yaxis_title="pps")
        return fig

    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)
    df["second"] = df["timestamp"].dt.floor("s")
    grouped = df.groupby("second").size().reset_index(name="count")

    fig.add_trace(
        go.Scatter(
            x=grouped["second"],
            y=grouped["count"],
            mode="lines+markers",
            line=dict(color="#2563eb", width=2),
            name="Packets/sec",
        )
    )
    fig.update_layout(
        title="Packets per Second",
        height=350,
        xaxis_title="Time (UTC)",
        yaxis_title="Packets/sec",
        margin=dict(t=40, b=20, l=20, r=20),
    )
    return fig


def top_talkers_table(conn: sqlite3.Connection, limit: int = 10) -> pd.DataFrame:
    df = pd.read_sql_query(
        """
        SELECT
            p.src_ip,
            COUNT(*) AS packet_count,
            GROUP_CONCAT(DISTINCT p.protocol) AS protocols,
            CASE WHEN a.src_ip IS NOT NULL THEN 1 ELSE 0 END AS has_alert
        FROM packets p
        LEFT JOIN (
            SELECT DISTINCT src_ip FROM alerts
        ) a ON p.src_ip = a.src_ip
        GROUP BY p.src_ip
        ORDER BY packet_count DESC
        LIMIT ?
        """,
        conn,
        params=(limit,),
    )
    if not df.empty:
        df["has_alert"] = df["has_alert"].map({1: "Yes", 0: "No"})
    return df


def recent_alerts_table(
    conn: sqlite3.Connection,
    limit: int = 50,
    include_ml: bool = True,
) -> pd.DataFrame:
    if include_ml:
        source_filter = ""
    else:
        source_filter = "WHERE source = 'RULE'"

    df = pd.read_sql_query(
        f"""
        SELECT timestamp, alert_type, severity, src_ip, description, source, confidence
        FROM alerts
        {source_filter}
        ORDER BY timestamp DESC
        LIMIT ?
        """,
        conn,
        params=(limit,),
    )
    return df


def dashboard_metrics(conn: sqlite3.Connection) -> dict:
    total_packets = conn.execute("SELECT COUNT(*) FROM packets").fetchone()[0]
    active_alerts = conn.execute(
        """
        SELECT COUNT(*) FROM alerts
        WHERE timestamp >= datetime('now', '-1 hour')
        """
    ).fetchone()[0]

    top_protocol_row = conn.execute(
        """
        SELECT protocol, COUNT(*) AS c FROM packets
        GROUP BY protocol ORDER BY c DESC LIMIT 1
        """
    ).fetchone()
    top_protocol = top_protocol_row[0] if top_protocol_row else "N/A"

    one_min_ago = (
        datetime.now(timezone.utc) - timedelta(minutes=1)
    ).isoformat(timespec="milliseconds")
    recent_count = conn.execute(
        "SELECT COUNT(*) FROM packets WHERE timestamp >= ?",
        (one_min_ago,),
    ).fetchone()[0]
    pps = round(recent_count / 60.0, 2)

    return {
        "total_packets": total_packets,
        "active_alerts": active_alerts,
        "top_protocol": top_protocol,
        "packets_per_second": pps,
    }
