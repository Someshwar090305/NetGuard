"""NetGuard Streamlit monitoring dashboard."""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

import streamlit as st

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config import DASHBOARD_REFRESH_SECONDS, DB_PATH
from dashboard.charts import (
    dashboard_metrics,
    packets_per_second_chart,
    protocol_breakdown_chart,
    recent_alerts_table,
    top_talkers_table,
)
from db.schema import init_db
from detection.rules import run_detection_cycle
from ml.classifier import run_inference_cycle

st.set_page_config(
    page_title="NetGuard NIDS",
    page_icon="🛡️",
    layout="wide",
)

SEVERITY_BADGE = {
    "HIGH": "🔴 HIGH",
    "MEDIUM": "🟡 MEDIUM",
    "LOW": "🟢 LOW",
}


def _list_interfaces() -> list[str]:
    try:
        from scapy.all import get_if_list

        return get_if_list() or ["default"]
    except Exception:
        return ["default"]


def _render_header() -> tuple[str, str, bool]:
    st.title("🛡️ NetGuard NIDS")
    st.caption("Network Intrusion Detection — Capture · Detect · Classify · Alert")

    col1, col2, col3, col4 = st.columns([2, 2, 2, 1])
    with col1:
        mode = st.radio(
            "Detection Mode",
            ["Rule-Based Only", "Rule + ML"],
            horizontal=True,
            key="detection_mode",
        )
    with col2:
        interfaces = _list_interfaces()
        interface = st.selectbox("Interface", interfaces, key="interface")
    with col3:
        capture_running = st.session_state.get("capture_running", False)
        if capture_running:
            if st.button("⏹ Stop Capture", type="primary"):
                proc = st.session_state.get("capture_proc")
                if proc:
                    proc.terminate()
                st.session_state["capture_running"] = False
                st.rerun()
        else:
            if st.button("▶ Start Capture"):
                cmd = [
                    sys.executable,
                    str(PROJECT_ROOT / "capture" / "sniffer.py"),
                    "--db",
                    str(DB_PATH),
                ]
                if interface != "default":
                    cmd.extend(["-i", interface])
                proc = subprocess.Popen(cmd)
                st.session_state["capture_proc"] = proc
                st.session_state["capture_running"] = True
                st.rerun()
    with col4:
        st.metric("Refresh", f"{DASHBOARD_REFRESH_SECONDS}s")

    return mode, interface, capture_running


def _run_background_engines(include_ml: bool) -> None:
    conn = init_db(DB_PATH)
    run_detection_cycle(conn=conn)
    if include_ml:
        try:
            run_inference_cycle(conn=conn)
        except FileNotFoundError:
            st.sidebar.warning("ML model not found. Train with ml/trainer.py first.")
    conn.close()


def main() -> None:
    mode, _, _ = _render_header()
    include_ml = mode == "Rule + ML"

    _run_background_engines(include_ml)

    conn = init_db(DB_PATH)
    metrics = dashboard_metrics(conn)

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Total Packets", f"{metrics['total_packets']:,}")
    m2.metric("Active Alerts (1h)", metrics["active_alerts"])
    m3.metric("Top Protocol", metrics["top_protocol"])
    m4.metric("Packets/sec", metrics["packets_per_second"])

    chart_left, chart_right = st.columns(2)
    with chart_left:
        st.plotly_chart(protocol_breakdown_chart(conn), use_container_width=True)
    with chart_right:
        st.plotly_chart(packets_per_second_chart(conn), use_container_width=True)

    st.subheader("Top Talkers")
    talkers = top_talkers_table(conn)
    if talkers.empty:
        st.info("No packets captured yet. Start capture or ingest a sample pcap.")
    else:
        st.dataframe(talkers, use_container_width=True, hide_index=True)

    st.subheader("Alert Feed")
    alerts = recent_alerts_table(conn, include_ml=include_ml)
    if alerts.empty:
        st.success("No alerts — traffic looks normal.")
    else:
        display = alerts.copy()
        display["severity"] = display["severity"].map(
            lambda s: SEVERITY_BADGE.get(s, s)
        )
        st.dataframe(display, use_container_width=True, hide_index=True)

    conn.close()

    time.sleep(DASHBOARD_REFRESH_SECONDS)
    st.rerun()


if __name__ == "__main__":
    main()
