"""Unit tests for NetGuard modules."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import pytest
from scapy.all import IP, TCP, ICMP

from capture.sniffer import parse_packet
from db.schema import init_db
from detection.rules import run_detection_cycle
from ml.features import FEATURE_COLUMNS, engineer_features


class TestParsePacket:
    def test_tcp_syn_packet(self):
        pkt = IP(src="192.168.1.10", dst="192.168.1.1") / TCP(
            sport=54321, dport=443, flags="S"
        )
        row = parse_packet(pkt)
        assert row is not None
        assert row["protocol"] == "TCP"
        assert row["src_port"] == 54321
        assert row["dst_port"] == 443
        assert "SYN" in row["tcp_flags"]
        assert "ACK" not in row["tcp_flags"]

    def test_icmp_packet(self):
        pkt = IP(src="10.0.0.1", dst="10.0.0.2") / ICMP()
        row = parse_packet(pkt)
        assert row is not None
        assert row["protocol"] == "ICMP"
        assert row["src_port"] is None
        assert row["dst_port"] is None

    def test_non_ip_returns_none(self):
        from scapy.all import Ether

        pkt = Ether()
        assert parse_packet(pkt) is None


class TestDetectionRules:
    @pytest.fixture
    def db(self, tmp_path: Path) -> sqlite3.Connection:
        conn = init_db(tmp_path / "test.db")
        now = datetime.now(timezone.utc)
        ts = now.isoformat(timespec="milliseconds")
        # Port scan: 20 distinct ports from one IP
        for port in range(1, 21):
            conn.execute(
                """
                INSERT INTO packets (
                    timestamp, src_ip, dst_ip, src_port, dst_port,
                    protocol, payload_size, tcp_flags, dns_query
                ) VALUES (?, ?, ?, ?, ?, 'TCP', 60, 'SYN', NULL)
                """,
                (ts, "10.0.0.99", "192.168.1.1", 40000 + port, port),
            )
        conn.commit()
        return conn

    def test_port_scan_detected(self, db: sqlite3.Connection):
        alerts = run_detection_cycle(conn=db)
        types = [a["alert_type"] for a in alerts]
        assert "PORT_SCAN" in types


class TestFeatureEngineering:
    @pytest.fixture
    def db(self, tmp_path: Path) -> sqlite3.Connection:
        conn = init_db(tmp_path / "test.db")
        now = datetime.now(timezone.utc)
        ts = now.isoformat(timespec="milliseconds")
        for i in range(10):
            conn.execute(
                """
                INSERT INTO packets (
                    timestamp, src_ip, dst_ip, src_port, dst_port,
                    protocol, payload_size, tcp_flags, dns_query
                ) VALUES (?, '10.0.0.5', '8.8.8.8', 50000, ?, 'TCP', 100, 'SYN-ACK', NULL)
                """,
                (ts, 80 + i),
            )
        conn.commit()
        return conn

    def test_feature_columns_present(self, db: sqlite3.Connection):
        df = engineer_features(conn=db)
        assert not df.empty
        for col in FEATURE_COLUMNS:
            assert col in df.columns
        assert df.iloc[0]["packet_count"] == 10
        assert df.iloc[0]["unique_dst_ports"] == 10
