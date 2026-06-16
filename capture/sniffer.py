"""Live packet capture and parsing using Scapy."""

from __future__ import annotations

import argparse
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from scapy.all import (
    DNS,
    DNSQR,
    ICMP,
    IP,
    TCP,
    UDP,
    rdpcap,
    sniff,
)

from config import DB_PATH
from db.schema import init_db

INSERT_PACKET_SQL = """
INSERT INTO packets (
    timestamp, src_ip, dst_ip, src_port, dst_port,
    protocol, payload_size, tcp_flags, dns_query
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
"""


def _format_tcp_flags(tcp_layer: TCP) -> str:
    flags = []
    flag_map = [
        ("F", "FIN"),
        ("S", "SYN"),
        ("R", "RST"),
        ("P", "PSH"),
        ("A", "ACK"),
        ("U", "URG"),
    ]
    for char, name in flag_map:
        if getattr(tcp_layer.flags, char, False):
            flags.append(name)
    return "-".join(flags) if flags else "NONE"


def _extract_dns_query(packet: Any) -> str | None:
    if not packet.haslayer(DNS):
        return None
    dns = packet[DNS]
    if dns.qd is None:
        return None
    qname = dns.qd.qname
    if isinstance(qname, bytes):
        return qname.decode(errors="replace").rstrip(".")
    return str(qname).rstrip(".")


def parse_packet(packet: Any) -> dict[str, Any] | None:
    """Parse a Scapy packet into a row dict for the packets table."""
    if not packet.haslayer(IP):
        return None

    ip = packet[IP]
    src_ip = ip.src
    dst_ip = ip.dst
    payload_size = len(packet)
    src_port: int | None = None
    dst_port: int | None = None
    protocol = "OTHER"
    tcp_flags: str | None = None
    dns_query: str | None = None

    if packet.haslayer(TCP):
        tcp = packet[TCP]
        src_port = int(tcp.sport)
        dst_port = int(tcp.dport)
        tcp_flags = _format_tcp_flags(tcp)
        if packet.haslayer(DNS):
            protocol = "DNS"
            dns_query = _extract_dns_query(packet)
        else:
            protocol = "TCP"
    elif packet.haslayer(UDP):
        udp = packet[UDP]
        src_port = int(udp.sport)
        dst_port = int(udp.dport)
        if packet.haslayer(DNS):
            protocol = "DNS"
            dns_query = _extract_dns_query(packet)
        else:
            protocol = "UDP"
    elif packet.haslayer(ICMP):
        protocol = "ICMP"
    else:
        protocol = "OTHER"

    timestamp = datetime.now(timezone.utc).isoformat(timespec="milliseconds")

    return {
        "timestamp": timestamp,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "payload_size": payload_size,
        "tcp_flags": tcp_flags,
        "dns_query": dns_query,
    }


class PacketSniffer:
    """Captures live traffic or replays a pcap file into SQLite."""

    def __init__(
        self,
        db_path: Path | str | None = None,
        interface: str | None = None,
    ) -> None:
        self.db_path = Path(db_path) if db_path else DB_PATH
        self.interface = interface
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._conn: sqlite3.Connection | None = None

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def _get_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = init_db(self.db_path)
        return self._conn

    def _write_packet(self, packet: Any) -> None:
        row = parse_packet(packet)
        if row is None:
            return
        conn = self._get_conn()
        conn.execute(
            INSERT_PACKET_SQL,
            (
                row["timestamp"],
                row["src_ip"],
                row["dst_ip"],
                row["src_port"],
                row["dst_port"],
                row["protocol"],
                row["payload_size"],
                row["tcp_flags"],
                row["dns_query"],
            ),
        )
        conn.commit()

    def _packet_handler(self, packet: Any) -> None:
        if self._stop_event.is_set():
            return
        self._write_packet(packet)

    def start_live(self) -> None:
        if self.is_running:
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_live,
            name="netguard-sniffer",
            daemon=True,
        )
        self._thread.start()

    def _run_live(self) -> None:
        sniff(
            iface=self.interface,
            prn=self._packet_handler,
            store=False,
            stop_filter=lambda _: self._stop_event.is_set(),
        )

    def ingest_pcap(self, pcap_path: Path | str) -> int:
        """Replay a pcap file into the database. Returns packet count."""
        path = Path(pcap_path)
        if not path.exists():
            raise FileNotFoundError(f"PCAP not found: {path}")
        count = 0
        for packet in rdpcap(str(path)):
            row = parse_packet(packet)
            if row is None:
                continue
            conn = self._get_conn()
            conn.execute(
                INSERT_PACKET_SQL,
                (
                    row["timestamp"],
                    row["src_ip"],
                    row["dst_ip"],
                    row["src_port"],
                    row["dst_port"],
                    row["protocol"],
                    row["payload_size"],
                    row["tcp_flags"],
                    row["dns_query"],
                ),
            )
            count += 1
        self._get_conn().commit()
        return count

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5)
        self._thread = None
        if self._conn:
            self._conn.close()
            self._conn = None


def run_sniffer(
    interface: str | None = None,
    pcap: str | None = None,
    db_path: Path | str | None = None,
) -> None:
    """CLI entry point for the capture engine."""
    sniffer = PacketSniffer(db_path=db_path, interface=interface)
    if pcap:
        count = sniffer.ingest_pcap(pcap)
        print(f"Ingested {count} packets from {pcap}")
        return

    print(f"Starting live capture on interface: {interface or 'default'}")
    sniffer.start_live()
    try:
        while sniffer.is_running:
            sniffer._thread.join(timeout=1)
    except KeyboardInterrupt:
        print("\nStopping capture...")
        sniffer.stop()


def main() -> None:
    parser = argparse.ArgumentParser(description="NetGuard packet capture engine")
    parser.add_argument("-i", "--interface", help="Network interface to sniff")
    parser.add_argument("-r", "--pcap", help="Replay packets from a .pcap file")
    parser.add_argument("--db", default=str(DB_PATH), help="SQLite database path")
    args = parser.parse_args()
    run_sniffer(interface=args.interface, pcap=args.pcap, db_path=args.db)


if __name__ == "__main__":
    main()
