"""SQLite schema and connection helpers."""

import sqlite3
from pathlib import Path

from config import DATA_DIR, DB_PATH

PACKETS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS packets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    src_port INTEGER,
    dst_port INTEGER,
    protocol TEXT NOT NULL,
    payload_size INTEGER NOT NULL,
    tcp_flags TEXT,
    dns_query TEXT
);
"""

ALERTS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    alert_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    description TEXT NOT NULL,
    source TEXT NOT NULL,
    confidence REAL
);
"""

INDEXES_SQL = [
    "CREATE INDEX IF NOT EXISTS idx_packets_timestamp ON packets(timestamp);",
    "CREATE INDEX IF NOT EXISTS idx_packets_src_ip ON packets(src_ip);",
    "CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);",
    "CREATE INDEX IF NOT EXISTS idx_alerts_src_ip ON alerts(src_ip);",
]


def get_connection(db_path: Path | str | None = None) -> sqlite3.Connection:
    path = Path(db_path) if db_path else DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: Path | str | None = None) -> sqlite3.Connection:
    conn = get_connection(db_path)
    conn.execute(PACKETS_TABLE_SQL)
    conn.execute(ALERTS_TABLE_SQL)
    for stmt in INDEXES_SQL:
        conn.execute(stmt)
    conn.commit()
    return conn


def ensure_data_dir() -> None:
    from config import SAMPLES_DIR

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    SAMPLES_DIR.mkdir(parents=True, exist_ok=True)
