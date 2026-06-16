"""Central configuration for NetGuard NIDS."""

from dataclasses import dataclass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent
DATA_DIR = PROJECT_ROOT / "data"
DB_PATH = DATA_DIR / "traffic.db"
MODEL_PATH = DATA_DIR / "model.pkl"
SAMPLES_DIR = DATA_DIR / "samples"

# Rolling window for rules and ML feature engineering (seconds)
WINDOW_SECONDS = 60

# Rule-based detection thresholds
PORT_SCAN_DISTINCT_PORTS = 15
SYN_FLOOD_SYN_COUNT = 200
SYN_FLOOD_ACK_COMPLETION_RATIO = 0.10
DNS_FLOOD_QUERY_COUNT = 100
DNS_TUNNEL_QUERY_LEN = 50

# Dashboard refresh interval (seconds)
DASHBOARD_REFRESH_SECONDS = 3

# ML training defaults
ML_TEST_SIZE = 0.20
ML_RANDOM_STATE = 42
ML_N_ESTIMATORS = 100


@dataclass(frozen=True)
class DetectionConfig:
    window_seconds: int = WINDOW_SECONDS
    port_scan_distinct_ports: int = PORT_SCAN_DISTINCT_PORTS
    syn_flood_syn_count: int = SYN_FLOOD_SYN_COUNT
    syn_flood_ack_completion_ratio: float = SYN_FLOOD_ACK_COMPLETION_RATIO
    dns_flood_query_count: int = DNS_FLOOD_QUERY_COUNT
    dns_tunnel_query_len: int = DNS_TUNNEL_QUERY_LEN


DEFAULT_DETECTION_CONFIG = DetectionConfig()
