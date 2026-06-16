# NetGuard NIDS

A four-layer Network Intrusion Detection System built in Python. NetGuard captures live network traffic, applies rule-based anomaly detection, trains a Random Forest classifier on self-generated traffic, and displays real-time alerts on a Streamlit dashboard.

## Architecture

```mermaid
flowchart TB
    subgraph L1["Layer 1 — Capture"]
        S[scapy sniffer] --> P[(packets table)]
    end
    subgraph L2["Layer 2 — Rules"]
        P --> R[detection/rules.py]
        R --> A[(alerts table)]
    end
    subgraph L3["Layer 3 — ML"]
        P --> F[ml/features.py]
        F --> T[ml/trainer.py]
        T --> M[model.pkl]
        F --> C[ml/classifier.py]
        C --> A
    end
    subgraph L4["Layer 4 — Dashboard"]
        P --> D[dashboard/app.py]
        A --> D
    end
```

## Quick Start

### 1. Install dependencies

```bash
python -m venv .venv
.venv\Scripts\activate        # Windows
pip install -r requirements.txt
```

> **Note:** Live capture requires [Npcap](https://npcap.com/) on Windows (run installer with "WinPcap API-compatible Mode").

### 2. Initialize the database

```bash
python -c "from db.schema import init_db; init_db()"
```

### 3. Capture traffic

```bash
# Live capture (requires admin / elevated shell)
python capture/sniffer.py -i "Ethernet"

# Or replay a sample pcap
python capture/sniffer.py -r data/samples/traffic.pcap
```

### 4. Run rule-based detection

```bash
python detection/rules.py --interval 10
```

### 5. Train the ML model

1. Capture ~30 minutes of normal traffic.
2. Simulate attacks locally (port scan, DNS flood).
3. Label time windows in `data/labels.json`:

```json
[
  {"window_start": "2026-06-16T10:00:00.000+00:00", "label": 0},
  {"window_start": "2026-06-16T10:30:00.000+00:00", "label": 1}
]
```

4. Train:

```bash
python ml/trainer.py --labels data/labels.json
```

### 6. Launch the dashboard

```bash
streamlit run dashboard/app.py
```

Open `http://localhost:8501` — the dashboard auto-refreshes every 3 seconds.

## Project Structure

```
capture/sniffer.py        Packet capture and parsing
detection/rules.py        Rule-based anomaly detectors
detection/queries.sql     Named SQL queries for rules
ml/features.py            12 flow-level features per IP/window
ml/trainer.py             Random Forest training pipeline
ml/classifier.py          Real-time ML inference
dashboard/app.py          Streamlit dashboard
dashboard/charts.py       Plotly chart builders
data/traffic.db           Shared SQLite database
data/model.pkl            Serialized model (after training)
config.py                 Tunable thresholds
tests/                    pytest unit tests
```

## Detection Rules

| Rule | Condition | Severity |
|------|-----------|----------|
| Port Scan | >15 distinct dst_ports in 60s | HIGH |
| SYN Flood | >200 SYN-only packets, <10% ACK completion | HIGH |
| DNS Flood | >100 DNS queries in 60s | MEDIUM |
| DNS Tunneling | Query name >50 characters | HIGH |

Thresholds are configurable in `config.py`.

## ML Features

Twelve behavioral features per source IP per 60-second window: packet count, unique ports/IPs, payload stats, SYN/SYN-ACK/RST/ICMP/DNS/TCP ratios, max DNS query length, and bytes/sec.

Primary evaluation metric: **F1 Score** (target > 0.80).

## Running Tests

```bash
pytest tests/ -v
```

## License

MIT — portfolio / educational use only. Not intended for production deployment.
