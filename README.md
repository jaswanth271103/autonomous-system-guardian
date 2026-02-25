# 🛡️ Autonomous System Guardian (ASG)

> **AI-powered real-time cybersecurity monitoring & autonomous threat response for Linux**

![Python](https://img.shields.io/badge/Python-3.10+-blue)
![Django](https://img.shields.io/badge/Django-4.2-green)
![ML](https://img.shields.io/badge/ML-IsolationForest-orange)
![License](https://img.shields.io/badge/License-MIT-purple)

---

## 🏗️ Architecture Overview

```
ASG/
├── main.py                  ← Orchestrator: starts monitor + Django
├── manage.py                ← Django management
├── requirements.txt
│
├── monitor/
│   ├── __init__.py
│   └── system_monitor.py   ← psutil + subprocess telemetry collector
│
├── ml_engine/
│   ├── __init__.py
│   └── anomaly_detector.py ← IsolationForest + rule engine + risk scoring
│
├── response/
│   ├── __init__.py
│   └── response_engine.py  ← Autonomous kill / iptables block
│
├── dashboard/
│   ├── __init__.py
│   ├── settings.py         ← Django config
│   ├── urls.py
│   ├── views.py            ← /  /api/state  /api/logs
│   ├── state.py            ← Thread-safe shared state singleton
│   └── templates/
│       └── dashboard/
│           └── index.html  ← Live dark-theme dashboard
│
└── logs/
    ├── asg.log             ← Main application log
    └── actions.log         ← Autonomous response audit log
```

---

## ⚡ Quick Start — Ubuntu / Debian

### 1. System Prerequisites
```bash
sudo apt update
sudo apt install -y python3.10 python3.10-venv python3-pip iptables
```

### 2. Clone & Virtual Environment
```bash
git clone https://github.com/your-org/ASG.git
cd ASG
python3.10 -m venv .venv
source .venv/bin/activate
```

### 3. Install Dependencies
```bash
pip install -r requirements.txt
```

### 4. Create Log Directory
```bash
mkdir -p logs
```

### 5. Run in Safe Simulation Mode (default)
```bash
# DRY_RUN=1 means kills/blocks are LOGGED but NOT executed
DRY_RUN=1 python main.py
```

### 6. Open Dashboard
```
http://localhost:8000
```

---

## 🔴 Live Mode (Real Actions)

> ⚠️ **Requires root** for iptables and process kill.

```bash
# Live mode: actually kills processes & blocks IPs
sudo DRY_RUN=0 python main.py
```

---

## ⚙️ Configuration

| Environment Variable | Default | Description |
|---|---|---|
| `DRY_RUN` | `1` | `1` = simulate, `0` = execute real actions |
| `DJANGO_SETTINGS_MODULE` | `dashboard.settings` | Django settings module |

### Tuning in `main.py`
```python
BASELINE_DURATION = 60   # seconds to learn normal behavior
POLL_INTERVAL     = 2    # seconds between snapshots
```

### Tuning in `ml_engine/anomaly_detector.py`
```python
ANOMALY_RISK_THRESHOLD = 55   # 0–100 composite score trigger
RETRAIN_WINDOW         = 500  # rolling retrain sample buffer
contamination          = 0.05 # IsolationForest expected anomaly rate
```

---

## 🧠 How It Works

### Phase 1 — Baseline Learning (60s)
ASG silently monitors the system for 60 seconds, collecting 24-dimensional feature vectors including CPU, memory, network I/O, process counts, connection counts, and behavioral patterns. These are fed into `IsolationForest.fit()`.

### Phase 2 — Detection Mode
Every 2 seconds:
1. **Feature extraction** — 24 numerical features from the snapshot
2. **ML scoring** — IsolationForest assigns an anomaly score
3. **Rule engine** — Deterministic rules catch known attack signatures (crypto miners, port scanners, reverse shells, C2 beacons)
4. **Composite risk score** — `0.6 × ML + 0.4 × Rules` → 0–100
5. **Response trigger** — if score ≥ 55 or `label == -1`

### Phase 3 — Autonomous Response
| Risk | Action |
|---|---|
| ≥ 80 (CRITICAL) | Kill suspicious process + Block external IPs |
| ≥ 60 (HIGH) | Kill suspicious process |
| ≥ 40 (MEDIUM) | Log & alert only |

---

## 🔍 Threat Detection Capabilities

| Threat | Detection Method |
|---|---|
| Crypto-miners (XMRig, minerd) | Process name + high CPU rule |
| Port scanners (nmap, masscan) | Connection count anomaly |
| Reverse shells (nc, ncat) | Process name + suspicious port |
| Data exfiltration | Outbound traffic spike (>50 MB/s) |
| Fork bombs | Process count explosion |
| Rootkit behavior | Root process in `/tmp` rule |
| C2 beacons | New short-lived processes (age < 5s) |
| Memory DoS | Memory % + swap spike |
| Known backdoor ports | Port 4444, 31337, 1337, 6666, etc. |

---

## 📡 API Endpoints

| Endpoint | Method | Response |
|---|---|---|
| `/` | GET | Live HTML dashboard |
| `/api/state` | GET | Full JSON system snapshot |
| `/api/logs` | GET | Action log, blocked IPs, killed PIDs |

### Sample `/api/state` response
```json
{
  "ready": true,
  "training": false,
  "risk_score": 12.4,
  "anomaly": false,
  "cpu": 23.5,
  "memory": 61.2,
  "net_connections": 42,
  "processes": [...],
  "details": [],
  "history": [...]
}
```

---

## 🚀 Production Deployment

```bash
# Use gunicorn instead of Django dev server
pip install gunicorn
# Start monitor in background, gunicorn in foreground
DRY_RUN=0 gunicorn dashboard.wsgi:application --bind 0.0.0.0:8000 --workers 2
```

> For systemd service unit files, see `docs/systemd.md`.

---

## 🛡️ Security Notes

- Run in `DRY_RUN=1` first to validate detection accuracy before enabling live actions
- Review `logs/actions.log` for all autonomous decisions
- Add IP whitelists in `response_engine.py` to prevent false-positive blocks
- The dashboard has no auth in dev mode — add Django auth or nginx basic auth in production

---

## 📊 Dashboard Features

- **Live risk gauge** — Colour-coded donut chart (green/yellow/red)
- **Time-series charts** — CPU, memory, network, risk score history
- **Per-core CPU grid** — Individual core utilisation
- **Process table** — Top 15 by CPU, with inline bar charts
- **Threat list** — Active anomaly detail cards with severity badges
- **Action log** — Autonomous response audit trail
- **Blocked IPs** — iptables block list
- **Listening ports** — Colour-coded (suspicious ports in red)
- **Auto-refresh** — Every 2 seconds via JSON polling

---

## 🤝 Contributing

PRs welcome. Please open an issue first for major changes.

---

*Built for the Hackathon — Autonomous AI Security Layer for Linux*
