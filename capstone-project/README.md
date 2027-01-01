# 🛡️ NIDS Sentinel — Intelligent Network Intrusion Detection Workstation

> **"See every threat before it becomes a breach."**
>
> A real-time, hybrid Network Intrusion Detection System (NIDS) that monitors live network traffic, classifies malicious activity using stateful rules and a 4-model ML/DL ensemble, explains every alert in plain English, and lets operators tune false positives without downtime.

[Live Dashboard](http://127.0.0.1:8081/) • [Explore Features](#-key-features) • [How It Works](#-how-nids-sentinel-works-step-by-step-flow) • [Tech Stack](#-tech-stack) • [Quick Setup](#-quick-setup--run-locally)

---

## 🎯 Project Overview & Purpose

Modern networks face constant, evolving threats that legacy firewalls and static signature rules routinely miss or misclassify:

- ❌ **Blind Spots to Unknown Attacks:** Signature-only firewalls miss zero-day anomalies and unusual traffic patterns.
- ❌ **High False-Positive Fatigue:** Legitimate background traffic triggers noisy alarms that bury real intrusions.
- ❌ **Slow Manual Investigation:** Raw packet dumps give little context to non-expert operators.
- ❌ **Single-Interface Limitations:** Many student NIDS scripts only listen on one hardcoded adapter or rely on simulated data.
- ❌ **Static, Un-tunable Models:** Updating rules or retraining models typically requires code edits and downtime.

### 💡 The Solution: NIDS Sentinel

**NIDS Sentinel** is a full-stack real-time security workstation for your network.

It captures live packets across **Wi-Fi, Ethernet, Mobile Hotspot, and Bluetooth**, converts them into 10-second sliding-window flow vectors, scores every flow with both **deterministic rules and a Random Forest + Isolation Forest + PyTorch 1D-CNN ensemble**, explains *why* an alert fired with recommended remediation steps, and streams everything live to a cross-platform web & mobile dashboard.

---

## ✨ Key Features

| Feature | What It Does | Key Advantage |
|---|---|---|
| **⚡ Multi-NIC Live Capture** | Sniffs simultaneously across Wi-Fi, Ethernet, Mobile Hotspot, and Bluetooth via Scapy/Npcap with hot-plug auto-reconciliation. | Works regardless of which connection is active (or even offline LANs). |
| **🧠 Hybrid Rule + ML/DL Core** | Pairs 5 stateful sliding-window rules with **RF Binary**, **RF Multiclass**, **PyTorch 1D-CNN**, and **Isolation Forest**. | Catches both known flood/scan bursts and novel zero-day anomalies. |
| **💬 Plain-English Explainability** | Generates *"Why This Was Flagged"* reasons and actionable *"Recommended Actions"* on every alert. | Understandable by both SOC analysts and first-time users. |
| **🔕 Allowlist & Rule Tuning** | Suppresses trusted IPs/ports/families via `/api/allowlist` and tunes rule thresholds live via `/api/rules/thresholds`. | Cuts false positives in real time with zero server restarts. |
| **🧪 Isolated Demo Sandbox** | Browser-only sandbox toggle right in **Live Monitor** simulating all 7 attack scenarios. | Safe capstone demos without polluting real SQLite Alert History. |
| **📁 Offline PCAP Replay** | Upload `.pcap` / `.pcapng` traces (up to 25 MB) directly through the dashboard (`POST /api/capture/pcap`). | Instant forensic inspection of captured attack datasets. |
| **🔄 Hot-Reload Retraining** | Upload labeled CSV/TXT datasets and run **Fast Retrain** (6 epochs / 25k stratified cap) or **Full Retrain** (14 epochs) with live progress & ETA. | Zero-downtime model updates directly from the Architecture tab. |
| **📊 Live Architecture Console** | Displays real-time buffer/queue gauges, 5×5 confusion matrix, 1D-CNN training curves, dataset catalog, and sensor fleet status. | Full transparency into model quality and system health. |
| **🛰️ Multi-Sensor Ingestion** | Lightweight `sensor_agent.py` forwards remote host traffic to `POST /api/ingest/events` under RBAC protection. | Centralize monitoring across multiple Linux, macOS, or Windows machines. |

---

## 🛡️ Supported Detections

### Deterministic Stateful Rules (`backend/detection/rules.py`)
- **`SYN_FLOOD`** (`CRITICAL` · DoS) — Detects `> 50` unacknowledged TCP SYNs (`S0`/`SH`) within `5s` (decremented on matching ACK/SF).
- **`SQLI_SIGNATURE`** (`CRITICAL` · R2L) — Matches SQL injection patterns (`UNION SELECT`, `'1'='1`, `DROP TABLE`, `SLEEP()`, `--`).
- **`BRUTE_FORCE`** (`HIGH` · R2L) — Detects `> 8` auth-port (`21, 22, 23, 445, 3389, 5900`) retries/resets or HTTP `401`/`403` bursts in `15s` (or `>= 5` failed logins).
- **`PORT_SCAN`** (`HIGH` · Probe) — Flags `> 15` distinct destination ports from one source IP within `10s`.
- **`ICMP_SWEEP`** (`MEDIUM` · Probe) — Flags `> 12` distinct target IPs probed via ICMP within `10s`.

### ML / Deep Learning Families (`45` engineered NSL-KDD features)
- **`Normal`** · **`DoS`** · **`Probe`** · **`R2L`** · **`U2R`** · plus **`Anomaly`** (Isolation Forest outlier score).

---

## 🔄 How NIDS Sentinel Works (Step-by-Step Flow)

```text
[1. Live Packet Capture]       ➔ Scapy / Npcap sniffs Wi-Fi, Ethernet, Hotspot & Bluetooth (or PCAP / Sandbox)
          ↓
[2. 10s Flow Extractor]        ➔ Aggregates packets into bidirectional NSL-KDD features (45-dim Float32 tensor)
          ↓
[3. Dual-Track Detection]      ➔ Runs 5 stateful rules + RF Binary, RF Multiclass, 1D-CNN & Isolation Forest
          ↓
[4. Correlator & Allowlist]    ➔ Fuses scores, applies 2.5s dedup gate, skips allowlisted hosts & adds plain-English reasons
          ↓
[5. Storage & WebSockets]      ➔ Saves alerts asynchronously to SQLite/PostgreSQL & streams /ws/alerts + /ws/telemetry
          ↓
[6. SOC Dashboard & Tuning]    ➔ Inspect alerts, mark false positives, tune thresholds, export CSV & hot-reload models
```

---

## 💻 Tech Stack

- **Frontend:** React Native, Expo 55, Expo Router, TypeScript, NativeWind (Tailwind CSS), Zustand, TanStack Query, React Native SVG, Lucide Icons
- **Backend:** Python 3.12+, FastAPI, Uvicorn, Pydantic v2, Starlette (`app/serve_web.py`)
- **Packet Capture:** Scapy (`AsyncSniffer` multi-NIC auto-capture), Npcap (Windows) / `libpcap` (Linux & macOS)
- **ML / Deep Learning:** PyTorch (`NidsDeep1DCNN`, CUDA auto-enabled), scikit-learn (`RandomForestClassifier`, `IsolationForest`), Joblib, NumPy, Pandas
- **Storage & Real-Time:** SQLAlchemy Async, `aiosqlite` (SQLite) / PostgreSQL-ready, WebSockets (`/ws/alerts`, `/ws/telemetry`)
- **Security & Deployment:** HMAC-SHA256 Bearer Auth & RBAC (`admin` / `viewer`), Sliding-Window Rate Limiting, Input/CSV/XSS Sanitization, Docker Compose, Nginx

---

## 🚀 Quick Setup & Run Locally

### 1. Clone & Install Dependencies

```bash
git clone https://github.com/Mayankpatil63/NIDS-Sentinal.git
cd NIDS-Sentinal

# Backend dependencies
pip install -r backend/requirements.txt

# Frontend dependencies & web export
npm --prefix app install
cd app && npx expo export -p web && cd ..
```

### 2. Enable Live Capture on Windows (Npcap)

On **Linux/macOS**, `libpcap` works natively without Npcap. On **Windows**, install [Npcap](https://npcap.com/) once (enable **"Install Npcap in WinPcap API-compatible Mode"**).

### 3. Start Locally (One Command)

```bash
python run_local.py
```

Open **`http://127.0.0.1:8081`** in your browser! *(Backend API runs at `http://127.0.0.1:8005`.)*

### 4. Optional: Docker Compose Deployment

```bash
cp .env.example .env
# Set strong NIDS_ADMIN_PASSWORD, NIDS_JWT_SECRET, and NIDS_ALLOWED_ORIGINS
docker compose up -d --build
```

### 5. Optional: Connect a Remote Sensor

```bash
python -m backend.capture.sensor_agent \
  --server https://your-domain.com \
  --sensor-id office-node-01 \
  --token <ADMIN_BEARER_TOKEN>
```

---

## 🧪 Running Tests & Typecheck

```bash
python -m pytest backend/tests -v
npm --prefix app run typecheck
```

---

## 👤 Author

- **Mayank Patil** — [GitHub](https://github.com/Mayankpatil63/NIDS-Sentinal)

---

## 📄 License

Licensed under the [MIT License](LICENSE).
