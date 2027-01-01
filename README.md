# NIDS Sentinel

Local-first Network Intrusion Detection System pairing deterministic signature rules with Machine Learning (Random Forest, Isolation Forest, and PyTorch 1D-CNN), a React/Expo SOC dashboard, a lightweight cross-platform sensor agent, and a Firebase-hosted SaaS landing page with Google Sign-In.

## Live Landing Page & Downloads
- **Web App & Downloads:** https://nids-sentinel-app.web.app
- **Auth:** Firebase Authentication (Google Sign-In & Email/Password)
- **Database & Keep-Alive:** Supabase Postgres (`ap-south-1`) + 12-hour `pg_cron` & GitHub Actions keep-alive workflow (`.github/workflows/keepalive.yml`)

## Repository Layout
- `capstone-project/backend/` — FastAPI API, Scapy live packet capture (`Npcap` / `libpcap`), 45-feature flow extractor, rules + ML/1D-CNN detection pipeline, optional local SmolLM2/ChromaDB helper, and pytest suite.
- `capstone-project/app/` — React Native / Expo Web SOC dashboard (`Live Monitor`, `Alert History`, `How It Works`) with light/dark theme toggle.
- `capstone-project/scripts/` — Slim PyInstaller Windows `.exe` builder and cross-platform bundle packager.
- `frontend 1/NIDS/` — Vite + React landing page, downloadable bundles, interactive Alert Inbox preview, threshold simulator, Benchmarks, Compare table, About/Team, and Firebase Google Auth portal.
- `.github/workflows/` — Automated Supabase keep-alive cron (`keepalive.yml`) and cross-platform sensor build workflow (`build-sensors.yml`).

## Quick Install (All Python & Capture Requirements)
- **Windows (PowerShell as Admin):**
  ```powershell
  winget install -e --id Python.Python.3.13; winget install -e --id Insecure.Npcap; pip install -r capstone-project/backend/requirements.txt --extra-index-url https://abetlen.github.io/llama-cpp-python/whl/cpu
  ```
- **Linux (Ubuntu/Debian):**
  ```bash
  sudo apt-get update && sudo apt-get install -y python3 python3-venv python3-pip libpcap-dev && python3 -m venv .venv && source .venv/bin/activate && pip install --upgrade pip && pip install -r capstone-project/backend/requirements.txt
  ```
- **macOS (Homebrew):**
  ```bash
  brew install python@3.13 && python3 -m venv .venv && source .venv/bin/activate && pip install --upgrade pip && pip install -r capstone-project/backend/requirements.txt
  ```

## Team
- **Ved Gharat** — Team Lead · Frontend & UI Engineering
- **Sara Dongare** — ML & Detection Modeling
- **Mayank Patil** — Backend & Packet Capture
- **Shubhra Gharat** — Detection Rules, QA & Local AI Helper

## Local Notes
- Secrets and large local artifacts (`.env`, `.env.local`, `nids_sentinel.db`, `*.gguf`, `assistant_chroma/`, `webhook_config.json`, `rf_*.joblib`) are excluded via `.gitignore`.
- Run the local backend + SOC dashboard with `python capstone-project/run_local.py`.
- Run the landing page locally with `npm --prefix "frontend 1/NIDS" run dev`.
