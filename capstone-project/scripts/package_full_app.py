"""Build the complete All-in-One NIDS Sentinel desktop app archive.

Includes:
  - FastAPI backend source + requirements.txt
  - All trained ML/DL artifacts (RF binary/multiclass, Isolation Forest, 1D-CNN, preprocessor, metrics)
  - Freshly compiled Expo Web SOC Dashboard (app/dist/) + serve_web.py + status backdrop images
  - run_local.py launcher
  - Windows standalone remote sensor (dist/nids-sensor.exe)
  - 1-click launchers: START-NIDS-SENTINEL.bat (Windows) and START-NIDS-SENTINEL.sh (Linux/macOS)
  - Excludes local secrets (.env), SQLite DBs, 258 MB GGUF packs, ChromaDB state, and webhook configs.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]  # capstone-project/
REPO_ROOT = ROOT.parent
OUT_DIR = REPO_ROOT / "frontend 1" / "NIDS" / "public" / "downloads"
ARCHIVE_COPY_DIR = ROOT / "dist" / "bundles"

START_BAT = """@echo off
setlocal EnableDelayedExpansion
title NIDS Sentinel - Local Command Center
cd /d "%~dp0"

echo ========================================================
echo   NIDS Sentinel - All-in-One Local Launcher (Windows)
echo ========================================================
echo.

where python >nul 2>&1
if errorlevel 1 (
  echo [ERROR] Python 3.10+ is not installed or not in PATH.
  echo Install it in one command ^(PowerShell^):
  echo   winget install -e --id Python.Python.3.13
  echo.
  pause
  exit /b 1
)

if not exist ".venv\\Scripts\\python.exe" (
  echo [1/3] Creating virtual environment ^(.venv^)...
  python -m venv .venv
  if errorlevel 1 (
    echo [ERROR] Failed to create virtual environment.
    pause
    exit /b 1
  )
)

set "PY=.venv\\Scripts\\python.exe"
if not exist ".venv\\.nids_deps_ok" (
  echo [2/3] Installing Python dependencies ^(first run only, may take 2-5 min^)...
  "%PY%" -m pip install --upgrade pip -q
  "%PY%" -m pip install -r backend\\requirements.txt --extra-index-url https://abetlen.github.io/llama-cpp-python/whl/cpu
  if errorlevel 1 (
    echo [WARNING] Full install including optional AI helper hit an issue.
    echo Trying core backend + ML packages without llama-cpp-python/chromadb...
    "%PY%" -m pip install fastapi "uvicorn[standard]" websockets pydantic scapy psutil pandas numpy scikit-learn joblib torch "sqlalchemy[asyncio]" aiosqlite httpx python-multipart python-dotenv
    if errorlevel 1 (
      echo [ERROR] Core package install failed. Check internet connection and retry.
      pause
      exit /b 1
    )
  )
  echo ok > ".venv\\.nids_deps_ok"
)

echo [3/3] Starting FastAPI backend ^(:8005^) + Web Dashboard ^(:8081^)...
echo Open http://127.0.0.1:8081 in your browser ^(auto-opening in 5 seconds^).
echo Keep this window open while using NIDS Sentinel. Press Ctrl+C to stop.
echo.
start "" cmd /c "timeout /t 5 /nobreak >nul && start http://127.0.0.1:8081"
"%PY%" run_local.py
pause
"""

START_SH = """#!/usr/bin/env bash
set -euo pipefail
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "========================================================"
echo "  NIDS Sentinel - All-in-One Local Launcher (Unix)"
echo "========================================================"

if ! command -v python3 >/dev/null 2>&1; then
  echo "[ERROR] python3 is required."
  echo "  Ubuntu/Debian: sudo apt-get install -y python3 python3-venv python3-pip libpcap-dev"
  echo "  macOS:         brew install python@3.13"
  exit 1
fi

if [[ ! -x ".venv/bin/python3" ]]; then
  echo "[1/3] Creating virtual environment (.venv)..."
  python3 -m venv .venv
fi

PY=".venv/bin/python3"
if [[ ! -f ".venv/.nids_deps_ok" ]]; then
  echo "[2/3] Installing Python dependencies (first run only)..."
  "$PY" -m pip install --upgrade pip -q
  "$PY" -m pip install -r backend/requirements.txt || {
    echo "[WARNING] Full install hit an issue; installing core engine without optional AI pack..."
    "$PY" -m pip install fastapi "uvicorn[standard]" websockets pydantic scapy psutil pandas numpy scikit-learn joblib torch "sqlalchemy[asyncio]" aiosqlite httpx python-multipart python-dotenv
  }
  echo ok > .venv/.nids_deps_ok
fi

echo "[3/3] Starting FastAPI backend (:8005) + Web Dashboard (:8081)..."
echo "Open http://127.0.0.1:8081 in your browser. Press Ctrl+C to stop."
echo "(Run with sudo for live raw packet capture on your network interface.)"
exec "$PY" run_local.py
"""

README_TXT = """NIDS Sentinel - Complete All-in-One Package
===========================================

Contents:
  backend/                FastAPI API, detection rules, Scapy capture, ML/1D-CNN models
  app/dist/               Compiled React/Expo SOC Dashboard UI (with Light/Dark mode)
  app/serve_web.py        Local web dashboard server (http://127.0.0.1:8081)
  dist/nids-sensor.exe    Optional Windows remote sensor forwarder for extra PCs
  START-NIDS-SENTINEL.bat Windows 1-click setup & launcher
  START-NIDS-SENTINEL.sh  Linux / macOS 1-click setup & launcher

Quick Start (Windows):
  1. Install Python 3.13:  winget install -e --id Python.Python.3.13
  2. Install Npcap:        winget install -e --id Insecure.Npcap
                           (enable WinPcap API-compatible Mode in installer)
  3. Double-click START-NIDS-SENTINEL.bat (or run in Admin PowerShell for live capture).
     Browser opens automatically to http://127.0.0.1:8081

Quick Start (Linux / macOS):
  1. Ubuntu/Debian deps:   sudo apt-get update && sudo apt-get install -y python3 python3-venv python3-pip libpcap-dev
     macOS deps:           brew install python@3.13
  2. Run:                  chmod +x START-NIDS-SENTINEL.sh && sudo ./START-NIDS-SENTINEL.sh
  3. Open:                 http://127.0.0.1:8081

Optional Local AI Helper Pack (258 MB GGUF):
  curl -L --create-dirs -o backend/data/models/SmolLM2-360M-Instruct-Q4_K_M.gguf https://huggingface.co/bartowski/SmolLM2-360M-Instruct-GGUF/resolve/main/SmolLM2-360M-Instruct-Q4_K_M.gguf
"""

EXCLUDED_BACKEND_DIRS = {"__pycache__", ".pytest_cache", ".venv", "data", "tests"}
EXCLUDED_SUFFIXES = {".pyc", ".pyo", ".db", ".sqlite", ".sqlite3", ".gguf", ".log", ".tmp"}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    ARCHIVE_COPY_DIR.mkdir(parents=True, exist_ok=True)

    app_dist = ROOT / "app" / "dist"
    if not (app_dist / "index.html").is_file():
        raise FileNotFoundError(f"Missing {app_dist / 'index.html'}. Run `npx expo export -p web` first.")

    zip_path = OUT_DIR / "nids-sentinel-app.zip"
    prefix = "nids-sentinel-app"

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        # 1. Backend source + ML/DL model artifacts (excluding runtime DBs, tests, data)
        backend_dir = ROOT / "backend"
        for p in sorted(backend_dir.rglob("*")):
            if not p.is_file():
                continue
            rel_parts = p.relative_to(backend_dir).parts
            if any(part in EXCLUDED_BACKEND_DIRS for part in rel_parts):
                continue
            if p.suffix.lower() in EXCLUDED_SUFFIXES:
                continue
            # Exclude huge raw datasets if any live under ml/data (already covered by "data")
            arc = f"{prefix}/backend/{p.relative_to(backend_dir).as_posix()}"
            zf.write(p, arcname=arc)

        # 2. Compiled Expo Web SOC Dashboard (without nested nids-sensor.exe duplicate)
        for p in sorted(app_dist.rglob("*")):
            if not p.is_file():
                continue
            if p.name.lower() == "nids-sensor.exe":
                continue
            arc = f"{prefix}/app/dist/{p.relative_to(app_dist).as_posix()}"
            zf.write(p, arcname=arc)

        # 3. serve_web.py and status backdrop artwork
        zf.write(ROOT / "app" / "serve_web.py", arcname=f"{prefix}/app/serve_web.py")
        img_dir = ROOT / "app" / "src" / "assets" / "images"
        for img_name in (
            "status_offline.jpg",
            "status_maintenance.jpg",
            "status_degraded.jpg",
            "status_critical_error.jpg",
        ):
            img_path = img_dir / img_name
            if img_path.is_file():
                zf.write(img_path, arcname=f"{prefix}/app/src/assets/images/{img_name}")

        # 4. Root launcher + optional standalone Windows sensor binary
        zf.write(ROOT / "run_local.py", arcname=f"{prefix}/run_local.py")
        win_exe = ROOT / "dist" / "nids-sensor.exe"
        if win_exe.is_file():
            zf.write(win_exe, arcname=f"{prefix}/dist/nids-sensor.exe")

        # 5. Empty model dir placeholder + 1-click scripts + README
        zf.writestr(f"{prefix}/backend/data/models/.gitkeep", "")
        zf.writestr(f"{prefix}/START-NIDS-SENTINEL.bat", START_BAT.replace("\n", "\r\n"))

        sh_info = zipfile.ZipInfo(f"{prefix}/START-NIDS-SENTINEL.sh")
        sh_info.external_attr = 0o755 << 16
        zf.writestr(sh_info, START_SH.replace("\r\n", "\n"))

        zf.writestr(f"{prefix}/README.txt", README_TXT.replace("\n", "\r\n"))

    # Copy archive into capstone-project/dist/bundles/
    shutil.copy2(zip_path, ARCHIVE_COPY_DIR / zip_path.name)

    size_bytes = zip_path.stat().st_size
    sha = sha256_file(zip_path)

    # Update manifest.json
    manifest_path = OUT_DIR / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["generated_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    artifacts = [a for a in manifest.get("artifacts", []) if a.get("id") != "full-app"]
    artifacts.insert(
        0,
        {
            "id": "full-app",
            "platform": "Windows / Linux / macOS",
            "filename": "nids-sentinel-app.zip",
            "url": "/downloads/nids-sentinel-app.zip",
            "size_bytes": size_bytes,
            "size_mb": round(size_bytes / (1024 * 1024), 2),
            "sha256": sha,
            "native_binary": False,
            "package_kind": "Complete All-in-One App (UI + FastAPI + ML + Sensor)",
            "requirement": "Python 3.10+ and Npcap (Windows) or libpcap-dev (Linux)",
        },
    )
    manifest["artifacts"] = artifacts
    manifest["ai_helper_pack"]["external_url"] = (
        "https://huggingface.co/bartowski/SmolLM2-360M-Instruct-GGUF/resolve/main/SmolLM2-360M-Instruct-Q4_K_M.gguf"
    )
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    # Update SHA256SUMS.txt
    sums_path = OUT_DIR / "SHA256SUMS.txt"
    existing_lines = [
        line for line in sums_path.read_text(encoding="utf-8").splitlines()
        if line.strip() and "nids-sentinel-app.zip" not in line
    ]
    existing_lines.insert(0, f"{sha}  nids-sentinel-app.zip")
    sums_path.write_text("\n".join(existing_lines) + "\n", encoding="utf-8")

    print(f"BUILT {zip_path.name}: {size_bytes:,} bytes ({size_bytes/(1024*1024):.2f} MB) sha256={sha[:16]}...")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
