"""Package real Windows, Linux, macOS, and web dashboard bundles for distribution.

Cross-platform honesty note:
PyInstaller cannot cross-compile native Linux ELF or macOS Mach-O binaries from
Windows. This script packages:
  - nids-sensor.exe            (native Windows binary built via build_sensor_exe.py)
  - nids-sensor-linux.tar.gz   (self-contained portable Linux bundle + 1-command native ELF builder)
  - nids-sensor-macos.tar.gz   (self-contained portable macOS bundle + 1-command native Mach-O builder)
  - nids-sentinel-web-dist.zip (compiled Expo web SOC dashboard, without duplicate sensor exe)
  - SHA256SUMS.txt & manifest.json
"""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import shutil
import tarfile
import time
import zipfile

ROOT = Path(__file__).resolve().parents[1]  # capstone-project/
REPO_ROOT = ROOT.parent
OUT_DIR = REPO_ROOT / "frontend 1" / "NIDS" / "public" / "downloads"
ARCHIVE_COPY_DIR = ROOT / "dist" / "bundles"

SENSOR_FILES = [
    "backend/__init__.py",
    "backend/api/__init__.py",
    "backend/api/validation.py",
    "backend/ml/__init__.py",
    "backend/ml/schema.py",
    "backend/capture/__init__.py",
    "backend/capture/evidence_buffer.py",
    "backend/capture/flow_extractor.py",
    "backend/capture/process_mapper.py",
    "backend/capture/simulator.py",
    "backend/capture/sniffer.py",
    "backend/capture/sensor_agent.py",
]

REQUIREMENTS_SENSOR = "scapy>=2.6.0\n"

INSTALL_LINUX_SH = """#!/usr/bin/env bash
set -euo pipefail

echo "=== NIDS Sentinel Linux Sensor Setup ==="
if command -v apt-get >/dev/null 2>&1; then
  echo "Installing libpcap-dev (may prompt for sudo)..."
  sudo apt-get update -qq && sudo apt-get install -y libpcap-dev python3-venv
elif command -v dnf >/dev/null 2>&1; then
  sudo dnf install -y libpcap-devel python3
elif command -v pacman >/dev/null 2>&1; then
  sudo pacman -S --needed --noconfirm libpcap python
fi

python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip -q
pip install -r requirements-sensor.txt

echo ""
echo "Setup complete."
echo "Run with sudo:"
echo "  sudo ./run-sensor.sh --server http://<SERVER_IP>:8005 --sensor-id linux-node-1 --api-key <KEY>"
echo ""
echo "Or grant non-root capture capability once:"
echo "  sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f .venv/bin/python3)"
"""

INSTALL_MACOS_SH = """#!/usr/bin/env bash
set -euo pipefail

echo "=== NIDS Sentinel macOS Sensor Setup ==="
if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 is required. Install via Homebrew: brew install python3"
  exit 1
fi

python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip -q
pip install -r requirements-sensor.txt

echo ""
echo "Setup complete (macOS ships libpcap built-in)."
echo "Run with sudo to sniff network interfaces:"
echo "  sudo ./run-sensor.sh --server http://<SERVER_IP>:8005 --sensor-id mac-node-1 --api-key <KEY>"
"""

RUN_SENSOR_SH = """#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="${SCRIPT_DIR}/.venv/bin/python3"
if [[ ! -x "$PY" ]]; then
  PY="$(command -v python3)"
fi
PYTHONPATH="$SCRIPT_DIR" exec "$PY" -m backend.capture.sensor_agent "$@"
"""

BUILD_BINARY_SH = """#!/usr/bin/env bash
set -euo pipefail
echo "=== Building Native nids-sensor Binary (PyInstaller) ==="
python3 -m venv .venv-build
source .venv-build/bin/activate
pip install --upgrade pip -q
pip install -r requirements-sensor.txt pyinstaller
python3 -m PyInstaller \\
  --onefile --clean --name nids-sensor \\
  --paths . \\
  --exclude-module numpy --exclude-module pandas --exclude-module torch \\
  --exclude-module matplotlib --exclude-module PIL --exclude-module tkinter \\
  --hidden-import scapy.layers.inet --hidden-import scapy.layers.inet6 \\
  --hidden-import scapy.layers.dns --hidden-import scapy.layers.l2 \\
  backend/capture/sensor_agent.py
echo "Built native binary at dist/nids-sensor"
"""

LINUX_README = """# NIDS Sentinel — Linux Sensor Bundle

Portable Python sensor package (works on Ubuntu, Debian, Fedora, Arch, Kali).
Because PyInstaller cannot cross-compile Linux ELF binaries from Windows, this
bundle runs directly with a local venv OR builds a native single-file binary
on Linux in one command.

## Quick Start
```bash
chmod +x install-linux.sh run-sensor.sh build-native-binary.sh
./install-linux.sh
sudo ./run-sensor.sh --server http://<SERVER_IP>:8005 --sensor-id linux-edge --api-key <YOUR_SENSOR_KEY>
```

## Non-Root Capture (optional)
```bash
sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f .venv/bin/python3)
```

## Build Native ELF Binary (optional)
```bash
./build-native-binary.sh
# Output: dist/nids-sensor
```
"""

MACOS_README = """# NIDS Sentinel — macOS Sensor Bundle

Portable Python sensor package for Apple Silicon (arm64) and Intel (x86_64).
macOS includes libpcap out of the box.

## Quick Start
```bash
chmod +x install-macos.sh run-sensor.sh build-native-binary.sh
./install-macos.sh
sudo ./run-sensor.sh --server http://<SERVER_IP>:8005 --sensor-id macbook-edge --api-key <YOUR_SENSOR_KEY>
```

## Build Native Mach-O Binary (optional)
```bash
./build-native-binary.sh
# Output: dist/nids-sensor
```
"""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def add_bytes_to_tar(tf: tarfile.TarFile, arcname: str, data: bytes, mode: int = 0o644) -> None:
    info = tarfile.TarInfo(name=arcname)
    info.size = len(data)
    info.mode = mode
    info.mtime = int(time.time())
    tf.addfile(info, io.BytesIO(data))


def build_tar_bundle(
    dest: Path,
    folder: str,
    install_name: str,
    install_script: str,
    readme_text: str,
) -> None:
    with tarfile.open(dest, "w:gz") as tf:
        for rel in SENSOR_FILES:
            src = ROOT / rel
            if not src.is_file():
                raise FileNotFoundError(f"Missing sensor source file: {src}")
            add_bytes_to_tar(tf, f"{folder}/{rel}", src.read_bytes(), mode=0o644)
        add_bytes_to_tar(tf, f"{folder}/requirements-sensor.txt", REQUIREMENTS_SENSOR.encode("utf-8"), 0o644)
        add_bytes_to_tar(tf, f"{folder}/{install_name}", install_script.replace("\r\n", "\n").encode("utf-8"), 0o755)
        add_bytes_to_tar(tf, f"{folder}/run-sensor.sh", RUN_SENSOR_SH.replace("\r\n", "\n").encode("utf-8"), 0o755)
        add_bytes_to_tar(tf, f"{folder}/build-native-binary.sh", BUILD_BINARY_SH.replace("\r\n", "\n").encode("utf-8"), 0o755)
        add_bytes_to_tar(tf, f"{folder}/README.md", readme_text.replace("\r\n", "\n").encode("utf-8"), 0o644)


def build_web_dashboard_zip(dest: Path) -> None:
    web_dist = ROOT / "app" / "dist"
    if not web_dist.is_dir():
        raise FileNotFoundError(f"Missing Expo web dist folder: {web_dist}")
    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for path in sorted(web_dist.rglob("*")):
            if not path.is_file():
                continue
            # Avoid nesting the 12 MB sensor exe inside the dashboard archive
            if path.name.lower() == "nids-sensor.exe":
                continue
            rel = path.relative_to(web_dist).as_posix()
            zf.write(path, arcname=f"nids-sentinel-dashboard/{rel}")


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    ARCHIVE_COPY_DIR.mkdir(parents=True, exist_ok=True)

    win_src = ROOT / "dist" / "nids-sensor.exe"
    if not win_src.is_file():
        raise FileNotFoundError(f"Build nids-sensor.exe first: {win_src}")
    win_dst = OUT_DIR / "nids-sensor.exe"
    shutil.copy2(win_src, win_dst)

    linux_dst = OUT_DIR / "nids-sensor-linux.tar.gz"
    build_tar_bundle(linux_dst, "nids-sensor-linux", "install-linux.sh", INSTALL_LINUX_SH, LINUX_README)

    macos_dst = OUT_DIR / "nids-sensor-macos.tar.gz"
    build_tar_bundle(macos_dst, "nids-sensor-macos", "install-macos.sh", INSTALL_MACOS_SH, MACOS_README)

    web_dst = OUT_DIR / "nids-sentinel-dashboard-web.zip"
    build_web_dashboard_zip(web_dst)

    ai_pack_src = ROOT / "backend" / "data" / "models" / "SmolLM2-360M-Instruct-Q4_K_M.gguf"
    ai_pack_bytes = ai_pack_src.stat().st_size if ai_pack_src.is_file() else 0
    ai_pack_sha = sha256_file(ai_pack_src) if ai_pack_src.is_file() else ""

    files = [win_dst, linux_dst, macos_dst, web_dst]
    sums_lines = [f"{sha256_file(p)}  {p.name}" for p in files]
    if ai_pack_src.is_file():
        sums_lines.append(f"{ai_pack_sha}  {ai_pack_src.name}")
    sums_path = OUT_DIR / "SHA256SUMS.txt"
    sums_path.write_text("\n".join(sums_lines) + "\n", encoding="utf-8")

    manifest = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "version": "1.0.0",
        "artifacts": [
            {
                "id": "windows-sensor",
                "platform": "Windows",
                "filename": win_dst.name,
                "url": f"/downloads/{win_dst.name}",
                "size_bytes": win_dst.stat().st_size,
                "size_mb": round(win_dst.stat().st_size / (1024 * 1024), 2),
                "sha256": sha256_file(win_dst),
                "native_binary": True,
                "requirement": "Windows 10/11 + Npcap (WinPcap API-compatible Mode), Admin PowerShell",
            },
            {
                "id": "linux-sensor",
                "platform": "Linux",
                "filename": linux_dst.name,
                "url": f"/downloads/{linux_dst.name}",
                "size_bytes": linux_dst.stat().st_size,
                "size_mb": round(linux_dst.stat().st_size / (1024 * 1024), 3),
                "sha256": sha256_file(linux_dst),
                "native_binary": False,
                "package_kind": "portable_source_bundle",
                "requirement": "Python 3.10+, libpcap-dev, sudo or cap_net_raw (includes 1-cmd ELF builder)",
            },
            {
                "id": "macos-sensor",
                "platform": "macOS",
                "filename": macos_dst.name,
                "url": f"/downloads/{macos_dst.name}",
                "size_bytes": macos_dst.stat().st_size,
                "size_mb": round(macos_dst.stat().st_size / (1024 * 1024), 3),
                "sha256": sha256_file(macos_dst),
                "native_binary": False,
                "package_kind": "portable_source_bundle",
                "requirement": "macOS 12+ (Apple Silicon / Intel), Python 3.10+, sudo (built-in libpcap)",
            },
            {
                "id": "web-dashboard",
                "platform": "Web (Self-Host)",
                "filename": web_dst.name,
                "url": f"/downloads/{web_dst.name}",
                "size_bytes": web_dst.stat().st_size,
                "size_mb": round(web_dst.stat().st_size / (1024 * 1024), 2),
                "sha256": sha256_file(web_dst),
                "native_binary": False,
                "package_kind": "static_web_bundle",
                "requirement": "Any static host pointing to FastAPI backend on port 8005",
            },
        ],
        "ai_helper_pack": {
            "filename": "SmolLM2-360M-Instruct-Q4_K_M.gguf",
            "available": ai_pack_src.is_file(),
            "size_bytes": ai_pack_bytes,
            "size_mb": round(ai_pack_bytes / (1024 * 1024), 1),
            "sha256": ai_pack_sha,
            "api_download_path": "/api/assistant/download-pack",
        },
    }
    manifest_path = OUT_DIR / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    # Mirror portable archives under capstone-project/dist/bundles/
    for p in (linux_dst, macos_dst, web_dst, sums_path, manifest_path):
        shutil.copy2(p, ARCHIVE_COPY_DIR / p.name)

    print("PACKAGED ALL BUNDLES:")
    for p in (*files, sums_path, manifest_path):
        print(f"  {p.name}: {p.stat().st_size:,} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
