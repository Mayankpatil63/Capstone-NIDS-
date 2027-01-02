"""NIDS Sentinel All-in-One Windows Setup Installer (with embedded AI Helper Pack).

Extracts the full application payload (Web UI + FastAPI + ML/1D-CNN models +
nids-sensor.exe + 258 MB SmolLM2-360M-Instruct GGUF helper pack + launchers)
into %LOCALAPPDATA%\\NIDS-Sentinel, verifies prerequisites (Python & Npcap),
creates a Desktop shortcut, and offers to launch immediately.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

APP_NAME = "NIDS Sentinel"
DEFAULT_INSTALL_DIR = (
    Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local")) / "NIDS-Sentinel"
)
PAYLOAD_NAME = "nids-sentinel-payload.zip"
EXPECTED_GGUF = "backend/data/models/SmolLM2-360M-Instruct-Q4_K_M.gguf"


def get_payload_path() -> Path:
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    candidate = base / PAYLOAD_NAME
    if candidate.is_file():
        return candidate
    raise FileNotFoundError(f"Embedded installer payload not found: {candidate}")


def check_prerequisites() -> tuple[bool, bool]:
    has_python = shutil.which("python") is not None or shutil.which("py") is not None
    sys32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    has_npcap = (sys32 / "Npcap" / "wpcap.dll").is_file() or (sys32 / "wpcap.dll").is_file()
    return has_python, has_npcap


def extract_bundle(payload: Path, install_dir: Path) -> int:
    install_dir.mkdir(parents=True, exist_ok=True)
    count = 0
    prefix = "nids-sentinel-app/"
    with zipfile.ZipFile(payload, "r") as zf:
        members = zf.infolist()
        total = max(len(members), 1)
        for idx, info in enumerate(members, 1):
            name = info.filename
            rel = name[len(prefix):] if name.startswith(prefix) else name
            if not rel or rel.endswith("/"):
                continue
            target = (install_dir / rel).resolve()
            if not str(target).startswith(str(install_dir.resolve())):
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, target.open("wb") as dst:
                shutil.copyfileobj(src, dst, length=1024 * 1024)
            count += 1
            if idx % 20 == 0 or idx == total or rel.endswith(".gguf"):
                pct = int((idx / total) * 100)
                print(f"  Extracting files... {pct}% ({idx}/{total}) {rel if rel.endswith('.gguf') else ''}")
    return count


def create_desktop_shortcut(install_dir: Path) -> bool:
    if os.name != "nt":
        return False
    desktop = Path.home() / "Desktop"
    if not desktop.is_dir():
        return False
    target = install_dir / "START-NIDS-SENTINEL.bat"
    lnk = desktop / f"{APP_NAME}.lnk"
    icon = install_dir / "dist" / "nids-sensor.exe"
    ps_cmd = (
        f"$s = (New-Object -ComObject WScript.Shell).CreateShortcut('{lnk}'); "
        f"$s.TargetPath = '{target}'; "
        f"$s.WorkingDirectory = '{install_dir}'; "
        f"$s.Description = 'Launch NIDS Sentinel Local Command Center'; "
        + (f"$s.IconLocation = '{icon},0'; " if icon.is_file() else "")
        + "$s.Save()"
    )
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=15,
        )
        return res.returncode == 0 and lnk.is_file()
    except Exception:
        return False


def main() -> int:
    parser = argparse.ArgumentParser(description="NIDS Sentinel Windows Setup")
    parser.add_argument("--dir", type=Path, default=DEFAULT_INSTALL_DIR, help="Install directory")
    parser.add_argument("--silent", action="store_true", help="Extract without interactive prompts")
    parser.add_argument("--no-shortcut", action="store_true", help="Skip creating Desktop shortcut")
    args = parser.parse_args()

    print("=" * 62)
    print("  NIDS Sentinel - Full Windows Installer v1.0.0 (+ AI Helper)")
    print("=" * 62)
    print(f"Install target: {args.dir}")
    print()

    try:
        payload = get_payload_path()
    except FileNotFoundError as exc:
        print(f"[ERROR] {exc}")
        if not args.silent:
            input("Press Enter to exit...")
        return 1

    has_python, has_npcap = check_prerequisites()
    print(f"  Python 3.10+: {'OK' if has_python else 'MISSING'}")
    print(f"  Npcap driver: {'OK' if has_npcap else 'MISSING (optional for demo mode)'}")
    print()

    if not has_python:
        print("  Install Python in one command (PowerShell):")
        print("    winget install -e --id Python.Python.3.13")
    if not has_npcap:
        print("  Install Npcap for live packet capture:")
        print("    winget install -e --id Insecure.Npcap")
    if not has_python or not has_npcap:
        print()

    try:
        extracted = extract_bundle(payload, args.dir)
    except Exception as exc:
        print(f"[ERROR] Installation failed: {exc}")
        if not args.silent:
            input("Press Enter to exit...")
        return 1

    gguf_path = args.dir / Path(EXPECTED_GGUF)
    gguf_ok = gguf_path.is_file()
    gguf_mb = round(gguf_path.stat().st_size / (1024 * 1024), 1) if gguf_ok else 0.0
    print(f"\nInstalled {extracted} files to {args.dir}")
    print(f"Local AI Helper Pack: {'READY (' + str(gguf_mb) + ' MB)' if gguf_ok else 'MISSING'}")

    if not args.no_shortcut and create_desktop_shortcut(args.dir):
        print(f"Created Desktop shortcut: {Path.home() / 'Desktop' / (APP_NAME + '.lnk')}")

    if args.silent:
        print("Silent installation complete.")
        return 0 if gguf_ok else 2

    launcher = args.dir / "START-NIDS-SENTINEL.bat"
    if launcher.is_file():
        print()
        choice = input("Launch NIDS Sentinel now? [Y/n]: ").strip().lower()
        if choice in ("", "y", "yes"):
            subprocess.Popen(["cmd", "/c", str(launcher)], cwd=str(args.dir))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
