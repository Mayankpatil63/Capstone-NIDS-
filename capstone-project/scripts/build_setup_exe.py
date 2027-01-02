"""Build standalone NIDS-Sentinel-Setup.exe WITH embedded 258 MB AI Helper Pack.

Steps:
  1. Uses capstone-project/frontend/public/downloads/nids-sentinel-app.zip (or builds it
     fresh via scripts/package_full_app.py if missing).
  2. Creates build/setup-installer/nids-sentinel-payload.zip containing the entire app
     PLUS backend/data/models/SmolLM2-360M-Instruct-Q4_K_M.gguf (stored uncompressed so
     packing & extraction are fast).
  3. Compiles scripts/setup_installer_entry.py via PyInstaller --onefile with icon.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]  # capstone-project/
REPO_ROOT = ROOT.parent
ENTRY = ROOT / "scripts" / "setup_installer_entry.py"
ICON = ROOT / "scripts" / "nids-sentinel.ico"
WORK_DIR = ROOT / "build" / "setup-installer"
PAYLOAD_ZIP = WORK_DIR / "nids-sentinel-payload.zip"
GGUF_NAME = "SmolLM2-360M-Instruct-Q4_K_M.gguf"
GGUF_PATH = ROOT / "backend" / "data" / "models" / GGUF_NAME
APP_ZIP = ROOT / "release-assets" / "nids-sentinel-app.zip"
LEGACY_APP_ZIP = REPO_ROOT / "frontend 1" / "NIDS" / "public" / "downloads" / "nids-sentinel-app.zip"
OUT_EXE = ROOT / "dist" / "NIDS-Sentinel-Setup.exe"

EXCLUDES = [
    "torch", "torchvision", "torchaudio", "scipy", "sklearn", "scikit-learn",
    "pandas", "numpy", "matplotlib", "PIL", "cv2", "sqlalchemy", "fastapi",
    "uvicorn", "starlette", "pydantic", "chromadb", "llama_cpp", "scapy",
    "tkinter", "yt_dlp", "onnxruntime", "lxml", "pyarrow", "sympy", "pytest",
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def ensure_base_app_zip() -> Path:
    if APP_ZIP.is_file():
        return APP_ZIP
    if LEGACY_APP_ZIP.is_file():
        return LEGACY_APP_ZIP
    pkg_script = ROOT / "scripts" / "package_full_app.py"
    print("Base app zip not found; building via scripts/package_full_app.py ...")
    res = subprocess.run([sys.executable, str(pkg_script)], cwd=str(ROOT))
    if res.returncode != 0 or not APP_ZIP.is_file():
        raise RuntimeError("Failed to generate base nids-sentinel-app.zip")
    return APP_ZIP


def build_combined_payload(base_zip: Path, include_gguf: bool = True) -> Path:
    WORK_DIR.mkdir(parents=True, exist_ok=True)
    if include_gguf and not GGUF_PATH.is_file():
        raise FileNotFoundError(
            f"Missing AI Helper Pack GGUF at {GGUF_PATH}. "
            "Download it from Hugging Face or set NIDS_SKIP_GGUF=1."
        )
    print(f"Building combined payload -> {PAYLOAD_ZIP} ...")
    with zipfile.ZipFile(base_zip, "r") as src_zf, zipfile.ZipFile(
        PAYLOAD_ZIP, "w", compression=zipfile.ZIP_STORED
    ) as dst_zf:
        for item in src_zf.infolist():
            if item.filename.endswith(GGUF_NAME):
                continue
            dst_zf.writestr(item, src_zf.read(item.filename))
        if include_gguf:
            print(f"  Embedding {GGUF_NAME} ({GGUF_PATH.stat().st_size / (1024*1024):.1f} MB) ...")
            dst_zf.write(
                GGUF_PATH,
                arcname=f"nids-sentinel-app/backend/data/models/{GGUF_NAME}",
                compress_type=zipfile.ZIP_STORED,
            )
    print(f"Payload ready: {PAYLOAD_ZIP.stat().st_size / (1024*1024):.2f} MB")
    return PAYLOAD_ZIP


def main() -> int:
    include_gguf = os.environ.get("NIDS_SKIP_GGUF", "").strip() not in ("1", "true", "yes")
    base_zip = ensure_base_app_zip()
    payload = build_combined_payload(base_zip, include_gguf=include_gguf)

    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--onefile",
        "--clean",
        "--noconfirm",
        "--name", "NIDS-Sentinel-Setup",
        "--distpath", str(ROOT / "dist"),
        "--workpath", str(WORK_DIR),
        "--specpath", str(WORK_DIR),
        "--add-data", f"{payload};.",
    ]
    if ICON.is_file():
        cmd.extend(["--icon", str(ICON)])
    for mod in EXCLUDES:
        cmd.extend(["--exclude-module", mod])
    cmd.append(str(ENTRY))

    print("Running PyInstaller to build NIDS-Sentinel-Setup.exe ...")
    res = subprocess.run(cmd, cwd=str(ROOT))
    if res.returncode != 0:
        return res.returncode

    if not OUT_EXE.is_file():
        print(f"[ERROR] Expected installer not found: {OUT_EXE}")
        return 1

    size_bytes = OUT_EXE.stat().st_size
    sha = sha256_file(OUT_EXE)
    print(f"BUILT {OUT_EXE.name}: {size_bytes:,} bytes ({size_bytes/(1024*1024):.2f} MB) sha256={sha}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
