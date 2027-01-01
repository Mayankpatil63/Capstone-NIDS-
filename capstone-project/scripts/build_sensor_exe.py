"""Build a standalone nids-sensor executable with PyInstaller."""

from __future__ import annotations

from pathlib import Path
import shutil
import subprocess
import sys

ROOT_DIR = Path(__file__).resolve().parent.parent
ENTRY = ROOT_DIR / "backend" / "capture" / "sensor_agent.py"


def main() -> int:
    try:
        import PyInstaller  # noqa: F401
    except ImportError:
        print("PyInstaller is not installed. Install with: pip install pyinstaller")
        return 1
    excludes = [
        "torch",
        "torchvision",
        "torchaudio",
        "transformers",
        "sentence_transformers",
        "chromadb",
        "llama_cpp",
        "onnxruntime",
        "numpy",
        "pandas",
        "scipy",
        "sklearn",
        "scikit-learn",
        "joblib",
        "matplotlib",
        "cv2",
        "PIL",
        "Pillow",
        "yt_dlp",
        "sqlalchemy",
        "aiosqlite",
        "fastapi",
        "uvicorn",
        "starlette",
        "pydantic",
        "httpx",
        "pytest",
        "IPython",
        "jupyter",
        "tkinter",
        "PyQt5",
        "PyQt6",
        "PySide6",
        "lxml",
        "playwright",
        "selenium",
        "cryptography",
        "OpenSSL",
        "pyarrow",
        "sympy",
        "networkx",
        "huggingface_hub",
        "tokenizers",
        "safetensors",
        "fsspec",
        "grpc",
        "google",
        "opentelemetry",
        "kubernetes",
        "posthog",
        "pydeck",
        "streamlit",
        "bokeh",
        "plotly",
        "seaborn",
        "imageio",
        "skimage",
        "pypdf",
        "pdfplumber",
        "docx",
        "openpyxl",
        "zmq",
    ]
    exclude_args: list[str] = []
    for mod in excludes:
        exclude_args.extend(["--exclude-module", mod])

    icon_path = ROOT_DIR / "scripts" / "nids-sentinel.ico"
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--onefile",
        "--clean",
        "--name",
        "nids-sensor",
        "--paths",
        str(ROOT_DIR),
        *(["--icon", str(icon_path)] if icon_path.is_file() else []),
        *exclude_args,
        "--hidden-import",
        "scapy.layers.inet",
        "--hidden-import",
        "scapy.layers.inet6",
        "--hidden-import",
        "scapy.layers.dns",
        "--hidden-import",
        "scapy.layers.l2",
        str(ENTRY),
    ]
    print("Running:", " ".join(cmd))
    proc = subprocess.run(cmd, cwd=str(ROOT_DIR), check=False)
    if proc.returncode == 0:
        built_exe = ROOT_DIR / "dist" / "nids-sensor.exe"
        print(f"Built executable: {built_exe}")
        for target_dir in (ROOT_DIR / "app" / "public", ROOT_DIR / "app" / "dist"):
            if target_dir.is_dir() and built_exe.is_file():
                dst = target_dir / "nids-sensor.exe"
                shutil.copy2(built_exe, dst)
                print(f"Synced executable to: {dst}")
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
