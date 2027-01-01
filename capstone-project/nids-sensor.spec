# -*- mode: python ; coding: utf-8 -*-


a = Analysis(
    ['C:/NIDS final main/capstone-project/backend/capture/sensor_agent.py'],
    pathex=['C:/NIDS final main/capstone-project'],
    binaries=[],
    datas=[],
    hiddenimports=['scapy.layers.inet', 'scapy.layers.inet6', 'scapy.layers.dns', 'scapy.layers.l2'],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['torch', 'torchvision', 'torchaudio', 'transformers', 'sentence_transformers', 'chromadb', 'llama_cpp', 'onnxruntime', 'numpy', 'pandas', 'scipy', 'sklearn', 'scikit-learn', 'joblib', 'matplotlib', 'cv2', 'PIL', 'Pillow', 'yt_dlp', 'sqlalchemy', 'aiosqlite', 'fastapi', 'uvicorn', 'starlette', 'pydantic', 'httpx', 'pytest', 'IPython', 'jupyter', 'tkinter', 'PyQt5', 'PyQt6', 'PySide6', 'lxml', 'playwright', 'selenium', 'cryptography', 'OpenSSL', 'pyarrow', 'sympy', 'networkx', 'huggingface_hub', 'tokenizers', 'safetensors', 'fsspec', 'grpc', 'google', 'opentelemetry', 'kubernetes', 'posthog', 'pydeck', 'streamlit', 'bokeh', 'plotly', 'seaborn', 'imageio', 'skimage', 'pypdf', 'pdfplumber', 'docx', 'openpyxl', 'zmq'],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='nids-sensor',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=['C:/NIDS final main/capstone-project/scripts/nids-sentinel.ico'],
)
