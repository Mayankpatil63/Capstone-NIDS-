"""Unit tests for modern NIDS dataset mappers (UNSW-NB15 & CIC-IDS-2017) and isolated benchmarking."""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd

from backend.ml.benchmark import load_saved_benchmarks, run_benchmark_training
from backend.ml.modern_datasets import (
    detect_dataset_schema,
    load_cic_ids_2017_csv,
    load_modern_dataset_csv,
    split_train_test_strict,
)
from backend.ml.schema import ALL_FEATURES


def _make_cic_csv(path: Path) -> Path:
    rows = []
    specs = [
        ("BENIGN", 80, 6, 1000, 4, 4, 400, 900, 0, 0, 1, 1),
        ("BENIGN", 443, 6, 2500, 5, 5, 600, 1400, 0, 0, 1, 1),
        ("BENIGN", 53, 17, 1200, 1, 1, 60, 120, 0, 0, 0, 0),
        ("DDoS", 80, 6, 500000, 40, 0, 2400, 0, 1, 0, 0, 0),
        ("DoS Hulk", 80, 6, 400000, 35, 0, 2100, 0, 1, 0, 0, 0),
        ("PortScan", 22, 6, 500, 1, 0, 40, 0, 1, 1, 0, 0),
        ("SSH-Patator", 22, 6, 9000, 8, 6, 900, 500, 0, 1, 1, 0),
        ("Web Attack \ufffd Brute Force", 80, 6, 12000, 6, 5, 1100, 800, 0, 0, 1, 1),
        ("Infiltration", 445, 6, 80000, 15, 10, 4000, 2200, 0, 0, 1, 1),
    ]
    for i in range(6):
        for label, dport, proto, dur, fpkt, bpkt, fbytes, bbytes, syn, rst, ack, fin in specs:
            rows.append(
                {
                    " Destination Port": dport,
                    " Protocol": proto,
                    " Flow Duration": dur + i * 17,
                    " Total Fwd Packets": fpkt + i,
                    " Total Backward Packets": bpkt,
                    " Total Length of Fwd Packets": fbytes + i * 11,
                    " Total Length of Bwd Packets": bbytes,
                    " Flow Bytes/s": "Infinity" if i == 0 else float(fbytes + bbytes),
                    " Flow Packets/s": "NaN" if i == 1 else float(fpkt + bpkt),
                    " SYN Flag Count": syn,
                    " RST Flag Count": rst,
                    " ACK Flag Count": ack,
                    " FIN Flag Count": fin,
                    " URG Flag Count": 0,
                    " Label": label,
                }
            )
    pd.DataFrame(rows).to_csv(path, index=False)
    return path


def _make_unsw_csv(path: Path) -> Path:
    rows = []
    for i in range(30):
        is_atk = i % 2 == 1
        rows.append(
            {
                "dur": 0.05 + i * 0.01,
                "proto": "tcp" if i % 3 else "udp",
                "service": "http" if is_atk else "dns",
                "state": "REQ" if is_atk else "CON",
                "spkts": 12 if is_atk else 3,
                "dpkts": 0 if is_atk else 3,
                "sbytes": 1200 if is_atk else 180,
                "dbytes": 0 if is_atk else 360,
                "ct_src_ltm": 18 if is_atk else 2,
                "ct_srv_src": 14 if is_atk else 2,
                "ct_dst_ltm": 16 if is_atk else 2,
                "ct_srv_dst": 14 if is_atk else 2,
                "is_ftp_login": 0,
                "attack_cat": "Exploits" if is_atk else "Normal",
                "label": 1 if is_atk else 0,
            }
        )
    pd.DataFrame(rows).to_csv(path, index=False)
    return path


def test_detect_dataset_schema() -> None:
    assert detect_dataset_schema([" Destination Port", " Flow Duration", " Total Fwd Packets", " Label"]) == "cic_ids_2017"
    assert detect_dataset_schema(["dur", "sbytes", "dbytes", "ct_src_ltm", "attack_cat", "label"]) == "unsw_nb15"
    assert detect_dataset_schema(ALL_FEATURES) == "nsl_kdd"


def test_load_cic_ids_2017_handles_spaces_inf_and_labels(tmp_path: Path) -> None:
    csv_path = _make_cic_csv(tmp_path / "cic_sample.csv")
    df = load_cic_ids_2017_csv(csv_path)

    assert list(df.columns) == ALL_FEATURES + ["binary_label", "attack_family"]
    assert not df.isna().any().any()
    num_vals = df.select_dtypes(include=[np.number]).to_numpy()
    assert np.isfinite(num_vals).all()
    assert set(df["attack_family"].unique()) >= {"Normal", "DoS", "Probe", "R2L", "U2R"}


def test_split_train_test_strict_removes_feature_duplicates(tmp_path: Path) -> None:
    csv_path = _make_unsw_csv(tmp_path / "unsw_dup.csv")
    df, schema = load_modern_dataset_csv(csv_path)
    assert schema == "unsw_nb15"

    train_df, test_df = split_train_test_strict(df, test_size=0.25, seed=42)
    assert len(train_df) > 0 and len(test_df) > 0

    tr_keys = set(pd.util.hash_pandas_object(train_df[ALL_FEATURES], index=False).astype(np.uint64).tolist())
    te_keys = set(pd.util.hash_pandas_object(test_df[ALL_FEATURES], index=False).astype(np.uint64).tolist())
    assert len(tr_keys & te_keys) == 0


def test_benchmark_runner_writes_isolated_json(tmp_path: Path) -> None:
    csv_path = _make_cic_csv(tmp_path / "cic_bench.csv")
    bench_dir = tmp_path / "artifacts" / "benchmarks"

    result = run_benchmark_training(
        dataset_name="CIC-IDS-2017 Sample",
        csv_path=csv_path,
        seed=7,
        output_dir=bench_dir,
    )

    saved = bench_dir / "cic-ids-2017-sample.json"
    assert saved.is_file()
    parsed = json.loads(saved.read_text(encoding="utf-8"))
    assert parsed["schema"] == "cic_ids_2017"
    assert parsed["is_live_model"] is False
    assert 0.0 <= parsed["binary_accuracy"] <= 1.0
    assert result["test_samples"] == parsed["test_samples"]

    # load_saved_benchmarks reads isolated JSON without requiring live NSL-KDD files
    loaded = load_saved_benchmarks(artifacts_dir=tmp_path / "artifacts")
    assert len(loaded) == 1
    assert loaded[0]["dataset_name"] == "CIC-IDS-2017 Sample"
