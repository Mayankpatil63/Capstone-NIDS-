"""Modern NIDS dataset schema detection, normalization (UNSW-NB15, CIC-IDS-2017), and leakage-free splitting."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable, Literal

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

from backend.ml.preprocess import load_unsw_nb15_csv, normalize_service
from backend.ml.schema import ALL_FEATURES, NUMERIC_FEATURES

DatasetSchema = Literal["unsw_nb15", "cic_ids_2017", "nsl_kdd"]

CIC_ATTACK_FAMILY_MAP: dict[str, str] = {
    "benign": "Normal",
    "normal": "Normal",
    "dos hulk": "DoS",
    "dos goldeneye": "DoS",
    "dos slowloris": "DoS",
    "dos slowhttptest": "DoS",
    "ddos": "DoS",
    "heartbleed": "DoS",
    "portscan": "Probe",
    "port scan": "Probe",
    "ftp-patator": "R2L",
    "ssh-patator": "R2L",
    "web attack": "R2L",
    "web attack brute force": "R2L",
    "web attack xss": "R2L",
    "web attack sql injection": "R2L",
    "bot": "R2L",
    "botnet": "R2L",
    "infiltration": "U2R",
}

_PORT_TO_SERVICE: dict[int, str] = {
    80: "http",
    8080: "http",
    8000: "http",
    443: "http",
    8443: "http",
    20: "ftp",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    465: "smtp",
    587: "smtp",
    53: "dns",
}


def _clean_columns(cols: Iterable[str]) -> dict[str, str]:
    """Return mapping of normalized lowercase header -> original stripped header."""
    return {str(c).strip().lower(): str(c).strip() for c in cols}


def detect_dataset_schema(columns: Iterable[str]) -> DatasetSchema:
    """Detect whether CSV columns match UNSW-NB15, CIC-IDS-2017, or canonical NSL-KDD."""
    norm = set(_clean_columns(columns).keys())

    # CIC-IDS-2017 markers
    cic_hits = len(
        norm
        & {
            "flow duration",
            "total fwd packets",
            "total backward packets",
            "total length of fwd packets",
            "destination port",
            "fwd packet length max",
            "syn flag count",
            "flow bytes/s",
        }
    )
    if cic_hits >= 3:
        return "cic_ids_2017"

    # UNSW-NB15 markers
    unsw_hits = len(
        norm
        & {
            "dur",
            "sbytes",
            "dbytes",
            "ct_src_ltm",
            "ct_srv_dst",
            "attack_cat",
            "spkts",
            "dpkts",
        }
    )
    if unsw_hits >= 3:
        return "unsw_nb15"

    # Canonical NSL-KDD markers
    if {"protocol_type", "src_bytes", "dst_bytes"} <= norm:
        return "nsl_kdd"

    raise ValueError(
        "Unrecognized dataset schema. Expected UNSW-NB15 (dur, sbytes, dbytes, label), "
        "CIC-IDS-2017 (Flow Duration, Total Length of Fwd Packets, Label), or NSL-KDD."
    )


def _map_cic_label(raw_value: object) -> str:
    s = str(raw_value or "BENIGN").strip().lower()
    # Normalize encoding dashes / extra spaces often found in CIC-IDS CSVs (e.g. Web Attack  Brute Force)
    s = " ".join(s.replace("\ufffd", " ").replace("–", " ").replace("-", " ").split())
    if s in ("benign", "normal", ""):
        return "Normal"
    if s in CIC_ATTACK_FAMILY_MAP:
        return CIC_ATTACK_FAMILY_MAP[s]
    if "dos" in s or "heartbleed" in s or "flood" in s:
        return "DoS"
    if "port" in s and "scan" in s:
        return "Probe"
    if "infiltration" in s or "u2r" in s or "rootkit" in s or "shell" in s:
        return "U2R"
    if any(k in s for k in ("patator", "web attack", "xss", "sql", "brute", "bot")):
        return "R2L"
    return "DoS"


def _numeric_col(raw: pd.DataFrame, col_map: dict[str, str], name: str, default: float = 0.0) -> pd.Series:
    key = name.strip().lower()
    if key not in col_map:
        return pd.Series(default, index=raw.index, dtype=float)
    series = pd.to_numeric(raw[col_map[key]], errors="coerce")
    series = series.replace([np.inf, -np.inf], np.nan).fillna(default)
    return series.astype(float)


def _map_port_to_service(port_series: pd.Series) -> pd.Series:
    ports = port_series.clip(lower=0, upper=65535).round().astype(int)
    mapped = ports.map(_PORT_TO_SERVICE).fillna("other")
    return mapped.apply(normalize_service)


def load_cic_ids_2017_csv(csv_path: Path, max_rows: int | None = None) -> pd.DataFrame:
    """Parse a CIC-IDS-2017 CSV file into the canonical 30-feature NSL-KDD schema."""
    raw = pd.read_csv(csv_path, nrows=max_rows, low_memory=False)
    raw.columns = [str(c).strip() for c in raw.columns]
    col_map = _clean_columns(raw.columns)

    out = pd.DataFrame(index=raw.index)
    for col in NUMERIC_FEATURES:
        out[col] = 0.0

    # CIC Flow Duration is reported in microseconds.
    dur_us = _numeric_col(raw, col_map, "Flow Duration", 0.0).clip(lower=0.0)
    out["duration"] = (dur_us / 1_000_000.0).clip(upper=86_400.0)

    fwd_bytes = _numeric_col(raw, col_map, "Total Length of Fwd Packets", 0.0).clip(lower=0.0)
    bwd_bytes = _numeric_col(raw, col_map, "Total Length of Bwd Packets", 0.0).clip(lower=0.0)
    out["src_bytes"] = fwd_bytes
    out["dst_bytes"] = bwd_bytes

    fwd_pkts = _numeric_col(raw, col_map, "Total Fwd Packets", 1.0).clip(lower=0.0)
    bwd_pkts = _numeric_col(raw, col_map, "Total Backward Packets", 0.0).clip(lower=0.0)
    total_pkts = (fwd_pkts + bwd_pkts).clip(lower=1.0)

    syn_cnt = _numeric_col(raw, col_map, "SYN Flag Count", 0.0).clip(lower=0.0)
    rst_cnt = _numeric_col(raw, col_map, "RST Flag Count", 0.0).clip(lower=0.0)
    fin_cnt = _numeric_col(raw, col_map, "FIN Flag Count", 0.0).clip(lower=0.0)
    ack_cnt = _numeric_col(raw, col_map, "ACK Flag Count", 0.0).clip(lower=0.0)
    urg_cnt = _numeric_col(raw, col_map, "URG Flag Count", 0.0).clip(lower=0.0)

    out["urgent"] = urg_cnt
    out["count"] = total_pkts.clip(upper=511.0)
    out["srv_count"] = fwd_pkts.clip(upper=511.0)
    out["dst_host_count"] = total_pkts.clip(upper=255.0)
    out["dst_host_srv_count"] = bwd_pkts.clip(upper=255.0)

    serr = ((syn_cnt > 0) & (ack_cnt == 0) & (bwd_pkts == 0)).astype(float)
    rerr = (rst_cnt > 0).astype(float)
    out["serror_rate"] = serr
    out["srv_serror_rate"] = serr
    out["dst_host_serror_rate"] = serr
    out["rerror_rate"] = rerr
    out["srv_rerror_rate"] = rerr

    same_ratio = (bwd_pkts / total_pkts).clip(0.0, 1.0)
    out["same_srv_rate"] = same_ratio
    out["diff_srv_rate"] = (1.0 - same_ratio).clip(0.0, 1.0)
    out["dst_host_same_srv_rate"] = same_ratio
    out["dst_host_diff_srv_rate"] = (1.0 - same_ratio).clip(0.0, 1.0)

    # Infer logged_in heuristically for completed auth/web exchanges
    dst_port = _numeric_col(raw, col_map, "Destination Port", 0.0)
    out["service"] = _map_port_to_service(dst_port)
    out["logged_in"] = (
        (ack_cnt > 0)
        & (bwd_pkts > 0)
        & out["service"].isin(["http", "ftp", "ssh", "smtp"])
    ).astype(float)

    if "protocol" in col_map:
        proto_num = _numeric_col(raw, col_map, "Protocol", 6.0).round().astype(int)
        out["protocol_type"] = np.where(
            proto_num == 1, "icmp", np.where(proto_num == 17, "udp", "tcp")
        )
    else:
        out["protocol_type"] = "tcp"

    is_tcp = out["protocol_type"] == "tcp"
    out["flag"] = np.where(
        ~is_tcp,
        "SF",
        np.where(
            serr > 0,
            "S0",
            np.where(
                rst_cnt > 0,
                "REJ",
                np.where((fin_cnt > 0) | ((ack_cnt > 0) & (bwd_pkts > 0)), "SF", "OTH"),
            ),
        ),
    )

    label_col = col_map.get("label")
    if not label_col:
        raise ValueError("CIC-IDS-2017 CSV is missing the 'Label' column.")

    mapped_family = raw[label_col].apply(_map_cic_label)
    out["attack_family"] = mapped_family
    out["binary_label"] = (mapped_family != "Normal").astype(int)
    return out[ALL_FEATURES + ["binary_label", "attack_family"]].reset_index(drop=True)


def load_modern_dataset_csv(
    csv_path: str | Path,
    schema: DatasetSchema | None = None,
    max_rows: int | None = None,
) -> tuple[pd.DataFrame, DatasetSchema]:
    """Load a UNSW-NB15 or CIC-IDS-2017 CSV and align to canonical schema without altering live artifacts."""
    path = Path(csv_path)
    if not path.is_file():
        raise FileNotFoundError(f"Dataset file not found: {path}")

    detected = schema
    if detected is None:
        header = pd.read_csv(path, nrows=0)
        detected = detect_dataset_schema(header.columns)

    if detected == "unsw_nb15":
        df = load_unsw_nb15_csv(path)
        if max_rows is not None and len(df) > max_rows:
            df = df.sample(n=max_rows, random_state=42).reset_index(drop=True)
        return df, "unsw_nb15"

    if detected == "cic_ids_2017":
        return load_cic_ids_2017_csv(path, max_rows=max_rows), "cic_ids_2017"

    raise ValueError(f"Unsupported modern schema '{detected}'. Use 'unsw_nb15' or 'cic_ids_2017'.")


def split_train_test_strict(
    df: pd.DataFrame,
    test_size: float = 0.2,
    seed: int = 42,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """
    Create a strict leakage-free stratified train/test split:
    - Splits before any scaler/encoder fitting.
    - Removes any test rows whose feature vector exactly matches a training row.
    """
    clean = df[ALL_FEATURES + ["binary_label", "attack_family"]].copy().reset_index(drop=True)
    y_strat = clean["attack_family"]
    # Fall back to binary stratification when any attack family has < 2 rows.
    if y_strat.value_counts().min() < 2:
        y_strat = clean["binary_label"]
    if y_strat.value_counts().min() < 2:
        stratify_arg = None
    else:
        stratify_arg = y_strat

    train_df, test_df = train_test_split(
        clean,
        test_size=test_size,
        random_state=seed,
        stratify=stratify_arg,
    )

    train_keys = set(
        pd.util.hash_pandas_object(train_df[ALL_FEATURES], index=False).astype(np.uint64).tolist()
    )
    test_keys = pd.util.hash_pandas_object(test_df[ALL_FEATURES], index=False).astype(np.uint64)
    dedup_test = test_df.loc[~test_keys.isin(train_keys)].reset_index(drop=True)
    # Only keep deduplicated test if non-empty (preserves test evaluation on tiny synthetic datasets)
    if len(dedup_test) > 0:
        test_df = dedup_test
    return train_df.reset_index(drop=True), test_df.reset_index(drop=True)
