"""Isolated modern-dataset benchmark runner & artifact store (never overwrites live NSL-KDD models)."""

from __future__ import annotations

import argparse
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

from backend.ml.modern_datasets import (
    DatasetSchema,
    load_modern_dataset_csv,
    split_train_test_strict,
)
from backend.ml.preprocess import build_preprocessor
from backend.ml.schema import ALL_FEATURES, ARTIFACTS_DIR, MULTICLASS_LABELS

BENCHMARKS_DIR: Path = ARTIFACTS_DIR / "benchmarks"


def _slugify(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-") or "benchmark"


def run_benchmark_training(
    *,
    dataset_name: str,
    csv_path: str | Path | None = None,
    train_csv_path: str | Path | None = None,
    test_csv_path: str | Path | None = None,
    schema: DatasetSchema | None = None,
    max_rows: int | None = 50_000,
    seed: int = 42,
    output_dir: Path | None = None,
) -> dict[str, Any]:
    """
    Train binary + multiclass Random Forest benchmark strictly separated into train/test splits.
    Saves real JSON metrics ONLY to artifacts/benchmarks/<slug>.json without touching live NSL-KDD artifacts.
    """
    source_files: list[str] = []
    if train_csv_path and test_csv_path:
        train_df, detected = load_modern_dataset_csv(train_csv_path, schema=schema, max_rows=max_rows)
        test_df, _ = load_modern_dataset_csv(test_csv_path, schema=detected, max_rows=max_rows)
        source_files = [Path(train_csv_path).name, Path(test_csv_path).name]
        # Strip any exact feature duplicates appearing in both splits
        tr_hash = set(pd.util.hash_pandas_object(train_df[ALL_FEATURES], index=False).astype(np.uint64).tolist())
        te_hash = pd.util.hash_pandas_object(test_df[ALL_FEATURES], index=False).astype(np.uint64)
        filtered = test_df.loc[~te_hash.isin(tr_hash)].reset_index(drop=True)
        if len(filtered) > 0:
            test_df = filtered
    elif csv_path:
        full_df, detected = load_modern_dataset_csv(csv_path, schema=schema, max_rows=max_rows)
        train_df, test_df = split_train_test_strict(full_df, test_size=0.2, seed=seed)
        source_files = [Path(csv_path).name]
    else:
        raise ValueError("Provide either csv_path or both train_csv_path and test_csv_path.")

    # Fit preprocessor strictly on training split only (zero leakage)
    preprocessor = build_preprocessor()
    X_train = preprocessor.fit_transform(train_df[ALL_FEATURES])
    X_test = preprocessor.transform(test_df[ALL_FEATURES])

    y_bin_train = train_df["binary_label"].astype(int).to_numpy()
    y_bin_test = test_df["binary_label"].astype(int).to_numpy()
    y_mul_train = train_df["attack_family"].astype(str).to_numpy()
    y_mul_test = test_df["attack_family"].astype(str).to_numpy()

    rf_bin = RandomForestClassifier(
        n_estimators=120,
        max_depth=22,
        n_jobs=-1,
        random_state=seed,
        class_weight="balanced_subsample",
    )
    rf_bin.fit(X_train, y_bin_train)
    bin_pred = rf_bin.predict(X_test)
    bin_proba = (
        rf_bin.predict_proba(X_test)[:, 1]
        if len(rf_bin.classes_) == 2
        else np.zeros(len(X_test), dtype=float)
    )

    rf_mul = RandomForestClassifier(
        n_estimators=120,
        max_depth=22,
        n_jobs=-1,
        random_state=seed,
        class_weight="balanced_subsample",
    )
    rf_mul.fit(X_train, y_mul_train)
    mul_pred = rf_mul.predict(X_test)

    cm_bin = confusion_matrix(y_bin_test, bin_pred, labels=[0, 1])
    tn, fp, _fn, _tp = cm_bin.ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0

    roc_auc: float | None = None
    if len(np.unique(y_bin_test)) == 2:
        roc_auc = round(float(roc_auc_score(y_bin_test, bin_proba)), 4)

    result: dict[str, Any] = {
        "id": _slugify(dataset_name),
        "dataset_name": dataset_name,
        "schema": detected,
        "model_family": "RandomForest (Canonical 45-dim)",
        "split_type": "official" if (train_csv_path and test_csv_path) else "strict_stratified_80_20",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "train_samples": int(len(train_df)),
        "test_samples": int(len(test_df)),
        "binary_accuracy": round(float(accuracy_score(y_bin_test, bin_pred)), 4),
        "multiclass_accuracy": round(float(accuracy_score(y_mul_test, mul_pred)), 4),
        "multiclass_f1": round(float(f1_score(y_mul_test, mul_pred, average="weighted", zero_division=0)), 4),
        "precision": round(float(precision_score(y_bin_test, bin_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_bin_test, bin_pred, zero_division=0)), 4),
        "roc_auc": roc_auc,
        "false_positive_rate": round(fpr, 4),
        "class_labels": [lbl for lbl in MULTICLASS_LABELS if lbl in set(y_mul_train) | set(y_mul_test)],
        "source_files": source_files,
        "is_live_model": False,
    }

    target_dir = Path(output_dir or BENCHMARKS_DIR)
    target_dir.mkdir(parents=True, exist_ok=True)
    out_file = target_dir / f"{result['id']}.json"
    out_file.write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result


def load_saved_benchmarks(artifacts_dir: Path | None = None) -> list[dict[str, Any]]:
    """
    Return comparison entries built strictly from real saved JSON artifacts on disk:
    - Live NSL-KDD in-distribution test metrics (from model_metrics.json)
    - Live NSL-KDD external holdout KDDTest+ metrics (from model_metrics.json, if present)
    - Any modern dataset benchmark artifacts saved in artifacts/benchmarks/*.json
    """
    base_dir = Path(artifacts_dir or ARTIFACTS_DIR)
    entries: list[dict[str, Any]] = []

    live_metrics_path = base_dir / "model_metrics.json"
    if live_metrics_path.is_file():
        try:
            m = json.loads(live_metrics_path.read_text(encoding="utf-8"))
            if isinstance(m, dict):
                entries.append(
                    {
                        "id": "nsl-kdd-indist",
                        "dataset_name": f"{m.get('dataset_source', 'NSL-KDD')} (In-Dist Test)",
                        "schema": "nsl_kdd",
                        "model_family": "RF + 1D-CNN (Live)",
                        "split_type": "in_distribution",
                        "trained_at": m.get("trained_at"),
                        "train_samples": m.get("train_samples"),
                        "test_samples": m.get("test_samples"),
                        "binary_accuracy": m.get("binary_accuracy"),
                        "multiclass_accuracy": m.get("multiclass_accuracy"),
                        "multiclass_f1": m.get("multiclass_f1"),
                        "roc_auc": m.get("isolation_forest_auc"),
                        "false_positive_rate": m.get("false_positive_rate"),
                        "is_live_model": True,
                    }
                )
                if m.get("external_test_samples") and m.get("holdout_cnn_accuracy") is not None:
                    entries.append(
                        {
                            "id": "nsl-kdd-holdout",
                            "dataset_name": f"{m.get('dataset_source', 'NSL-KDD')} (External Holdout)",
                            "schema": "nsl_kdd",
                            "model_family": "1D-CNN (Unseen Split)",
                            "split_type": "external_holdout",
                            "trained_at": m.get("trained_at"),
                            "train_samples": m.get("train_samples"),
                            "test_samples": m.get("external_test_samples"),
                            "binary_accuracy": m.get("holdout_cnn_accuracy"),
                            "multiclass_accuracy": m.get("holdout_multiclass_accuracy"),
                            "multiclass_f1": m.get("holdout_cnn_f1"),
                            "roc_auc": m.get("holdout_cnn_auc"),
                            "false_positive_rate": m.get("holdout_false_positive_rate"),
                            "is_live_model": True,
                        }
                    )
        except Exception:
            pass

    bench_dir = base_dir / "benchmarks"
    if bench_dir.is_dir():
        for path in sorted(bench_dir.glob("*.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(data, dict) and data.get("dataset_name"):
                    entries.append(data)
            except Exception:
                continue

    return entries


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run isolated modern NIDS benchmark (UNSW-NB15 or CIC-IDS-2017) without touching live NSL-KDD models."
    )
    parser.add_argument("--name", required=True, help="Display name, e.g. 'UNSW-NB15' or 'CIC-IDS-2017'.")
    parser.add_argument("--schema", choices=["unsw_nb15", "cic_ids_2017"], default=None)
    parser.add_argument("--csv", default=None, help="Single CSV path (strict 80/20 stratified split).")
    parser.add_argument("--train-csv", default=None, help="Official training split CSV.")
    parser.add_argument("--test-csv", default=None, help="Official testing split CSV.")
    parser.add_argument("--max-rows", type=int, default=50_000, help="Optional row cap per split.")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    res = run_benchmark_training(
        dataset_name=args.name,
        csv_path=args.csv,
        train_csv_path=args.train_csv,
        test_csv_path=args.test_csv,
        schema=args.schema,
        max_rows=args.max_rows,
        seed=args.seed,
    )
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
