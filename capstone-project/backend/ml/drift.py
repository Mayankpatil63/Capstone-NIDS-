"""Lightweight PSI / feature-distribution drift monitor for ML health observability."""

from __future__ import annotations

from collections import deque
import json
import math
from pathlib import Path
import threading
from typing import Any

DRIFT_FEATURES: tuple[str, ...] = (
    "duration",
    "src_bytes",
    "dst_bytes",
    "count",
    "srv_count",
    "serror_rate",
    "same_srv_rate",
    "dst_host_count",
)

DEFAULT_BASELINE_PATH = (
    Path(__file__).resolve().parent.parent / "ml_artifacts" / "training_baseline.json"
)


def compute_psi_from_stats(
    live_values: list[float],
    baseline_bins: list[float],
    baseline_props: list[float],
) -> float:
    """Compute a smoothed Population Stability Index (PSI) between live samples and baseline."""
    if not live_values or len(baseline_bins) < 2 or not baseline_props:
        return 0.0
    n_bins = len(baseline_props)
    counts = [0] * n_bins
    for val in live_values:
        placed = False
        for i in range(n_bins - 1):
            if val <= baseline_bins[i + 1]:
                counts[i] += 1
                placed = True
                break
        if not placed:
            counts[-1] += 1

    total = float(len(live_values))
    eps = 0.01
    psi = 0.0
    for i in range(n_bins):
        expected = max(eps, float(baseline_props[i]))
        actual = max(eps, counts[i] / total)
        psi += (actual - expected) * math.log(actual / expected)
    return max(0.0, round(psi, 4))


def build_feature_baseline(df: Any, features: tuple[str, ...] = DRIFT_FEATURES) -> dict[str, Any]:
    """Compute compact quantile bin stats for drift monitoring during model training."""
    baseline: dict[str, Any] = {"features": {}}
    quantiles = (0.0, 0.2, 0.4, 0.6, 0.8, 1.0)
    for col in features:
        if col not in df.columns:
            continue
        series = df[col].astype(float)
        if len(series) == 0:
            continue
        vals = series.to_numpy()
        edges = [float(x) for x in __import__("numpy").quantile(vals, quantiles)]
        # Deduplicate degenerate constant-feature edges gently
        unique_edges = sorted(set(edges))
        mean_val = float(vals.mean())
        std_val = float(vals.std())
        if len(unique_edges) < 2:
            lo = mean_val - max(1.0, abs(mean_val) * 0.1)
            hi = mean_val + max(1.0, abs(mean_val) * 0.1)
            edges = [lo, mean_val - 0.01, mean_val, mean_val + 0.01, hi]
            props = [0.05, 0.2, 0.5, 0.25]
        else:
            edges = unique_edges
            counts = [0] * (len(edges) - 1)
            for v in vals:
                idx = 0
                while idx < len(counts) - 1 and v > edges[idx + 1]:
                    idx += 1
                counts[idx] += 1
            total = max(1.0, float(len(vals)))
            props = [round(max(1e-4, c / total), 5) for c in counts]
        baseline["features"][col] = {
            "mean": round(mean_val, 4),
            "std": round(max(1e-4, std_val), 4),
            "edges": [round(e, 4) for e in edges],
            "props": props,
        }
    return baseline


class ModelDriftMonitor:
    """Tracks live flow feature distributions against the training baseline."""

    def __init__(
        self,
        baseline_path: Path = DEFAULT_BASELINE_PATH,
        window_size: int = 500,
    ) -> None:
        self.baseline_path = baseline_path
        self.window_size = max(50, int(window_size))
        self._lock = threading.Lock()
        self._samples: deque[dict[str, float]] = deque(maxlen=self.window_size)
        self._baseline: dict[str, Any] = {"features": {}}
        self.load_baseline(baseline_path)

    def load_baseline(self, path: Path | None = None) -> bool:
        target = path or self.baseline_path
        self.baseline_path = target
        if not target.is_file():
            with self._lock:
                self._baseline = {"features": {}}
            return False
        try:
            payload = json.loads(target.read_text(encoding="utf-8"))
            if isinstance(payload, dict) and isinstance(payload.get("features"), dict):
                with self._lock:
                    self._baseline = payload
                return True
        except Exception:
            pass
        return False

    def set_baseline(self, baseline: dict[str, Any]) -> None:
        """Set baseline dict directly (useful for unit tests and hot-reload)."""
        with self._lock:
            self._baseline = dict(baseline)

    def record_flow(self, features: dict[str, Any]) -> None:
        sample: dict[str, float] = {}
        for col in DRIFT_FEATURES:
            raw = features.get(col)
            if raw is None:
                continue
            try:
                sample[col] = float(raw)
            except (TypeError, ValueError):
                continue
        if not sample:
            return
        with self._lock:
            self._samples.append(sample)

    def clear_samples(self) -> None:
        with self._lock:
            self._samples.clear()

    def get_report(self) -> dict[str, Any]:
        with self._lock:
            samples = list(self._samples)
            feat_base = dict(self._baseline.get("features") or {})

        sample_count = len(samples)
        if sample_count < 10 or not feat_base:
            return {
                "status": "fresh",
                "overall_psi": 0.0,
                "sample_count": sample_count,
                "baseline_loaded": bool(feat_base),
                "top_drifted_features": [],
            }

        feature_reports: list[dict[str, Any]] = []
        for col in DRIFT_FEATURES:
            meta = feat_base.get(col)
            if not isinstance(meta, dict):
                continue
            vals = [s[col] for s in samples if col in s]
            if len(vals) < 10:
                continue
            live_mean = sum(vals) / len(vals)
            base_mean = float(meta.get("mean", 0.0))
            base_std = max(1e-4, float(meta.get("std", 1.0)))
            psi = compute_psi_from_stats(
                vals,
                [float(x) for x in meta.get("edges", [])],
                [float(x) for x in meta.get("props", [])],
            )
            z_shift = abs(live_mean - base_mean) / base_std
            score = round(max(psi, min(1.0, z_shift / 4.0)), 4)
            feature_reports.append(
                {
                    "feature": col,
                    "psi": score,
                    "raw_psi": psi,
                    "baseline_mean": round(base_mean, 3),
                    "live_mean": round(live_mean, 3),
                    "z_shift": round(z_shift, 2),
                }
            )

        feature_reports.sort(key=lambda x: x["psi"], reverse=True)
        overall_psi = (
            round(sum(x["psi"] for x in feature_reports) / len(feature_reports), 4)
            if feature_reports
            else 0.0
        )
        peak_psi = feature_reports[0]["psi"] if feature_reports else 0.0

        if overall_psi >= 0.35 or peak_psi >= 0.65:
            status = "retrain_recommended"
        elif overall_psi >= 0.15 or peak_psi >= 0.30:
            status = "drifting"
        else:
            status = "fresh"

        return {
            "status": status,
            "overall_psi": overall_psi,
            "sample_count": sample_count,
            "baseline_loaded": True,
            "top_drifted_features": feature_reports[:5],
        }
