"""Multi-stage incident correlation grouping related alerts into attack stories."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
import hashlib
from typing import Any

_SEVERITY_RANK: dict[str, int] = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _parse_iso(ts_str: str | None) -> float:
    if not ts_str:
        return 0.0
    try:
        cleaned = ts_str.replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return 0.0


def group_alerts_into_incidents(
    alerts: list[dict[str, Any]],
    window_seconds: float = 300.0,
) -> list[dict[str, Any]]:
    """Group alerts from the same src_ip within window_seconds into cohesive incidents."""
    by_src: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for alert in alerts:
        src = str(alert.get("src_ip") or "").strip()
        if src:
            by_src[src].append(alert)

    incidents: list[dict[str, Any]] = []
    for src_ip, items in by_src.items():
        ordered = sorted(items, key=lambda a: _parse_iso(a.get("timestamp")))
        clusters: list[list[dict[str, Any]]] = []
        for alert in ordered:
            ts_val = _parse_iso(alert.get("timestamp"))
            if not clusters:
                clusters.append([alert])
                continue
            prev_ts = _parse_iso(clusters[-1][-1].get("timestamp"))
            if ts_val - prev_ts <= window_seconds:
                clusters[-1].append(alert)
            else:
                clusters.append([alert])

        for cluster in clusters:
            first_seen = str(cluster[0].get("timestamp") or "")
            last_seen = str(cluster[-1].get("timestamp") or first_seen)
            max_sev = max(
                (str(a.get("severity") or "LOW").upper() for a in cluster),
                key=lambda s: _SEVERITY_RANK.get(s, 0),
            )

            tactics: list[str] = []
            seen_tactics: set[str] = set()
            stages: list[dict[str, Any]] = []
            stage_keys: set[tuple[str, str, str]] = set()
            targets: set[str] = set()

            for a in cluster:
                tactic = str(a.get("mitre_tactic") or "")
                tech_id = str(a.get("mitre_technique_id") or "")
                tech_name = str(a.get("mitre_technique_name") or "")
                rule_or_fam = str(a.get("rule_triggered") or a.get("attack_family") or "Anomaly")
                if tactic and tactic not in seen_tactics:
                    seen_tactics.add(tactic)
                    tactics.append(tactic)
                if a.get("dst_ip"):
                    targets.add(str(a["dst_ip"]))
                skey = (rule_or_fam, tactic, tech_id)
                if skey not in stage_keys:
                    stage_keys.add(skey)
                    stages.append(
                        {
                            "label": rule_or_fam,
                            "attack_family": str(a.get("attack_family") or "Anomaly"),
                            "severity": str(a.get("severity") or "LOW").upper(),
                            "mitre_tactic": tactic,
                            "mitre_technique_id": tech_id,
                            "mitre_technique_name": tech_name,
                            "timestamp": str(a.get("timestamp") or ""),
                            "dst_ip": str(a.get("dst_ip") or ""),
                            "dst_port": int(a.get("dst_port") or 0),
                        }
                    )

            digest = hashlib.sha1(f"{src_ip}:{first_seen}".encode("utf-8")).hexdigest()[:12]
            stage_names = " -> ".join(s["label"] for s in stages[:5])
            is_multi = len(stages) >= 2
            narrative = (
                f"Multi-stage campaign ({len(stages)} stages, {len(cluster)} alerts) from {src_ip}: {stage_names}."
                if is_multi
                else f"{len(cluster)} correlated {stage_names} alert(s) from {src_ip}."
            )

            incidents.append(
                {
                    "incident_id": f"inc-{digest}",
                    "src_ip": src_ip,
                    "severity": max_sev,
                    "alert_count": len(cluster),
                    "stage_count": len(stages),
                    "is_multi_stage": is_multi,
                    "targets": sorted(targets)[:6],
                    "mitre_tactics": tactics,
                    "stages": stages,
                    "first_seen": first_seen,
                    "last_seen": last_seen,
                    "narrative_summary": narrative,
                }
            )

    incidents.sort(
        key=lambda inc: (
            1 if inc["is_multi_stage"] else 0,
            _SEVERITY_RANK.get(inc["severity"], 0),
            _parse_iso(inc["last_seen"]),
        ),
        reverse=True,
    )
    return incidents
