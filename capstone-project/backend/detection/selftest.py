"""Isolated Purple-Team detection self-test & MITRE ATT&CK coverage matrix."""

from __future__ import annotations

from datetime import datetime, timezone
import time
from typing import Any

from backend.capture.flow_extractor import FlowWindowExtractor
from backend.capture.simulator import TrafficSimulator
from backend.detection.correlator import AlertCorrelator
from backend.detection.mitre import map_mitre_attack, mitre_catalog
from backend.detection.ml_engine import MLEngine
from backend.detection.rules import StatefulRuleEngine

SELFTEST_SCENARIOS: tuple[tuple[str, str], ...] = (
    ("syn_flood", "SYN_FLOOD"),
    ("port_scan", "PORT_SCAN"),
    ("icmp_sweep", "ICMP_SWEEP"),
    ("sqli", "SQLI_SIGNATURE"),
    ("brute_force", "BRUTE_FORCE"),
    ("beaconing", "C2_BEACONING"),
    ("dns_tunnel", "DNS_DGA_TUNNEL"),
)


def run_detection_selftest(
    ml_engine: MLEngine | None = None,
    seen_live_techniques: set[str] | None = None,
) -> dict[str, Any]:
    """Run all attack scenarios in isolation without touching live DB or capture state."""
    engine = ml_engine or MLEngine()
    seen_live = seen_live_techniques or set()
    results: list[dict[str, Any]] = []
    verified_techs: set[str] = set()

    base_ts = time.time()
    for idx, (scenario, expected_rule) in enumerate(SELFTEST_SCENARIOS):
        t0 = time.perf_counter()
        sim = TrafficSimulator(scenario=scenario, seed=100 + idx)
        extractor = FlowWindowExtractor(window_seconds=10.0)
        rules = StatefulRuleEngine()
        correlator = AlertCorrelator(rule_engine=rules, ml_engine=engine, cooldown_seconds=0.1)

        events = sim.generate_burst(scenario=scenario, base_ts=base_ts + idx * 60.0)
        pairs = [extractor.process_packet(ev) for ev in events]
        alerts = correlator.correlate_batch(pairs, source_mode="selftest", sensor_id="selftest")
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        matching = [a for a in alerts if a.get("rule_triggered") == expected_rule]
        detected = len(matching) > 0
        mitre = map_mitre_attack(expected_rule, matching[0]["attack_family"] if matching else "Anomaly")
        if detected and mitre.get("mitre_technique_id"):
            verified_techs.add(mitre["mitre_technique_id"])

        results.append(
            {
                "scenario": scenario,
                "expected_rule": expected_rule,
                "expected_mitre_id": mitre["mitre_technique_id"],
                "mitre_tactic": mitre["mitre_tactic"],
                "detected": detected,
                "latency_ms": elapsed_ms,
                "alert_count": len(matching),
                "severity": matching[0]["severity"] if matching else "NONE",
            }
        )

    coverage: list[dict[str, Any]] = []
    for entry in mitre_catalog():
        tid = entry["mitre_technique_id"]
        if tid in verified_techs:
            state = "verified"
        elif tid in seen_live:
            state = "seen_live"
        else:
            state = "untested"
        coverage.append(
            {
                "rule": entry["rule"],
                "mitre_tactic": entry["mitre_tactic"],
                "mitre_technique_id": tid,
                "mitre_technique_name": entry["mitre_technique_name"],
                "state": state,
            }
        )

    passed = sum(1 for r in results if r["detected"])
    total = len(results)
    return {
        "score_pct": round((passed / total) * 100.0, 1) if total else 0.0,
        "passed": passed,
        "total": total,
        "run_at": datetime.now(timezone.utc).isoformat(),
        "results": results,
        "mitre_coverage": coverage,
    }
