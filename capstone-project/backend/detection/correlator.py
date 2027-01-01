"""Alert correlation combining stateful rules and ML/DL ensemble scores."""

from __future__ import annotations

import ipaddress
import uuid
from datetime import datetime, timezone
from typing import Any

from backend.api.config import (
    get_ml_only_cooldown_seconds,
    get_ml_only_min_confidence,
    suppress_benign_infra_enabled,
)
from backend.api.validation import sanitize_text_output
from backend.capture.flow_extractor import PacketEvent
from backend.capture.process_mapper import lookup_process_for_socket
from backend.detection.mitre import map_mitre_attack
from backend.detection.ml_engine import MLEngine
from backend.detection.reputation import lookup_ip_reputation
from backend.detection.rules import RuleHit, StatefulRuleEngine

_REMEDIATION_BY_RULE: dict[str, list[str]] = {
    "SYN_FLOOD": [
        "Enable TCP SYN cookies and tighten half-open connection backlog limits on the target host.",
        "Rate-limit or temporarily block the offending source IP at the perimeter firewall/load balancer.",
        "Inspect upstream ingress filters for spoofed source bursts targeting web ports.",
    ],
    "PORT_SCAN": [
        "Block or rate-limit reconnaissance traffic from the scanning source IP on edge firewalls.",
        "Verify only required service ports are exposed and close unnecessary listening sockets.",
        "Monitor the source IP for follow-up exploitation attempts against discovered open ports.",
    ],
    "ICMP_SWEEP": [
        "Restrict inbound/internal ICMP echo requests via host firewall policy or ACLs.",
        "Confirm whether the source IP belongs to an authorized network monitoring scanner.",
    ],
    "SQLI_SIGNATURE": [
        "Block the source IP at the WAF/reverse proxy and inspect access logs for the targeted URI.",
        "Ensure all database queries use parameterized prepared statements instead of string concatenation.",
        "Rotate database credentials if any unauthorized query responses are suspected.",
    ],
    "BRUTE_FORCE": [
        "Temporarily ban the source IP via fail2ban or firewall policy and enforce account lockout/rate limits.",
        "Disable password authentication on SSH/remote access in favor of key-based auth and MFA.",
        "Audit authentication logs on the target host for any successful logins from this source.",
    ],
    "C2_BEACONING": [
        "Inspect the destination domain/SNI and JA3 fingerprint for known C2 or unauthorized telemetry agents.",
        "Contain the source host temporarily and audit running processes making periodic HTTPS connections.",
        "Block the destination IP/domain at DNS or egress firewall if unrecognized.",
    ],
    "DNS_DGA_TUNNEL": [
        f"Investigate high-entropy or high-volume DNS queries for unusual base domains.",
        "Quarantine suspicious domains in DNS resolver/RPZ and rate-limit TXT/NULL queries.",
        "Inspect the originating host process for DNS tunneling or DGA malware activity.",
    ],
}

_REMEDIATION_BY_FAMILY: dict[str, list[str]] = {
    "DoS": [
        "Apply per-IP connection rate limiting and SYN/UDP flood protection at the network edge.",
        "Isolate or null-route abusive source traffic while monitoring target service availability.",
    ],
    "Probe": [
        "Drop unsolicited scanning probes at the firewall and audit exposed ports/services.",
        "Cross-check the source IP against authorized vulnerability scanning schedules.",
    ],
    "R2L": [
        "Enforce MFA, strong lockout thresholds, and WAF rules on exposed login and application endpoints.",
        "Review target service logs for unauthorized access attempts or credential stuffing.",
    ],
    "U2R": [
        "Immediately isolate the affected host and inspect active root/privileged shells and recent file creations.",
        "Audit sudoers, SUID binaries, and patch local privilege-escalation vulnerabilities.",
    ],
    "Anomaly": [
        "Inspect the flagged flow features and compare against expected traffic baselines for this host.",
        "Quarantine or monitor the source endpoint until traffic behavior is verified benign.",
    ],
}


def build_alert_explainability(
    event: PacketEvent,
    flow_features: dict[str, Any],
    rule_hit: RuleHit | None,
    ml_scores: dict[str, Any],
    attack_family: str,
) -> tuple[list[str], list[str]]:
    """Generate plain-English reasons and remediation guidance for an alert."""
    reasons: list[str] = []

    if rule_hit is not None:
        reasons.append(f"Rule {rule_hit.rule_triggered} fired: {sanitize_text_output(rule_hit.summary)}")

    count = float(flow_features.get("count", 0.0) or 0.0)
    serror_rate = float(flow_features.get("serror_rate", 0.0) or 0.0)
    rerror_rate = float(flow_features.get("rerror_rate", 0.0) or 0.0)
    diff_srv_rate = float(flow_features.get("diff_srv_rate", 0.0) or 0.0)
    failed_logins = int(float(flow_features.get("num_failed_logins", 0.0) or 0.0))
    root_shell = int(float(flow_features.get("root_shell", 0.0) or 0.0))
    su_attempted = int(float(flow_features.get("su_attempted", 0.0) or 0.0))
    hot = int(float(flow_features.get("hot", 0.0) or 0.0))
    src_bytes = int(float(flow_features.get("src_bytes", 0.0) or 0.0))

    if serror_rate >= 0.5 and count >= 10:
        reasons.append(
            f"{serror_rate:.0%} of recent connections ({int(count)} in 10s) ended in SYN errors toward {event.dst_ip}:{event.dst_port}."
        )
    if rerror_rate >= 0.4 and count >= 5:
        reasons.append(
            f"{rerror_rate:.0%} of recent connections resulted in rejected/reset responses across {int(count)} flows."
        )
    if diff_srv_rate >= 0.4 and count >= 8:
        reasons.append(
            f"Traffic spread across multiple services ({diff_srv_rate:.0%} service diversity across {int(count)} flows)."
        )
    if failed_logins > 0:
        reasons.append(
            f"Observed {failed_logins} failed authentication attempt(s) targeting {event.service} ({event.dst_ip}:{event.dst_port})."
        )
    if root_shell > 0 or su_attempted > 0:
        reasons.append(
            f"Privilege escalation indicators detected (root_shell={root_shell}, su_attempted={su_attempted}, hot={hot})."
        )

    ml_pred = str(ml_scores.get("ml_prediction", "Normal"))
    ml_conf = float(ml_scores.get("ml_confidence", 0.0) or 0.0)
    cnn_conf = float(ml_scores.get("cnn_confidence", 0.0) or 0.0)
    anom = float(ml_scores.get("anomaly_score", 0.0) or 0.0)
    if event.payload_hints.get("tls_sni") or event.payload_hints.get("ja3_hash"):
        sni = sanitize_text_output(event.payload_hints.get("tls_sni", ""), 96)
        ja3 = sanitize_text_output(event.payload_hints.get("ja3_hash", ""), 40)
        meta_parts = [p for p in (f"SNI={sni}" if sni else "", f"JA3={ja3}" if ja3 else "") if p]
        reasons.append(f"Encrypted TLS metadata extracted ({', '.join(meta_parts)}).")

    if ml_scores.get("is_attack") or ml_pred != "Normal":
        reasons.append(
            f"ML/DL ensemble classified flow ({src_bytes} src bytes) as {ml_pred} (RF {ml_conf:.0%}, 1D-CNN {cnn_conf:.0%}, Anomaly {anom:.2f})."
        )
    elif not reasons:
        reasons.append(
            f"Behavioral flow deviation flagged on {event.protocol.upper()} {event.src_ip} -> {event.dst_ip}:{event.dst_port}."
        )

    rule_key = rule_hit.rule_triggered if rule_hit is not None else ""
    remediation = list(
        _REMEDIATION_BY_RULE.get(
            rule_key,
            _REMEDIATION_BY_FAMILY.get(attack_family, _REMEDIATION_BY_FAMILY["Anomaly"]),
        )
    )
    return reasons[:4], remediation[:3]


_BENIGN_DNS_IPS: frozenset[str] = frozenset(
    {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112"}
)


def _is_benign_infra_flow(src_ip: str, dst_ip: str, src_port: int, dst_port: int) -> bool:
    """True for loopback, well-known public DNS resolvers, or private LAN DNS port 53."""
    if src_ip in _BENIGN_DNS_IPS or dst_ip in _BENIGN_DNS_IPS:
        return True
    try:
        src_obj = ipaddress.ip_address(src_ip)
        dst_obj = ipaddress.ip_address(dst_ip)
        if src_obj.is_loopback or dst_obj.is_loopback:
            return True
        if (src_port == 53 or dst_port == 53) and (src_obj.is_private or dst_obj.is_private):
            return True
    except ValueError:
        pass
    return False


class AlertCorrelator:
    """Fuses rule hits and ML scores into deduplicated unified SOC alerts."""

    def __init__(
        self,
        rule_engine: StatefulRuleEngine | None = None,
        ml_engine: MLEngine | None = None,
        cooldown_seconds: float = 2.5,
    ) -> None:
        self.rule_engine = rule_engine or StatefulRuleEngine()
        self.ml_engine = ml_engine or MLEngine()
        self.cooldown_seconds = cooldown_seconds
        self._dedup_cache: dict[tuple[str, str, str, str | None], float] = {}
        self._allowlist_rules: list[dict[str, Any]] = []

    def set_allowlist_rules(self, rules: list[dict[str, Any]]) -> None:
        """Replace active allowlist suppression rules."""
        self._allowlist_rules = [dict(r) for r in rules]

    def is_allowlisted(self, src_ip: str, dst_port: int, attack_family: str) -> bool:
        """Return True if an alert matches any active allowlist suppression rule."""
        for rule in self._allowlist_rules:
            if str(rule.get("src_ip") or "") != src_ip:
                continue
            rule_port = rule.get("dst_port")
            if rule_port is not None and int(rule_port) != int(dst_port):
                continue
            rule_fam = rule.get("attack_family")
            if rule_fam and str(rule_fam).lower() != str(attack_family).lower():
                continue
            return True
        return False

    def _is_duplicate(
        self,
        sensor_id: str,
        src_ip: str,
        attack_family: str,
        rule_triggered: str | None,
        timestamp: float,
        cooldown_override: float | None = None,
    ) -> bool:
        key = (sensor_id, src_ip, attack_family, rule_triggered)
        cooldown = cooldown_override if cooldown_override is not None else self.cooldown_seconds
        last_ts = self._dedup_cache.get(key)
        if last_ts is not None and (timestamp - last_ts) < cooldown:
            return True
        self._dedup_cache[key] = timestamp

        if len(self._dedup_cache) > 2048:
            cutoff = timestamp - (max(cooldown, self.cooldown_seconds) * 4.0)
            stale = [k for k, ts in self._dedup_cache.items() if ts < cutoff]
            for k in stale:
                del self._dedup_cache[k]
        return False

    @staticmethod
    def _ml_severity(attack_family: str, ml_scores: dict[str, Any]) -> str:
        conf = float(ml_scores["ml_confidence"])
        bin_prob = float(ml_scores["binary_attack_prob"])
        anom = float(ml_scores["anomaly_score"])
        peak = max(conf, bin_prob)

        if attack_family in ("DoS", "U2R") and peak >= 0.90:
            return "CRITICAL"
        if attack_family in ("DoS", "U2R", "R2L") or peak >= 0.80:
            return "HIGH"
        if attack_family == "Probe" or anom >= 0.65:
            return "MEDIUM"
        return "LOW"

    def _build_alert(
        self,
        event: PacketEvent,
        flow_features: dict[str, Any],
        rule_hit: RuleHit | None,
        ml_scores: dict[str, Any],
        source_mode: str,
        sensor_id: str = "local-sensor",
        owner_id: str = "admin",
    ) -> dict[str, Any] | None:
        if rule_hit is None and not ml_scores.get("is_attack", False):
            return None

        if rule_hit is not None:
            rule_triggered: str | None = rule_hit.rule_triggered
            detection_source = "rule_confirmed"
            severity = rule_hit.severity
            attack_family = rule_hit.attack_family
            summary = rule_hit.summary
        else:
            rule_triggered = None
            pred = str(ml_scores["ml_prediction"])
            attack_family = pred if pred != "Normal" else "Anomaly"
            detection_source = "ml_suspicion" if pred != "Normal" else "anomaly_only"

            # Reduce false-positive spam on live everyday traffic without touching rule hits.
            if source_mode == "live":
                if suppress_benign_infra_enabled() and _is_benign_infra_flow(
                    event.src_ip, event.dst_ip, int(event.src_port), int(event.dst_port)
                ):
                    return None
                peak_conf = max(
                    float(ml_scores.get("ml_confidence", 0.0) or 0.0),
                    float(ml_scores.get("cnn_confidence", 0.0) or 0.0),
                )
                if peak_conf < get_ml_only_min_confidence():
                    return None

            severity = self._ml_severity(attack_family, ml_scores)
            summary = (
                f"ML ensemble flagged {attack_family} activity from {event.src_ip} -> "
                f"{event.dst_ip}:{event.dst_port} ({flow_features.get('service', 'other')}, "
                f"RF={ml_scores['ml_confidence']:.0%}, CNN={ml_scores['cnn_confidence']:.0%})"
            )

        if self.is_allowlisted(event.src_ip, event.dst_port, attack_family):
            return None

        effective_cooldown = (
            self.cooldown_seconds
            if detection_source == "rule_confirmed"
            else max(self.cooldown_seconds, get_ml_only_cooldown_seconds())
        )
        if self._is_duplicate(
            sensor_id,
            event.src_ip,
            attack_family,
            rule_triggered,
            event.timestamp,
            cooldown_override=effective_cooldown,
        ):
            return None

        rep = lookup_ip_reputation(event.dst_ip, allow_external=True)
        rep_label = str(rep.get("reputation_label") or "unknown")
        rep_provider = str(rep.get("reputation_provider") or "Unclassified Public IP")
        if rule_hit is None:
            # Downgrade ambiguous ML-only hits toward trusted CDNs/DNS resolvers
            # without ever suppressing deterministic signature rules.
            if rep_label in ("trusted_cdn", "dns") and float(ml_scores.get("ml_confidence", 0.0)) < 0.92:
                severity = "LOW" if severity in ("HIGH", "MEDIUM", "LOW") else "MEDIUM"
            elif rep_label == "malicious" and severity in ("LOW", "MEDIUM"):
                severity = "HIGH"

        mitre = map_mitre_attack(rule_triggered, attack_family)

        proc_meta = (
            lookup_process_for_socket(
                event.src_ip,
                event.src_port,
                event.dst_ip,
                event.dst_port,
                event.protocol,
            )
            if source_mode == "live"
            else None
        )

        explanation_reasons, remediation_steps = build_alert_explainability(
            event=event,
            flow_features=flow_features,
            rule_hit=rule_hit,
            ml_scores=ml_scores,
            attack_family=attack_family,
        )

        iso_ts = datetime.fromtimestamp(event.timestamp, tz=timezone.utc).isoformat()
        return {
            "id": str(uuid.uuid4()),
            "timestamp": iso_ts,
            "src_ip": event.src_ip,
            "dst_ip": event.dst_ip,
            "src_port": int(event.src_port),
            "dst_port": int(event.dst_port),
            "protocol": event.protocol.upper(),
            "service": str(flow_features.get("service", event.service)),
            "severity": severity,
            "attack_family": attack_family,
            "rule_triggered": rule_triggered,
            "detection_source": detection_source,
            "ml_prediction": str(ml_scores["ml_prediction"]),
            "ml_confidence": float(ml_scores["ml_confidence"]),
            "anomaly_score": float(ml_scores["anomaly_score"]),
            "cnn_confidence": float(ml_scores["cnn_confidence"]),
            "source_mode": source_mode,
            "sensor_id": sensor_id,
            "owner_id": owner_id,
            "alert_status": "OPEN",
            "reputation_label": rep_label,
            "reputation_provider": rep_provider,
            "mitre_tactic": mitre["mitre_tactic"],
            "mitre_technique_id": mitre["mitre_technique_id"],
            "mitre_technique_name": mitre["mitre_technique_name"],
            "process_pid": proc_meta.get("pid") if proc_meta else None,
            "process_name": proc_meta.get("process_name") if proc_meta else None,
            "process_exe": proc_meta.get("exe_path") if proc_meta else None,
            "summary": sanitize_text_output(summary),
            "explanation_reasons": explanation_reasons,
            "remediation_steps": remediation_steps,
            "flow_features": dict(flow_features),
        }

    def correlate(
        self,
        event: PacketEvent,
        flow_features: dict[str, Any],
        source_mode: str = "simulator",
        sensor_id: str = "local-sensor",
    ) -> dict[str, Any] | None:
        """Evaluate a single packet+flow pair and return an alert dict or None."""
        rule_hit = self.rule_engine.evaluate(event)
        ml_scores = self.ml_engine.score_flow(flow_features)
        return self._build_alert(event, flow_features, rule_hit, ml_scores, source_mode, sensor_id=sensor_id)

    def correlate_batch(
        self,
        items: list[tuple[PacketEvent, dict[str, Any]]],
        source_mode: str = "simulator",
        sensor_id: str = "local-sensor",
    ) -> list[dict[str, Any]]:
        """Evaluate a batch of (PacketEvent, flow_features) pairs efficiently."""
        if not items:
            return []

        rule_hits = [self.rule_engine.evaluate(event) for event, _ in items]
        ml_scores_list = self.ml_engine.score_batch([features for _, features in items])

        alerts: list[dict[str, Any]] = []
        for (event, features), rule_hit, ml_scores in zip(items, rule_hits, ml_scores_list):
            alert = self._build_alert(event, features, rule_hit, ml_scores, source_mode, sensor_id=sensor_id)
            if alert is not None:
                alerts.append(alert)
        return alerts
