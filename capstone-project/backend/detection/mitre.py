"""MITRE ATT&CK tactic and technique mapping for NIDS-Sentinel detections."""

from __future__ import annotations

from typing import Any

_RULE_MITRE_MAP: dict[str, dict[str, str]] = {
    "PORT_SCAN": {
        "mitre_tactic": "TA0043 Reconnaissance",
        "mitre_technique_id": "T1046",
        "mitre_technique_name": "Network Service Discovery",
    },
    "ICMP_SWEEP": {
        "mitre_tactic": "TA0043 Reconnaissance",
        "mitre_technique_id": "T1018",
        "mitre_technique_name": "Remote System Discovery",
    },
    "BRUTE_FORCE": {
        "mitre_tactic": "TA0006 Credential Access",
        "mitre_technique_id": "T1110",
        "mitre_technique_name": "Brute Force",
    },
    "SQLI_SIGNATURE": {
        "mitre_tactic": "TA0001 Initial Access",
        "mitre_technique_id": "T1190",
        "mitre_technique_name": "Exploit Public-Facing Application",
    },
    "SYN_FLOOD": {
        "mitre_tactic": "TA0040 Impact",
        "mitre_technique_id": "T1498",
        "mitre_technique_name": "Network Denial of Service",
    },
    "C2_BEACONING": {
        "mitre_tactic": "TA0011 Command and Control",
        "mitre_technique_id": "T1071",
        "mitre_technique_name": "Application Layer Protocol",
    },
    "DNS_DGA_TUNNEL": {
        "mitre_tactic": "TA0011 Command and Control",
        "mitre_technique_id": "T1071.004",
        "mitre_technique_name": "Application Layer Protocol: DNS",
    },
}

_FAMILY_MITRE_MAP: dict[str, dict[str, str]] = {
    "Probe": {
        "mitre_tactic": "TA0043 Reconnaissance",
        "mitre_technique_id": "T1046",
        "mitre_technique_name": "Network Service Discovery",
    },
    "DoS": {
        "mitre_tactic": "TA0040 Impact",
        "mitre_technique_id": "T1498",
        "mitre_technique_name": "Network Denial of Service",
    },
    "R2L": {
        "mitre_tactic": "TA0001 Initial Access",
        "mitre_technique_id": "T1190",
        "mitre_technique_name": "Exploit Public-Facing Application",
    },
    "U2R": {
        "mitre_tactic": "TA0004 Privilege Escalation",
        "mitre_technique_id": "T1068",
        "mitre_technique_name": "Exploitation for Privilege Escalation",
    },
    "Anomaly": {
        "mitre_tactic": "TA0011 Command and Control",
        "mitre_technique_id": "T1095",
        "mitre_technique_name": "Behavioral Outlier / Non-Application Protocol",
    },
}


def map_mitre_attack(
    rule_triggered: str | None,
    attack_family: str,
) -> dict[str, str]:
    """Return MITRE ATT&CK tactic, technique ID, and name for a rule or family."""
    if rule_triggered and rule_triggered in _RULE_MITRE_MAP:
        return dict(_RULE_MITRE_MAP[rule_triggered])
    if attack_family in _FAMILY_MITRE_MAP:
        return dict(_FAMILY_MITRE_MAP[attack_family])
    return dict(_FAMILY_MITRE_MAP["Anomaly"])


def mitre_catalog() -> list[dict[str, Any]]:
    """Return the full rule-to-MITRE mapping table."""
    return [{"rule": rule, **meta} for rule, meta in _RULE_MITRE_MAP.items()]
