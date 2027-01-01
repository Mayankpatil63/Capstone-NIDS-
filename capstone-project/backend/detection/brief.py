"""Plain-English executive incident brief generator (100% offline deterministic)."""

from __future__ import annotations

from typing import Any

from backend.api.validation import sanitize_text_output

_ACTION_BY_SEVERITY: dict[str, str] = {
    "CRITICAL": "Contain this host immediately for 15 minutes, verify active connections, and escalate to incident response.",
    "HIGH": "Inspect the flagged destination ports and consider temporary containment or rate-limiting if traffic is unauthorized.",
    "MEDIUM": "Validate whether this activity matches an approved scanner or service, and add an allowlist rule only if verified benign.",
    "LOW": "Monitor this host for repeated behavior; mark as False Positive if confirmed normal traffic.",
}


def build_incident_brief(
    incident: dict[str, Any],
    host_profile: dict[str, Any] | None = None,
) -> str:
    """Return a concise 3-sentence plain-English executive summary for an incident."""
    src_ip = sanitize_text_output(incident.get("src_ip") or "Unknown host", max_len=64)
    severity = str(incident.get("severity") or "LOW").upper()
    alert_count = int(incident.get("alert_count") or 1)
    stage_count = int(incident.get("stage_count") or 1)
    targets = [sanitize_text_output(t, max_len=64) for t in (incident.get("targets") or [])[:3]]
    target_txt = ", ".join(targets) if targets else "internal assets"
    tactics = [
        sanitize_text_output(str(t).split(" ", 1)[-1], max_len=48)
        for t in (incident.get("mitre_tactics") or [])[:3]
    ]
    tactic_txt = " -> ".join(tactics) if tactics else "suspicious network activity"

    if stage_count >= 2:
        s1 = (
            f"Host {src_ip} launched a {stage_count}-stage intrusion sequence ({tactic_txt}) "
            f"against {target_txt}, generating {alert_count} correlated alerts."
        )
    else:
        s1 = (
            f"Host {src_ip} triggered {alert_count} correlated {tactic_txt.lower()} "
            f"alert(s) targeting {target_txt}."
        )

    risk_note = ""
    if host_profile:
        score = host_profile.get("risk_score")
        role = sanitize_text_output(host_profile.get("inferred_role") or "host", max_len=40)
        rep = sanitize_text_output(host_profile.get("reputation_label") or "unknown", max_len=32)
        risk_note = f" Classified as {role} (reputation: {rep}, risk score: {score}/100)."
    s2 = f"Peak severity is {severity}.{risk_note}"

    s3 = f"Recommended action: {_ACTION_BY_SEVERITY.get(severity, _ACTION_BY_SEVERITY['LOW'])}"
    return f"{s1} {s2} {s3}"
