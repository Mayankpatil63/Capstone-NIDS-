"""Centralized runtime configuration loaded from environment variables."""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path
from urllib.parse import urlparse

try:
    from dotenv import load_dotenv

    _ROOT_ENV = Path(__file__).resolve().parent.parent.parent / ".env"
    if _ROOT_ENV.is_file():
        load_dotenv(_ROOT_ENV, override=False)
except Exception:
    pass


def parse_bool_env(name: str, default: bool = False) -> bool:
    """Parse a boolean environment variable safely."""
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def parse_int_env(
    name: str,
    default: int,
    *,
    min_value: int | None = None,
    max_value: int | None = None,
) -> int:
    """Parse a bounded integer environment variable with safe fallback."""
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        value = default
    else:
        try:
            value = int(raw.strip())
        except ValueError:
            value = default
    if min_value is not None:
        value = max(min_value, value)
    if max_value is not None:
        value = min(max_value, value)
    return value


def get_allowed_origins() -> list[str]:
    """Return allowlisted CORS and WebSocket origins."""
    env_origins = os.environ.get("NIDS_ALLOWED_ORIGINS", "").strip()
    if env_origins:
        return [o.strip().rstrip("/") for o in env_origins.split(",") if o.strip()]
    return [
        "http://127.0.0.1:8081",
        "http://localhost:8081",
        "http://127.0.0.1:8005",
        "http://localhost:8005",
        "http://127.0.0.1:5173",
        "http://localhost:5173",
        "http://localhost:19006",
        "http://127.0.0.1:19006",
    ]


def is_auth_enabled() -> bool:
    """Return True when authentication/RBAC is enabled."""
    raw = os.environ.get("NIDS_AUTH_ENABLED")
    if raw is not None and raw.strip():
        return parse_bool_env("NIDS_AUTH_ENABLED", False)
    return bool(os.environ.get("NIDS_ADMIN_PASSWORD", "").strip())


def allow_public_viewer() -> bool:
    """When auth is enabled, optionally allow unauthenticated read-only viewer access."""
    return parse_bool_env("NIDS_ALLOW_PUBLIC_VIEWER", False)


def allow_live_capture() -> bool:
    """Control whether Scapy host NIC sniffing is permitted."""
    return parse_bool_env("NIDS_ALLOW_LIVE_CAPTURE", True)


def get_max_ws_connections() -> int:
    """Maximum concurrent WebSocket subscribers per channel."""
    return parse_int_env("NIDS_MAX_WS_CONNECTIONS", 100, min_value=1, max_value=10000)


def get_stat_retention_hours() -> int:
    """Hours to retain 1-second TrafficStat snapshots in DB (0 disables pruning)."""
    return parse_int_env("NIDS_STAT_RETENTION_HOURS", 72, min_value=0, max_value=8760)


def get_alert_retention_days() -> int:
    """Days to retain Alert rows in DB (0 disables pruning)."""
    return parse_int_env("NIDS_ALERT_RETENTION_DAYS", 30, min_value=0, max_value=3650)


def get_alert_webhook_url() -> str | None:
    """Return validated http(s) alert webhook URL, blocking loopback/metadata SSRF by default."""
    raw = os.environ.get("NIDS_ALERT_WEBHOOK_URL", "").strip()
    if not raw:
        return None
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    host = parsed.hostname.strip().lower()
    allow_local = parse_bool_env("NIDS_ALLOW_LOCAL_WEBHOOKS", False)
    if not allow_local:
        if host in ("localhost", "localhost.localdomain"):
            return None
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_loopback or ip.is_link_local or ip.is_unspecified:
                return None
        except ValueError:
            pass
    return raw


def get_alert_webhook_min_severity() -> str:
    """Minimum alert severity triggering webhook dispatch."""
    raw = os.environ.get("NIDS_ALERT_WEBHOOK_MIN_SEVERITY", "HIGH").strip().upper()
    if raw in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        return raw
    return "HIGH"


def get_alert_webhook_format() -> str:
    """Webhook payload format: 'generic' (default), 'slack', 'discord', or 'telegram'."""
    raw = os.environ.get("NIDS_ALERT_WEBHOOK_FORMAT", "generic").strip().lower()
    if raw in ("generic", "slack", "discord", "telegram"):
        return raw
    return "generic"


def format_webhook_payload(alert: dict, fmt: str | None = None) -> dict:
    """Build a properly escaped webhook payload for generic, Slack, Discord, or Telegram."""
    from backend.api.validation import sanitize_text_output

    chosen = (fmt or get_alert_webhook_format()).strip().lower()
    if chosen not in ("generic", "slack", "discord", "telegram"):
        chosen = "generic"

    sev = sanitize_text_output(alert.get("severity") or "LOW", max_len=16)
    rule = sanitize_text_output(alert.get("rule_triggered") or alert.get("attack_family") or "Anomaly", max_len=64)
    src = sanitize_text_output(alert.get("src_ip") or "unknown", max_len=64)
    dst = sanitize_text_output(alert.get("dst_ip") or "unknown", max_len=64)
    dport = int(alert.get("dst_port") or 0)
    mitre = sanitize_text_output(alert.get("mitre_technique_id") or "", max_len=24)
    summary = sanitize_text_output(alert.get("summary") or "Suspicious network traffic detected.", max_len=300)
    headline = f"[{sev}] {rule}" + (f" ({mitre})" if mitre else "")
    detail_line = f"{src} -> {dst}:{dport} | {summary}"

    if chosen == "slack":
        return {
            "text": f"{headline}: {detail_line}",
            "blocks": [
                {"type": "header", "text": {"type": "plain_text", "text": headline[:150]}},
                {"type": "section", "text": {"type": "mrkdwn", "text": f"*{src}* -> *{dst}:{dport}*\n{summary}"}},
            ],
        }
    if chosen == "discord":
        color_map = {"CRITICAL": 0xEF4444, "HIGH": 0xF97316, "MEDIUM": 0xEAB308, "LOW": 0x06B6D4}
        return {
            "content": headline,
            "embeds": [
                {
                    "title": headline[:256],
                    "description": detail_line[:1024],
                    "color": color_map.get(sev.upper(), 0x06B6D4),
                }
            ],
        }
    if chosen == "telegram":
        return {
            "text": f"{headline}\n{detail_line}",
            "disable_web_page_preview": True,
        }
    return {"event": "nids_alert", "alert": alert}


def get_ml_only_min_confidence() -> float:
    """Minimum RF/CNN confidence required for ML-only alerts on live traffic (no rule hit)."""
    raw = os.environ.get("NIDS_ML_ONLY_MIN_CONFIDENCE", "0.88").strip()
    try:
        val = float(raw)
        return max(0.0, min(1.0, val))
    except ValueError:
        return 0.88


def suppress_benign_infra_enabled() -> bool:
    """When True, suppress ML-only guesses (never rule hits) on loopback, public DNS, and local port 53."""
    return parse_bool_env("NIDS_SUPPRESS_BENIGN_INFRA", True)


def get_ml_only_cooldown_seconds() -> float:
    """Per-IP dedup cooldown (seconds) for ML-only suspicions (longer than rule-confirmed alerts)."""
    raw = os.environ.get("NIDS_ML_ONLY_COOLDOWN_SECONDS", "15").strip()
    try:
        return max(1.0, min(300.0, float(raw)))
    except ValueError:
        return 15.0
