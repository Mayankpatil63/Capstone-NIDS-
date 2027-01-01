"""Runtime webhook configuration store with URL/SSRF validation and secret masking."""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from backend.api.config import (
    get_alert_webhook_format,
    get_alert_webhook_min_severity,
    get_alert_webhook_url,
    parse_bool_env,
)

WEBHOOK_CONFIG_PATH = Path(__file__).resolve().parent.parent / "data" / "webhook_config.json"
VALID_FORMATS = ("slack", "discord", "telegram", "generic")
VALID_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


def validate_webhook_url(raw_url: str) -> str:
    """Validate http(s) URL and block loopback/link-local SSRF unless explicitly permitted."""
    cleaned = raw_url.strip()
    if not cleaned:
        return ""
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Webhook URL must start with https:// or http:// and include a valid hostname.")

    host = parsed.hostname.strip().lower()
    allow_local = parse_bool_env("NIDS_ALLOW_LOCAL_WEBHOOKS", False)
    if not allow_local:
        if host in ("localhost", "localhost.localdomain", "metadata.google.internal"):
            raise ValueError("Localhost and metadata webhook URLs are blocked by the SSRF guard.")
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_loopback or ip.is_link_local or ip.is_unspecified:
                raise ValueError("Loopback, link-local, and unspecified IP webhooks are blocked by the SSRF guard.")
        except ValueError as exc:
            # ip_address() raises ValueError for domain names (expected) — re-raise only our guard messages.
            if "blocked by the SSRF guard" in str(exc):
                raise
    return cleaned


def mask_webhook_url(url: str | None) -> str:
    """Mask webhook token path so secrets are never exposed in full via GET APIs."""
    if not url:
        return ""
    try:
        parsed = urlparse(url)
        parts = [p for p in parsed.path.split("/") if p]
        if len(parts) >= 2:
            tail = parts[-1]
            masked_tail = ("..." + tail[-4:]) if len(tail) > 6 else "****"
            prefix = "/".join(parts[:-1])
            return f"{parsed.scheme}://{parsed.netloc}/{prefix}/{masked_tail}"
        if parts:
            return f"{parsed.scheme}://{parsed.netloc}/****"
        return f"{parsed.scheme}://{parsed.netloc}"
    except Exception:
        return "****"


def _read_file_config() -> dict[str, Any]:
    if not WEBHOOK_CONFIG_PATH.is_file():
        return {}
    try:
        data = json.loads(WEBHOOK_CONFIG_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def get_effective_webhook_config() -> dict[str, Any]:
    """Return active webhook configuration (file overrides env defaults)."""
    stored = _read_file_config()
    raw_url = stored.get("url")
    if raw_url is None:
        raw_url = get_alert_webhook_url() or ""
    raw_fmt = str(stored.get("format") or get_alert_webhook_format()).strip().lower()
    if raw_fmt not in VALID_FORMATS:
        raw_fmt = "generic"
    raw_sev = str(stored.get("min_severity") or get_alert_webhook_min_severity()).strip().upper()
    if raw_sev not in VALID_SEVERITIES:
        raw_sev = "HIGH"
    enabled = bool(stored.get("enabled", bool(raw_url))) if raw_url else False
    return {
        "url": str(raw_url).strip(),
        "format": raw_fmt,
        "min_severity": raw_sev,
        "enabled": enabled,
    }


def get_public_webhook_config() -> dict[str, Any]:
    """Return masked webhook config safe to display in the UI."""
    cfg = get_effective_webhook_config()
    url = cfg["url"]
    return {
        "configured": bool(url),
        "enabled": bool(cfg["enabled"] and url),
        "masked_url": mask_webhook_url(url),
        "format": cfg["format"],
        "min_severity": cfg["min_severity"],
    }


def save_webhook_config(
    *,
    url: str | None = None,
    fmt: str | None = None,
    min_severity: str | None = None,
    enabled: bool | None = None,
) -> dict[str, Any]:
    """Validate and persist updated webhook config, returning the masked public view."""
    current = get_effective_webhook_config()
    next_url = current["url"]
    if url is not None:
        next_url = validate_webhook_url(url)

    next_fmt = current["format"]
    if fmt is not None:
        cand = fmt.strip().lower()
        if cand not in VALID_FORMATS:
            raise ValueError(f"Unsupported webhook format '{fmt}'. Choose slack, discord, telegram, or generic.")
        next_fmt = cand

    next_sev = current["min_severity"]
    if min_severity is not None:
        cand = min_severity.strip().upper()
        if cand not in VALID_SEVERITIES:
            raise ValueError(f"Unsupported severity '{min_severity}'. Choose CRITICAL, HIGH, MEDIUM, or LOW.")
        next_sev = cand

    next_enabled = bool(current["enabled"]) if enabled is None else bool(enabled)
    if not next_url:
        next_enabled = False

    WEBHOOK_CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    WEBHOOK_CONFIG_PATH.write_text(
        json.dumps(
            {
                "url": next_url,
                "format": next_fmt,
                "min_severity": next_sev,
                "enabled": next_enabled,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return get_public_webhook_config()
