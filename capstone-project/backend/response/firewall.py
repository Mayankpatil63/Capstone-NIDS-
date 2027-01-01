"""Reversible, auditable active firewall containment manager (dry_run by default)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import ipaddress
import os
import re
import socket
import subprocess
from typing import Any

from backend.api.validation import ValidationError

_SAFE_RULE_PREFIX = "NIDS_Sentinel_Block_"
_IP_TOKEN_RE = re.compile(r"[^A-Za-z0-9._-]")


def get_response_mode() -> str:
    """Return active response mode: 'dry_run' (default) or 'enforce'."""
    mode = os.getenv("NIDS_ACTIVE_RESPONSE_MODE", "dry_run").strip().lower()
    return "enforce" if mode == "enforce" else "dry_run"


def _local_protected_ips() -> set[str]:
    protected = {"127.0.0.1", "::1", "0.0.0.0", "::"}
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None):
            addr = info[4][0]
            if addr:
                protected.add(str(addr))
    except OSError:
        pass
    return protected


def validate_blockable_ip(raw_ip: str) -> str:
    """Validate that an IP can safely be blocked (reject loopback, local, multicast, etc.)."""
    try:
        ip_obj = ipaddress.ip_address(str(raw_ip).strip())
    except ValueError as exc:
        raise ValidationError(f"Invalid IP address: {raw_ip}") from exc

    ip_str = str(ip_obj)
    if (
        ip_obj.is_loopback
        or ip_obj.is_unspecified
        or ip_obj.is_multicast
        or ip_obj.is_link_local
        or ip_str in _local_protected_ips()
    ):
        raise ValidationError(f"Refusing to block protected/local IP address: {ip_str}")
    return ip_str


def _rule_name_for_ip(ip_str: str) -> str:
    return _SAFE_RULE_PREFIX + _IP_TOKEN_RE.sub("_", ip_str)


def _apply_os_block(ip_str: str, mode: str) -> tuple[bool, str | None]:
    if mode != "enforce":
        return True, None
    rule_name = _rule_name_for_ip(ip_str)
    try:
        if os.name == "nt":
            cmd = [
                "netsh",
                "advfirewall",
                "firewall",
                "add",
                "rule",
                f"name={rule_name}",
                "dir=in",
                "action=block",
                f"remoteip={ip_str}",
            ]
        else:
            cmd = ["iptables", "-I", "INPUT", "-s", ip_str, "-j", "DROP"]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5.0, shell=False, check=False)
        if proc.returncode != 0:
            return False, (proc.stderr or proc.stdout or "Firewall command failed").strip()
        return True, None
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)


def _remove_os_block(ip_str: str, mode: str) -> None:
    if mode != "enforce":
        return
    rule_name = _rule_name_for_ip(ip_str)
    try:
        if os.name == "nt":
            cmd = [
                "netsh",
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                f"name={rule_name}",
            ]
        else:
            cmd = ["iptables", "-D", "INPUT", "-s", ip_str, "-j", "DROP"]
        subprocess.run(cmd, capture_output=True, text=True, timeout=5.0, shell=False, check=False)
    except (OSError, subprocess.SubprocessError):
        pass


class ContainmentManager:
    """Applies, tracks, and expires reversible host containment rules."""

    def build_block_record(
        self,
        raw_ip: str,
        duration_minutes: int = 15,
        reason: str = "Manual SOC containment",
    ) -> dict[str, Any]:
        clean_ip = validate_blockable_ip(raw_ip)
        mode = get_response_mode()
        ok, err = _apply_os_block(clean_ip, mode)
        if not ok:
            raise ValidationError(f"Firewall containment failed: {err}")
        now = datetime.now(timezone.utc)
        bounded_min = max(1, min(1440, int(duration_minutes)))
        expires_at = (now + timedelta(minutes=bounded_min)).isoformat()
        return {
            "ip": clean_ip,
            "mode": mode,
            "duration_minutes": bounded_min,
            "reason": str(reason or "Manual SOC containment").strip()[:256],
            "created_at": now.isoformat(),
            "expires_at": expires_at,
        }

    def release_block(self, ip_str: str, mode: str) -> None:
        _remove_os_block(ip_str, mode)
