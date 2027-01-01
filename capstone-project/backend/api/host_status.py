"""Cached, read-only OS network and firewall status detector for the SOC masthead."""

from __future__ import annotations

import os
import platform
import re
import socket
import subprocess
import threading
import time
from typing import Any

_CACHE_TTL_SEC = 5.0
_cache_lock = threading.Lock()
_cached_at: float = 0.0
_cached_status: dict[str, Any] | None = None

_SSID_RE = re.compile(r"^\s*SSID\s*:\s*(.+?)\s*$", re.MULTILINE)
_BAND_RE = re.compile(r"^\s*Band\s*:\s*(.+?)\s*$", re.MULTILINE)
_STATE_RE = re.compile(r"^\s*State\s*:\s*(.+?)\s*$", re.MULTILINE)
_FW_STATE_RE = re.compile(r"^\s*State\s+(ON|OFF)\s*$", re.MULTILINE | re.IGNORECASE)


def _run_safe(cmd: list[str], timeout: float = 2.0) -> str:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
            check=False,
        )
        return proc.stdout or ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _probe_windows() -> dict[str, Any]:
    wifi_connected = False
    wifi_ssid: str | None = None
    wifi_band: str | None = None

    wlan_out = _run_safe(["netsh", "wlan", "show", "interfaces"])
    if wlan_out:
        state_match = _STATE_RE.search(wlan_out)
        if state_match and state_match.group(1).strip().lower() == "connected":
            wifi_connected = True
            ssid_match = _SSID_RE.search(wlan_out)
            if ssid_match:
                cand = ssid_match.group(1).strip()
                if cand:
                    wifi_ssid = cand
            band_match = _BAND_RE.search(wlan_out)
            if band_match:
                band_val = band_match.group(1).strip()
                if band_val:
                    wifi_band = band_val

    eth_connected = False
    iface_out = _run_safe(["netsh", "interface", "show", "interface"])
    for line in iface_out.splitlines():
        if "ethernet" in line.lower() and "bluetooth" not in line.lower():
            if "connected" in line.lower() and "disconnected" not in line.lower():
                eth_connected = True
                break

    fw_enabled: bool | None = None
    fw_out = _run_safe(["netsh", "advfirewall", "show", "allprofiles", "state"])
    fw_states = [m.group(1).upper() for m in _FW_STATE_RE.finditer(fw_out)]
    if fw_states:
        fw_enabled = all(s == "ON" for s in fw_states)

    return {
        "wifi_connected": wifi_connected,
        "wifi_ssid": wifi_ssid,
        "wifi_band": wifi_band,
        "ethernet_connected": eth_connected,
        "ethernet_state": "Connected" if eth_connected else "Unplugged",
        "firewall_enabled": fw_enabled,
        "firewall_label": "Windows Defender Firewall",
    }


def _probe_unix() -> dict[str, Any]:
    wifi_connected = False
    wifi_ssid: str | None = None
    eth_connected = False
    sys_net = "/sys/class/net"
    if os.path.isdir(sys_net):
        try:
            for name in os.listdir(sys_net):
                if name == "lo":
                    continue
                op_path = os.path.join(sys_net, name, "operstate")
                if not os.path.isfile(op_path):
                    continue
                with open(op_path, "r", encoding="utf-8", errors="ignore") as fh:
                    is_up = fh.read().strip().lower() == "up"
                if name.startswith(("wl", "wlan")):
                    if is_up:
                        wifi_connected = True
                elif name.startswith(("eth", "en")):
                    if is_up:
                        eth_connected = True
        except OSError:
            pass

    if wifi_connected:
        ssid_out = _run_safe(["iwgetid", "-r"]).strip()
        if ssid_out:
            wifi_ssid = ssid_out

    fw_enabled: bool | None = None
    fw_label = "System Firewall"
    if platform.system() == "Linux":
        ufw_out = _run_safe(["ufw", "status"])
        if "Status: active" in ufw_out:
            fw_enabled = True
            fw_label = "UFW"
        elif "Status: inactive" in ufw_out:
            fw_enabled = False
            fw_label = "UFW"

    return {
        "wifi_connected": wifi_connected,
        "wifi_ssid": wifi_ssid,
        "wifi_band": None,
        "ethernet_connected": eth_connected,
        "ethernet_state": "Connected" if eth_connected else "Unplugged",
        "firewall_enabled": fw_enabled,
        "firewall_label": fw_label,
    }


def get_host_network_status(*, redact: bool = False) -> dict[str, Any]:
    """Return cached host Wi-Fi, Ethernet, hostname, and firewall status."""
    global _cached_at, _cached_status
    now = time.monotonic()
    with _cache_lock:
        if _cached_status is None or (now - _cached_at) >= _CACHE_TTL_SEC:
            raw = _probe_windows() if os.name == "nt" else _probe_unix()
            raw["hostname"] = socket.gethostname()
            raw["api_port"] = int(os.getenv("NIDS_API_PORT", "8005") or 8005)
            _cached_status = raw
            _cached_at = now
        snap = dict(_cached_status)

    if redact:
        snap["hostname"] = "redacted"
        if snap.get("wifi_ssid"):
            snap["wifi_ssid"] = "protected"
    return snap
