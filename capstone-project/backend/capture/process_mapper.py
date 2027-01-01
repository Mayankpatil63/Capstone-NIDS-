"""Local OS socket-to-PID process attribution (EDR-lite) using psutil."""

from __future__ import annotations

import ipaddress
import threading
import time
from typing import Any

from backend.api.validation import sanitize_text_output

try:
    import psutil  # type: ignore[import-untyped]
except Exception:  # pragma: no cover - optional runtime dependency fallback
    psutil = None

_CACHE_TTL_SEC = 2.0
_cache_lock = threading.Lock()
_snapshot_ts = 0.0
_socket_map: dict[tuple[str, int, str, int, str], dict[str, Any]] = {}
_local_port_map: dict[tuple[str, int, str], dict[str, Any]] = {}

_LAN_CIDRS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def is_local_or_private_ip(raw_ip: str) -> bool:
    """Return True if IP is loopback, link-local, or RFC 1918 private LAN."""
    try:
        ip_obj = ipaddress.ip_address(str(raw_ip).strip())
    except ValueError:
        return False
    if ip_obj.is_loopback or ip_obj.is_link_local:
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return any(ip_obj in net for net in _LAN_CIDRS)
    return False


def _refresh_socket_cache() -> None:
    global _snapshot_ts, _socket_map, _local_port_map
    if psutil is None:
        return
    now = time.monotonic()
    with _cache_lock:
        if now - _snapshot_ts < _CACHE_TTL_SEC:
            return
        new_full: dict[tuple[str, int, str, int, str], dict[str, Any]] = {}
        new_local: dict[tuple[str, int, str], dict[str, Any]] = {}
        proc_cache: dict[int, dict[str, Any] | None] = {}

        try:
            conns = psutil.net_connections(kind="inet")
        except Exception:
            _snapshot_ts = now
            return

        for conn in conns:
            pid = getattr(conn, "pid", None)
            if not pid:
                continue
            if pid not in proc_cache:
                try:
                    proc = psutil.Process(pid)
                    name = sanitize_text_output(proc.name(), max_len=64)
                    try:
                        exe = sanitize_text_output(proc.exe() or "", max_len=256)
                    except Exception:
                        exe = ""
                    proc_cache[pid] = {
                        "pid": int(pid),
                        "process_name": name,
                        "exe_path": exe,
                    }
                except Exception:
                    proc_cache[pid] = None
            meta = proc_cache[pid]
            if not meta:
                continue

            sock_type = getattr(conn, "type", None)
            # socket.SOCK_STREAM == 1 (tcp), socket.SOCK_DGRAM == 2 (udp)
            proto = "tcp" if int(sock_type or 0) == 1 else "udp" if int(sock_type or 0) == 2 else ""
            if not proto:
                continue

            laddr = getattr(conn, "laddr", None)
            raddr = getattr(conn, "raddr", None)
            if not laddr:
                continue
            lip = str(getattr(laddr, "ip", laddr[0] if isinstance(laddr, tuple) else ""))
            lport = int(getattr(laddr, "port", laddr[1] if isinstance(laddr, tuple) else 0))
            if lport > 0:
                new_local[(lip, lport, proto)] = meta
                new_local[("", lport, proto)] = meta
            if raddr:
                rip = str(getattr(raddr, "ip", raddr[0] if isinstance(raddr, tuple) else ""))
                rport = int(getattr(raddr, "port", raddr[1] if isinstance(raddr, tuple) else 0))
                if rport > 0:
                    new_full[(lip, lport, rip, rport, proto)] = meta
                    new_full[(rip, rport, lip, lport, proto)] = meta

        _socket_map = new_full
        _local_port_map = new_local
        _snapshot_ts = now


def reset_process_cache() -> None:
    """Clear the cached socket-to-PID table (used in unit tests)."""
    global _snapshot_ts, _socket_map, _local_port_map
    with _cache_lock:
        _snapshot_ts = 0.0
        _socket_map = {}
        _local_port_map = {}


def lookup_process_for_socket(
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
    protocol: str,
) -> dict[str, Any] | None:
    """Resolve the owning local OS process for a live network socket, or None."""
    if psutil is None:
        return None
    proto = str(protocol or "").strip().lower()
    if proto not in ("tcp", "udp"):
        return None
    if not (is_local_or_private_ip(src_ip) or is_local_or_private_ip(dst_ip)):
        return None

    try:
        _refresh_socket_cache()
        s_ip = str(src_ip).strip()
        d_ip = str(dst_ip).strip()
        s_port = int(src_port or 0)
        d_port = int(dst_port or 0)
        with _cache_lock:
            hit = _socket_map.get((s_ip, s_port, d_ip, d_port, proto))
            if hit is not None:
                return dict(hit)
            if is_local_or_private_ip(s_ip) and s_port > 0:
                hit = _local_port_map.get((s_ip, s_port, proto)) or _local_port_map.get(("", s_port, proto))
                if hit is not None:
                    return dict(hit)
            if is_local_or_private_ip(d_ip) and d_port > 0:
                hit = _local_port_map.get((d_ip, d_port, proto)) or _local_port_map.get(("", d_port, proto))
                if hit is not None:
                    return dict(hit)
    except Exception:
        return None
    return None
