"""Local CIDR / CDN reputation lookup with optional cached AbuseIPDB enrichment."""

from __future__ import annotations

import ipaddress
import json
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

_DNS_PROVIDERS: dict[str, str] = {
    "1.1.1.1": "Cloudflare DNS",
    "1.0.0.1": "Cloudflare DNS",
    "8.8.8.8": "Google DNS",
    "8.8.4.4": "Google DNS",
    "9.9.9.9": "Quad9 DNS",
    "149.112.112.112": "Quad9 DNS",
    "208.67.222.222": "OpenDNS",
    "208.67.220.220": "OpenDNS",
}

_TRUSTED_CDN_CIDRS: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str]] = [
    (ipaddress.ip_network("104.16.0.0/12"), "Cloudflare CDN"),
    (ipaddress.ip_network("172.64.0.0/13"), "Cloudflare CDN"),
    (ipaddress.ip_network("162.158.0.0/15"), "Cloudflare CDN"),
    (ipaddress.ip_network("108.162.192.0/18"), "Cloudflare CDN"),
    (ipaddress.ip_network("142.250.0.0/15"), "Google Cloud / CDN"),
    (ipaddress.ip_network("172.217.0.0/16"), "Google Cloud / CDN"),
    (ipaddress.ip_network("20.0.0.0/11"), "Microsoft Azure / CDN"),
    (ipaddress.ip_network("13.64.0.0/11"), "Microsoft Azure / CDN"),
    (ipaddress.ip_network("52.0.0.0/11"), "AWS / CloudFront"),
    (ipaddress.ip_network("151.101.0.0/16"), "Fastly CDN"),
]

_LAN_CIDRS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)

# Reserved documentation test ranges are never treated as real malicious unless AbuseIPDB flags them,
# but we keep them "unknown" so tests verifying unknown vs trusted_cdn work cleanly.
_CACHE_TTL_SEC = 6 * 3600.0
_cache_lock = threading.Lock()
_ext_cache: dict[str, tuple[float, dict[str, Any]]] = {}


def _lookup_external_abuseipdb(ip_str: str) -> dict[str, Any] | None:
    api_key = os.getenv("NIDS_ABUSEIPDB_API_KEY", "").strip()
    if not api_key:
        return None
    now = time.monotonic()
    with _cache_lock:
        cached = _ext_cache.get(ip_str)
        if cached and (now - cached[0]) < _CACHE_TTL_SEC:
            return dict(cached[1])
    try:
        query = urllib.parse.urlencode({"ipAddress": ip_str, "maxAgeInDays": "90"})
        req = urllib.request.Request(
            f"https://api.abuseipdb.com/api/v2/check?{query}",
            headers={"Key": api_key, "Accept": "application/json"},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=2.5) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        data = payload.get("data") or {}
        score = int(data.get("abuseConfidenceScore") or 0)
        if score >= 70:
            label = "malicious"
            adj = 0.20
        elif score >= 30:
            label = "suspicious"
            adj = 0.10
        else:
            label = "unknown"
            adj = 0.0
        result = {
            "ip": ip_str,
            "reputation_label": label,
            "reputation_provider": f"AbuseIPDB ({score}%)",
            "abuse_score": score,
            "confidence_adjustment": adj,
        }
        with _cache_lock:
            _ext_cache[ip_str] = (now, result)
        return dict(result)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError, KeyError):
        return None


def lookup_ip_reputation(raw_ip: str, *, allow_external: bool = True) -> dict[str, Any]:
    """Return reputation label, provider, and confidence adjustment for an IP address."""
    ip_obj = ipaddress.ip_address(str(raw_ip).strip())
    ip_str = str(ip_obj)

    if ip_str in _DNS_PROVIDERS:
        return {
            "ip": ip_str,
            "reputation_label": "dns",
            "reputation_provider": _DNS_PROVIDERS[ip_str],
            "abuse_score": 0,
            "confidence_adjustment": -0.25,
        }

    for net, provider in _TRUSTED_CDN_CIDRS:
        if ip_obj in net:
            return {
                "ip": ip_str,
                "reputation_label": "trusted_cdn",
                "reputation_provider": provider,
                "abuse_score": 0,
                "confidence_adjustment": -0.20,
            }

    is_lan = (
        ip_obj.is_loopback
        or ip_obj.is_link_local
        or (isinstance(ip_obj, ipaddress.IPv4Address) and any(ip_obj in net for net in _LAN_CIDRS))
    )
    if is_lan:
        return {
            "ip": ip_str,
            "reputation_label": "internal",
            "reputation_provider": "Private / Local Network",
            "abuse_score": 0,
            "confidence_adjustment": 0.0,
        }

    if allow_external:
        ext = _lookup_external_abuseipdb(ip_str)
        if ext is not None:
            return ext

    return {
        "ip": ip_str,
        "reputation_label": "unknown",
        "reputation_provider": "Unclassified Public IP",
        "abuse_score": 0,
        "confidence_adjustment": 0.0,
    }
