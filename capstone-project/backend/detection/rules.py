"""Stateful sliding-window signature and behavioral rule engine."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
import math
import re
from typing import Any

from backend.capture.flow_extractor import PacketEvent

_SQLI_PATTERN = re.compile(
    r"(\bunion\s+select\b|'\s*or\s*'1'\s*=\s*'1|\bdrop\s+table\b|\bsleep\s*\(|--\s*$)",
    re.IGNORECASE,
)
_HTTP_AUTH_FAIL_PATTERN = re.compile(
    r"(401\s+Unauthorized|403\s+Forbidden|invalid\s+credentials|failed\s+login)",
    re.IGNORECASE,
)
def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits/char) for a DNS label."""
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = float(len(text))
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


AUTH_PORTS: frozenset[int] = frozenset({21, 22, 23, 445, 3389, 5900})


@dataclass
class RuleHit:
    """Structured result returned when a stateful detection rule fires."""

    rule_triggered: str
    severity: str
    attack_family: str
    summary: str
    evidence: dict[str, Any] = field(default_factory=dict)


class StatefulRuleEngine:
    """Detects Port Scans, SYN Floods, Brute Force, and ICMP Sweeps using sliding windows."""

    def __init__(
        self,
        port_scan_threshold: int = 15,
        port_scan_window: float = 10.0,
        syn_flood_threshold: int = 50,
        syn_flood_window: float = 5.0,
        icmp_sweep_threshold: int = 12,
        icmp_sweep_window: float = 10.0,
        brute_force_threshold: int = 8,
        brute_force_window: float = 15.0,
        max_deque_len: int = 1000,
        max_tracked_keys: int = 2048,
    ) -> None:
        self.port_scan_threshold = port_scan_threshold
        self.port_scan_window = port_scan_window
        self.syn_flood_threshold = syn_flood_threshold
        self.syn_flood_window = syn_flood_window
        self.icmp_sweep_threshold = icmp_sweep_threshold
        self.icmp_sweep_window = icmp_sweep_window
        self.brute_force_threshold = brute_force_threshold
        self.brute_force_window = brute_force_window
        self.max_deque_len = max_deque_len
        self.max_tracked_keys = max_tracked_keys

        # src_ip -> deque[(timestamp, dst_port)]
        self._port_history: dict[str, deque[tuple[float, int]]] = defaultdict(
            lambda: deque(maxlen=self.max_deque_len)
        )
        # src_ip -> deque[(timestamp, dst_ip, dst_port)]
        self._syn_by_src: dict[str, deque[tuple[float, str, int]]] = defaultdict(
            lambda: deque(maxlen=self.max_deque_len)
        )
        # (dst_ip, dst_port) -> deque[(timestamp, src_ip)]
        self._syn_by_target: dict[tuple[str, int], deque[tuple[float, str]]] = defaultdict(
            lambda: deque(maxlen=self.max_deque_len)
        )
        # src_ip -> deque[(timestamp, dst_ip)]
        self._icmp_history: dict[str, deque[tuple[float, str]]] = defaultdict(
            lambda: deque(maxlen=self.max_deque_len)
        )
        # (src_ip, dst_ip, dst_port) -> deque[(timestamp,)]
        self._brute_history: dict[tuple[str, str, int], deque[tuple[float]]] = defaultdict(
            lambda: deque(maxlen=self.max_deque_len)
        )
        # (src_ip, dst_ip, dst_port) -> deque[(timestamp,)]
        self._beacon_history: dict[tuple[str, str, int], deque[tuple[float]]] = defaultdict(
            lambda: deque(maxlen=64)
        )
        self.beacon_window: float = 60.0
        self.beacon_min_packets: int = 6
        self.beacon_max_cv: float = 0.12
        # (src_ip, base_domain) -> deque[(timestamp, qname)]
        self._dns_history: dict[tuple[str, str], deque[tuple[float, str]]] = defaultdict(
            lambda: deque(maxlen=64)
        )
        self.dns_window: float = 30.0
        self.dns_unique_threshold: int = 12
        self.dns_entropy_threshold: float = 3.8
        self.dns_min_label_len: int = 18
        self.hit_counts: dict[str, int] = {
            "SQLI_SIGNATURE": 0,
            "SYN_FLOOD": 0,
            "BRUTE_FORCE": 0,
            "PORT_SCAN": 0,
            "ICMP_SWEEP": 0,
            "C2_BEACONING": 0,
            "DNS_DGA_TUNNEL": 0,
        }

    def get_rule_specs(self) -> list[dict[str, Any]]:
        """Return live rule metadata, active thresholds, and cumulative hit counts."""
        return [
            {
                "rule": "SYN_FLOOD",
                "severity": "CRITICAL",
                "family": "DoS",
                "window_sec": self.syn_flood_window,
                "threshold": self.syn_flood_threshold,
                "threshold_key": "syn_flood_threshold",
                "description": (
                    f"> {self.syn_flood_threshold} unacked SYNs (S0/SH) per src or target "
                    f"in {self.syn_flood_window:.0f}s; decremented by matching ACK/SF"
                ),
                "hits": int(self.hit_counts.get("SYN_FLOOD", 0)),
            },
            {
                "rule": "SQLI_SIGNATURE",
                "severity": "CRITICAL",
                "family": "R2L",
                "window_sec": 0.0,
                "threshold": None,
                "threshold_key": None,
                "description": "Payload regex match for UNION SELECT, OR '1'='1, DROP TABLE, SLEEP(), or --",
                "hits": int(self.hit_counts.get("SQLI_SIGNATURE", 0)),
            },
            {
                "rule": "BRUTE_FORCE",
                "severity": "HIGH",
                "family": "R2L",
                "window_sec": self.brute_force_window,
                "threshold": self.brute_force_threshold,
                "threshold_key": "brute_force_threshold",
                "description": (
                    f"> {self.brute_force_threshold} auth-port retries/HTTP 401/403 in "
                    f"{self.brute_force_window:.0f}s (or >= 5 failed logins)"
                ),
                "hits": int(self.hit_counts.get("BRUTE_FORCE", 0)),
            },
            {
                "rule": "PORT_SCAN",
                "severity": "HIGH",
                "family": "Probe",
                "window_sec": self.port_scan_window,
                "threshold": self.port_scan_threshold,
                "threshold_key": "port_scan_threshold",
                "description": (
                    f"> {self.port_scan_threshold} distinct destination ports contacted "
                    f"from one src IP in {self.port_scan_window:.0f}s"
                ),
                "hits": int(self.hit_counts.get("PORT_SCAN", 0)),
            },
            {
                "rule": "ICMP_SWEEP",
                "severity": "MEDIUM",
                "family": "Probe",
                "window_sec": self.icmp_sweep_window,
                "threshold": self.icmp_sweep_threshold,
                "threshold_key": "icmp_sweep_threshold",
                "description": (
                    f"> {self.icmp_sweep_threshold} distinct destination IPs probed via ICMP "
                    f"from one src IP in {self.icmp_sweep_window:.0f}s"
                ),
                "hits": int(self.hit_counts.get("ICMP_SWEEP", 0)),
            },
            {
                "rule": "C2_BEACONING",
                "severity": "HIGH",
                "family": "R2L",
                "window_sec": self.beacon_window,
                "threshold": self.beacon_min_packets,
                "threshold_key": None,
                "description": (
                    f">= {self.beacon_min_packets} periodic outbound flows (low jitter CV <= {self.beacon_max_cv:.2f}) "
                    f"within {self.beacon_window:.0f}s (encrypted C2 / TLS metadata)"
                ),
                "hits": int(self.hit_counts.get("C2_BEACONING", 0)),
            },
            {
                "rule": "DNS_DGA_TUNNEL",
                "severity": "HIGH",
                "family": "R2L",
                "window_sec": self.dns_window,
                "threshold": self.dns_unique_threshold,
                "threshold_key": None,
                "description": (
                    f"High-entropy DNS label (>= {self.dns_entropy_threshold:.1f} bits, len >= {self.dns_min_label_len}), "
                    f"oversized label (>= 50), or >= {self.dns_unique_threshold} unique subdomains in {self.dns_window:.0f}s"
                ),
                "hits": int(self.hit_counts.get("DNS_DGA_TUNNEL", 0)),
            },
        ]

    def update_thresholds(
        self,
        *,
        port_scan_threshold: int | None = None,
        syn_flood_threshold: int | None = None,
        icmp_sweep_threshold: int | None = None,
        brute_force_threshold: int | None = None,
    ) -> dict[str, int]:
        """Update sliding-window trigger thresholds at runtime."""
        if port_scan_threshold is not None:
            self.port_scan_threshold = int(port_scan_threshold)
        if syn_flood_threshold is not None:
            self.syn_flood_threshold = int(syn_flood_threshold)
        if icmp_sweep_threshold is not None:
            self.icmp_sweep_threshold = int(icmp_sweep_threshold)
        if brute_force_threshold is not None:
            self.brute_force_threshold = int(brute_force_threshold)
        return {
            "port_scan_threshold": self.port_scan_threshold,
            "syn_flood_threshold": self.syn_flood_threshold,
            "icmp_sweep_threshold": self.icmp_sweep_threshold,
            "brute_force_threshold": self.brute_force_threshold,
        }

    @staticmethod
    def _prune_before(dq: deque[Any], cutoff: float) -> None:
        while dq and dq[0][0] < cutoff:
            dq.popleft()

    def _evict_if_oversized(self, mapping: dict[Any, deque[Any]], cutoff: float) -> None:
        if len(mapping) <= self.max_tracked_keys:
            return
        stale = [k for k, dq in mapping.items() if not dq or dq[-1][0] < cutoff]
        for k in stale:
            del mapping[k]

    @staticmethod
    def _is_syn_only(flags: str) -> bool:
        upper = (flags or "").strip().upper()
        if upper in ("S0", "SH"):
            return True
        if upper in ("SF", "REJ", "RSTO", "OTH"):
            return False
        return "S" in upper and "A" not in upper

    @staticmethod
    def _is_ack(flags: str) -> bool:
        upper = (flags or "").strip().upper()
        if upper == "SF":
            return True
        return "A" in upper

    def _consume_matching_syn(self, event: PacketEvent) -> None:
        # Remove at most one matching pending SYN from reverse or forward tuple
        candidates = (
            (event.src_ip, event.dst_ip, event.dst_port),
            (event.dst_ip, event.src_ip, event.src_port),
        )
        for s_ip, d_ip, d_port in candidates:
            src_dq = self._syn_by_src.get(s_ip)
            if src_dq:
                for idx, (_, cand_dst, cand_port) in enumerate(src_dq):
                    if cand_dst == d_ip and cand_port == d_port:
                        del src_dq[idx]
                        break
            tgt_dq = self._syn_by_target.get((d_ip, d_port))
            if tgt_dq:
                for idx, (_, cand_src) in enumerate(tgt_dq):
                    if cand_src == s_ip:
                        del tgt_dq[idx]
                        break

    def evaluate(self, event: PacketEvent) -> RuleHit | None:
        """Evaluate one PacketEvent against stateful rules and track hit counts."""
        hit = self._evaluate_raw(event)
        if hit is not None:
            self.hit_counts[hit.rule_triggered] = self.hit_counts.get(hit.rule_triggered, 0) + 1
        return hit

    def _evaluate_raw(self, event: PacketEvent) -> RuleHit | None:
        """Evaluate one PacketEvent against stateful rules and return highest-priority hit."""
        ts = float(event.timestamp)
        proto = event.protocol.lower()

        preview = str(event.payload_hints.get("payload_preview", "") or "")
        if preview:
            match = _SQLI_PATTERN.search(preview)
            if match:
                return RuleHit(
                    rule_triggered="SQLI_SIGNATURE",
                    severity="CRITICAL",
                    attack_family="R2L",
                    summary=(
                        f"SQL injection signature matched from {event.src_ip} -> "
                        f"{event.dst_ip}:{event.dst_port} ({match.group(0)})"
                    ),
                    evidence={"matched_token": match.group(0)},
                )

        if proto == "tcp":
            syn_cutoff = ts - self.syn_flood_window
            if self._is_ack(event.flags):
                self._consume_matching_syn(event)
            elif self._is_syn_only(event.flags):
                src_syns = self._syn_by_src[event.src_ip]
                src_syns.append((ts, event.dst_ip, event.dst_port))
                self._prune_before(src_syns, syn_cutoff)

                tgt_key = (event.dst_ip, event.dst_port)
                tgt_syns = self._syn_by_target[tgt_key]
                tgt_syns.append((ts, event.src_ip))
                self._prune_before(tgt_syns, syn_cutoff)

                self._evict_if_oversized(self._syn_by_src, syn_cutoff)
                self._evict_if_oversized(self._syn_by_target, syn_cutoff)

                if (
                    len(src_syns) > self.syn_flood_threshold
                    or len(tgt_syns) > self.syn_flood_threshold
                ):
                    syn_count = max(len(src_syns), len(tgt_syns))
                    return RuleHit(
                        rule_triggered="SYN_FLOOD",
                        severity="CRITICAL",
                        attack_family="DoS",
                        summary=(
                            f"SYN flood detected: {syn_count} unacknowledged SYNs "
                            f"targeting {event.dst_ip}:{event.dst_port} within "
                            f"{self.syn_flood_window:.0f}s (src {event.src_ip})"
                        ),
                        evidence={
                            "unacked_syns": syn_count,
                            "window_seconds": self.syn_flood_window,
                            "target": f"{event.dst_ip}:{event.dst_port}",
                        },
                    )

        if proto in ("tcp", "udp") and event.dst_port > 0:
            failed_logins = int(event.payload_hints.get("num_failed_logins", 0) or 0)
            upper_flags = (event.flags or "").strip().upper()
            is_auth_port = event.dst_port in AUTH_PORTS
            is_auth_retry_flag = (
                self._is_syn_only(event.flags)
                or "R" in upper_flags
                or upper_flags in ("REJ", "RSTO", "SF")
            )
            is_http_auth_fail = bool(preview and _HTTP_AUTH_FAIL_PATTERN.search(preview))

            if failed_logins >= 5:
                return RuleHit(
                    rule_triggered="BRUTE_FORCE",
                    severity="HIGH",
                    attack_family="R2L",
                    summary=(
                        f"Brute-force login attempts detected from {event.src_ip} -> "
                        f"{event.dst_ip}:{event.dst_port} ({failed_logins} failed logins)"
                    ),
                    evidence={
                        "failed_logins": failed_logins,
                        "target": f"{event.dst_ip}:{event.dst_port}",
                    },
                )

            if (is_auth_port and (is_auth_retry_flag or failed_logins > 0)) or is_http_auth_fail:
                brute_cutoff = ts - self.brute_force_window
                brute_key = (event.src_ip, event.dst_ip, event.dst_port)
                brute_dq = self._brute_history[brute_key]
                brute_dq.append((ts,))
                self._prune_before(brute_dq, brute_cutoff)
                self._evict_if_oversized(self._brute_history, brute_cutoff)

                if len(brute_dq) > self.brute_force_threshold:
                    return RuleHit(
                        rule_triggered="BRUTE_FORCE",
                        severity="HIGH",
                        attack_family="R2L",
                        summary=(
                            f"Brute-force attempt burst from {event.src_ip} -> "
                            f"{event.dst_ip}:{event.dst_port} ({len(brute_dq)} attempts "
                            f"in {self.brute_force_window:.0f}s)"
                        ),
                        evidence={
                            "attempts": len(brute_dq),
                            "window_seconds": self.brute_force_window,
                            "target": f"{event.dst_ip}:{event.dst_port}",
                        },
                    )

            scan_cutoff = ts - self.port_scan_window
            port_dq = self._port_history[event.src_ip]
            port_dq.append((ts, event.dst_port))
            self._prune_before(port_dq, scan_cutoff)
            self._evict_if_oversized(self._port_history, scan_cutoff)

            distinct_ports = {p for _, p in port_dq}
            if len(distinct_ports) > self.port_scan_threshold:
                return RuleHit(
                    rule_triggered="PORT_SCAN",
                    severity="HIGH",
                    attack_family="Probe",
                    summary=(
                        f"Port scan detected from {event.src_ip}: "
                        f"{len(distinct_ports)} distinct ports probed in "
                        f"{self.port_scan_window:.0f}s toward {event.dst_ip}"
                    ),
                    evidence={
                        "distinct_ports": len(distinct_ports),
                        "window_seconds": self.port_scan_window,
                    },
                )

        if proto == "icmp":
            icmp_cutoff = ts - self.icmp_sweep_window
            icmp_dq = self._icmp_history[event.src_ip]
            icmp_dq.append((ts, event.dst_ip))
            self._prune_before(icmp_dq, icmp_cutoff)
            self._evict_if_oversized(self._icmp_history, icmp_cutoff)

            distinct_hosts = {host for _, host in icmp_dq}
            if len(distinct_hosts) > self.icmp_sweep_threshold:
                return RuleHit(
                    rule_triggered="ICMP_SWEEP",
                    severity="MEDIUM",
                    attack_family="Probe",
                    summary=(
                        f"ICMP host sweep detected from {event.src_ip}: "
                        f"{len(distinct_hosts)} distinct targets probed in "
                        f"{self.icmp_sweep_window:.0f}s"
                    ),
                    evidence={
                        "distinct_hosts": len(distinct_hosts),
                        "window_seconds": self.icmp_sweep_window,
                    },
                )

        # DNS DGA / tunneling detection on UDP/TCP port 53 queries
        dns_qname = str(event.payload_hints.get("dns_qname") or "").strip().lower().rstrip(".")
        if dns_qname and not dns_qname.endswith((".arpa", ".local", "localhost")) and "_dns-sd" not in dns_qname:
            parts = [p for p in dns_qname.split(".") if p]
            if len(parts) >= 2:
                left = parts[0]
                base_domain = ".".join(parts[-2:])
                ent = shannon_entropy(left)
                dns_cutoff = ts - self.dns_window
                d_key = (event.src_ip, base_domain)
                d_dq = self._dns_history[d_key]
                d_dq.append((ts, dns_qname))
                self._prune_before(d_dq, dns_cutoff)
                self._evict_if_oversized(self._dns_history, dns_cutoff)
                unique_subs = {q for _, q in d_dq}

                is_high_ent = len(left) >= self.dns_min_label_len and ent >= self.dns_entropy_threshold
                is_oversized = len(left) >= 50
                is_burst = len(unique_subs) >= self.dns_unique_threshold
                if is_high_ent or is_oversized or is_burst:
                    return RuleHit(
                        rule_triggered="DNS_DGA_TUNNEL",
                        severity="HIGH",
                        attack_family="R2L",
                        summary=(
                            f"Suspicious DNS DGA/tunnel query from {event.src_ip}: "
                            f"{dns_qname[:80]} (entropy={ent:.2f}, unique={len(unique_subs)})"
                        ),
                        evidence={
                            "dns_qname": dns_qname[:128],
                            "entropy": round(ent, 3),
                            "label_length": len(left),
                            "unique_subdomains": len(unique_subs),
                            "base_domain": base_domain,
                        },
                    )

        # Encrypted C2 Beaconing detection (low inter-arrival jitter on outbound TCP/UDP)
        if proto in ("tcp", "udp") and event.dst_port not in (53, 67, 68, 123, 137, 138, 1900, 5353):
            if not (event.dst_ip.startswith(("224.", "239.")) or event.dst_ip.endswith(".255")):
                b_cutoff = ts - self.beacon_window
                b_key = (event.src_ip, event.dst_ip, event.dst_port)
                b_dq = self._beacon_history[b_key]
                b_dq.append((ts,))
                self._prune_before(b_dq, b_cutoff)
                self._evict_if_oversized(self._beacon_history, b_cutoff)
                if len(b_dq) >= self.beacon_min_packets:
                    times = [t[0] for t in b_dq]
                    deltas = [times[i] - times[i - 1] for i in range(1, len(times))]
                    mean_dt = sum(deltas) / len(deltas)
                    if mean_dt >= 1.0:
                        var = sum((d - mean_dt) ** 2 for d in deltas) / len(deltas)
                        std_dt = math.sqrt(var)
                        cv = std_dt / mean_dt if mean_dt > 0 else 1.0
                        if cv <= self.beacon_max_cv:
                            evidence: dict[str, Any] = {
                                "interval_mean_sec": round(mean_dt, 3),
                                "jitter_cv": round(cv, 4),
                                "samples": len(b_dq),
                            }
                            if event.payload_hints.get("tls_sni"):
                                evidence["tls_sni"] = str(event.payload_hints["tls_sni"])
                            if event.payload_hints.get("ja3_hash"):
                                evidence["ja3_hash"] = str(event.payload_hints["ja3_hash"])
                            sni_note = (
                                f" (SNI {evidence['tls_sni']})"
                                if evidence.get("tls_sni")
                                else ""
                            )
                            return RuleHit(
                                rule_triggered="C2_BEACONING",
                                severity="HIGH",
                                attack_family="R2L",
                                summary=(
                                    f"Periodic C2 beaconing suspected from {event.src_ip} -> "
                                    f"{event.dst_ip}:{event.dst_port}{sni_note} "
                                    f"(mean={mean_dt:.2f}s, jitter_cv={cv:.3f})"
                                ),
                                evidence=evidence,
                            )

        return None
