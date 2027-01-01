"""Bounded in-memory per-IP raw packet ring buffer for Wireshark .pcap evidence export."""

from __future__ import annotations

from collections import OrderedDict, deque
import struct
import threading
import time


def _build_pcap_bytes(entries: list[tuple[float, bytes]]) -> bytes:
    """Serialize (timestamp, raw_packet_bytes) tuples into a standard LINKTYPE_RAW libpcap stream."""
    # LINKTYPE_RAW (101) allows IPv4/IPv6 packets directly without fabricating Ethernet headers.
    header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101)
    chunks = [header]
    for ts, raw in entries:
        if not raw:
            continue
        sec = max(0, int(ts))
        usec = max(0, min(999_999, int((ts - sec) * 1_000_000)))
        pkt_bytes = bytes(raw)[:65535]
        chunks.append(struct.pack("<IIII", sec, usec, len(pkt_bytes), len(pkt_bytes)))
        chunks.append(pkt_bytes)
    return b"".join(chunks)


class EvidenceRingBuffer:
    """Thread-safe, memory-capped raw packet buffer keyed by IP address."""

    def __init__(
        self,
        max_packets_per_ip: int = 50,
        max_ips: int = 128,
        ttl_seconds: float = 900.0,
    ) -> None:
        self.max_packets_per_ip = max(1, int(max_packets_per_ip))
        self.max_ips = max(1, int(max_ips))
        self.ttl_seconds = max(30.0, float(ttl_seconds))
        self._lock = threading.Lock()
        self._buffers: OrderedDict[str, deque[tuple[float, bytes]]] = OrderedDict()

    def _evict_expired(self, now: float) -> None:
        cutoff = now - self.ttl_seconds
        empty_keys: list[str] = []
        for ip_key, dq in self._buffers.items():
            while dq and dq[0][0] < cutoff:
                dq.popleft()
            if not dq:
                empty_keys.append(ip_key)
        for k in empty_keys:
            self._buffers.pop(k, None)

    def _append_for_ip(self, ip_key: str, ts: float, raw: bytes) -> None:
        dq = self._buffers.get(ip_key)
        if dq is None:
            while len(self._buffers) >= self.max_ips:
                self._buffers.popitem(last=False)
            dq = deque(maxlen=self.max_packets_per_ip)
            self._buffers[ip_key] = dq
        else:
            self._buffers.move_to_end(ip_key)
        dq.append((ts, raw))

    def record_packet(
        self,
        src_ip: str,
        dst_ip: str,
        raw_packet_bytes: bytes,
        timestamp: float | None = None,
    ) -> None:
        """Store raw IP packet bytes against src_ip (and dst_ip when distinct)."""
        if not raw_packet_bytes or not src_ip:
            return
        ts = float(timestamp if timestamp is not None else time.time())
        raw = bytes(raw_packet_bytes)[:4096]
        with self._lock:
            self._evict_expired(ts)
            self._append_for_ip(str(src_ip).strip(), ts, raw)
            dst_clean = str(dst_ip or "").strip()
            if dst_clean and dst_clean != str(src_ip).strip():
                self._append_for_ip(dst_clean, ts, raw)

    def count_for_ip(self, ip_addr: str) -> int:
        with self._lock:
            self._evict_expired(time.time())
            dq = self._buffers.get(str(ip_addr).strip())
            return len(dq) if dq else 0

    def export_pcap_bytes(self, ip_addr: str, max_packets: int = 50) -> bytes | None:
        """Return standard .pcap bytes for an IP address, or None if no buffered packets exist."""
        with self._lock:
            self._evict_expired(time.time())
            dq = self._buffers.get(str(ip_addr).strip())
            if not dq:
                return None
            cap = max(1, min(self.max_packets_per_ip, int(max_packets)))
            entries = list(dq)[-cap:]
        return _build_pcap_bytes(entries)

    def clear(self) -> None:
        with self._lock:
            self._buffers.clear()


evidence_buffer = EvidenceRingBuffer()
