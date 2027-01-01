"""Live Scapy AsyncSniffer wrapper with graceful fallback to simulator mode."""

from __future__ import annotations

import hashlib
import io
import os
import queue
import struct
import time
from typing import Any, Callable

from backend.api.validation import ValidationError, validate_interface_name
from backend.capture.evidence_buffer import evidence_buffer
from backend.capture.flow_extractor import PacketEvent, infer_service


def extract_tls_client_hello_metadata(raw_payload: bytes) -> dict[str, str]:
    """Safely parse TLS ClientHello SNI and JA3-like hash without decryption."""
    try:
        data = bytes(raw_payload)
        if len(data) < 43:
            return {}
        # TLS Record Header: ContentType=22 (Handshake), Version=0x03xx, Length
        if data[0] != 0x16 or data[1] != 0x03:
            return {}
        rec_len = struct.unpack_from("!H", data, 3)[0]
        end = min(len(data), 5 + rec_len)
        pos = 5
        if pos + 4 > end or data[pos] != 0x01:  # HandshakeType=1 (ClientHello)
            return {}
        hs_len = int.from_bytes(data[pos + 1 : pos + 4], "big")
        pos += 4
        hs_end = min(end, pos + hs_len)
        if pos + 34 > hs_end:
            return {}
        tls_ver = struct.unpack_from("!H", data, pos)[0]
        pos += 34  # version (2) + random (32)
        if pos + 1 > hs_end:
            return {}
        sid_len = data[pos]
        pos += 1 + sid_len
        if pos + 2 > hs_end:
            return {}
        cs_len = struct.unpack_from("!H", data, pos)[0]
        pos += 2
        if cs_len % 2 != 0 or pos + cs_len > hs_end:
            return {}
        ciphers = [
            str(struct.unpack_from("!H", data, pos + i)[0])
            for i in range(0, cs_len, 2)
        ]
        pos += cs_len
        if pos + 1 > hs_end:
            return {}
        comp_len = data[pos]
        pos += 1 + comp_len
        extensions: list[str] = []
        sni_host = ""
        if pos + 2 <= hs_end:
            ext_total = struct.unpack_from("!H", data, pos)[0]
            pos += 2
            ext_end = min(hs_end, pos + ext_total)
            while pos + 4 <= ext_end:
                ext_type, ext_len = struct.unpack_from("!HH", data, pos)
                pos += 4
                if pos + ext_len > ext_end:
                    break
                extensions.append(str(ext_type))
                if ext_type == 0 and ext_len >= 5:
                    sni_list_len = struct.unpack_from("!H", data, pos)[0]
                    sni_pos = pos + 2
                    sni_limit = min(pos + ext_len, sni_pos + sni_list_len)
                    while sni_pos + 3 <= sni_limit:
                        name_type = data[sni_pos]
                        name_len = struct.unpack_from("!H", data, sni_pos + 1)[0]
                        sni_pos += 3
                        if sni_pos + name_len > sni_limit:
                            break
                        if name_type == 0 and name_len > 0:
                            cand = data[sni_pos : sni_pos + name_len].decode("ascii", errors="ignore").strip()
                            if cand:
                                sni_host = cand[:128]
                                break
                        sni_pos += name_len
                pos += ext_len

        ja3_raw = f"{tls_ver},{'-'.join(ciphers)},{'-'.join(extensions)},,"
        ja3_hash = hashlib.md5(ja3_raw.encode("ascii", errors="ignore")).hexdigest()
        meta: dict[str, str] = {"ja3_hash": ja3_hash}
        if sni_host:
            meta["tls_sni"] = sni_host
        return meta
    except Exception:
        return {}


def scapy_packet_to_event(packet: Any) -> PacketEvent | None:
    """Convert a Scapy IPv4/IPv6 packet into a normalized PacketEvent, or None if non-IP."""
    try:
        from scapy.layers.inet import ICMP, IP, TCP, UDP
        from scapy.layers.inet6 import IPv6
    except Exception:
        return None

    if packet.haslayer(IP):
        ip_layer = packet[IP]
        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)
    elif packet.haslayer(IPv6):
        ip_layer = packet[IPv6]
        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)
    else:
        return None
    length = int(len(packet))
    ts = float(getattr(packet, "time", time.time()))

    if packet.haslayer(TCP):
        tcp_layer = packet[TCP]
        src_port = int(tcp_layer.sport)
        dst_port = int(tcp_layer.dport)
        flags = str(tcp_layer.flags)
        proto = "tcp"
    elif packet.haslayer(UDP):
        udp_layer = packet[UDP]
        src_port = int(udp_layer.sport)
        dst_port = int(udp_layer.dport)
        flags = "SF"
        proto = "udp"
    elif packet.haslayer(ICMP):
        src_port = 0
        dst_port = 0
        flags = "SF"
        proto = "icmp"
    elif packet.haslayer(IPv6):
        # Support ICMPv6 or other IPv6 control traffic gracefully without crashing
        src_port = 0
        dst_port = 0
        flags = "SF"
        proto = "icmp"
    else:
        return None

    service = infer_service(proto, dst_port)
    payload_hints: dict[str, Any] = {}
    if proto in ("udp", "tcp") and (dst_port == 53 or src_port == 53):
        try:
            from scapy.layers.dns import DNS, DNSQR

            if packet.haslayer(DNS) and packet.haslayer(DNSQR):
                dns_qr = packet[DNSQR]
                raw_q = getattr(dns_qr, "qname", b"")
                qname = (
                    raw_q.decode("ascii", errors="ignore")
                    if isinstance(raw_q, (bytes, bytearray))
                    else str(raw_q)
                )
                qname = qname.strip().lower().rstrip(".")[:253]
                if qname:
                    payload_hints["dns_qname"] = qname
                    payload_hints["dns_qtype"] = str(getattr(dns_qr, "qtype", "A"))
        except Exception:
            pass
    if proto == "tcp" and dst_port == 443:
        try:
            from scapy.packet import Raw

            if packet.haslayer(Raw):
                tls_meta = extract_tls_client_hello_metadata(bytes(packet[Raw].load))
                if tls_meta:
                    payload_hints.update(tls_meta)
        except Exception:
            pass
    return PacketEvent(
        timestamp=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=proto,
        service=service,
        flags=flags,
        length=length,
        payload_hints=payload_hints,
    )


def _is_skipped_virtual_adapter(name: str, desc: str) -> bool:
    """Filter out non-packet Windows WAN Miniport pseudo-adapters."""
    text = f"{name} {desc}".lower()
    return "wan miniport" in text


def _is_loopback_adapter(name: str, desc: str, net_name: str, ip_val: str | None) -> bool:
    text = f"{name} {desc} {net_name}".lower()
    return "loopback" in text or ip_val == "127.0.0.1"


def _discover_capture_targets(conf: Any, get_if_list: Any) -> tuple[list[str], list[str]]:
    """Discover all usable capture devices (Wi-Fi, Ethernet, Hotspot), falling back to Loopback."""
    non_loopback: list[tuple[str, str]] = []
    loopback_targets: list[tuple[str, str]] = []
    seen_nets: set[str] = set()

    if hasattr(conf, "ifaces") and conf.ifaces:
        for dev in conf.ifaces.values():
            raw_name = str(getattr(dev, "name", "") or "").strip()
            desc = str(getattr(dev, "description", "") or raw_name).strip()
            net_name = str(getattr(dev, "network_name", "") or raw_name).strip()
            ip_val = str(getattr(dev, "ip", "") or "").strip() or None
            if not net_name or net_name in seen_nets or _is_skipped_virtual_adapter(raw_name, desc):
                continue
            seen_nets.add(net_name)
            label = raw_name or net_name
            if _is_loopback_adapter(raw_name, desc, net_name, ip_val):
                loopback_targets.append((net_name, label))
            else:
                non_loopback.append((net_name, label))

    chosen = non_loopback if non_loopback else loopback_targets
    if not chosen:
        for raw_net in get_if_list() or []:
            net_s = str(raw_net).strip()
            if net_s and net_s not in seen_nets:
                seen_nets.add(net_s)
                chosen.append((net_s, net_s))

    return [n for n, _ in chosen], [lbl for _, lbl in chosen]


def _format_auto_interface_label(labels: list[str]) -> str:
    if not labels:
        return "auto/all"
    if len(labels) <= 3:
        return "auto/all (" + ", ".join(labels) + ")"
    return f"auto/all ({len(labels)} NICs: {', '.join(labels[:2])}, ...)"


class LiveSniffer:
    """Thread-safe Scapy AsyncSniffer with multi-NIC & automatic fallback metadata."""

    def __init__(self, max_queue_size: int = 2000) -> None:
        self._sniffers: list[Any] = []
        self._queue: queue.Queue[PacketEvent] = queue.Queue(maxsize=max_queue_size)
        self.is_running: bool = False
        self.interface: str | None = None
        self.active_interfaces: list[str] = []
        self._auto_all: bool = False
        self._active_net_ifaces: tuple[str, ...] = ()
        self.fallback_reason: str | None = None
        self._on_packet: Callable[[PacketEvent], None] | None = None

    def _handle_packet(self, pkt: Any) -> None:
        event = scapy_packet_to_event(pkt)
        if event is None:
            return
        try:
            from scapy.layers.inet import IP
            from scapy.layers.inet6 import IPv6

            raw_ip = bytes(pkt[IP]) if pkt.haslayer(IP) else bytes(pkt[IPv6]) if pkt.haslayer(IPv6) else b""
            if raw_ip:
                evidence_buffer.record_packet(event.src_ip, event.dst_ip, raw_ip, event.timestamp)
        except Exception:
            pass
        if self._on_packet is not None:
            self._on_packet(event)
            return
        try:
            self._queue.put_nowait(event)
        except queue.Full:
            try:
                self._queue.get_nowait()
                self._queue.put_nowait(event)
            except queue.Empty:
                pass

    def drain_events(self, limit: int = 500) -> list[PacketEvent]:
        """Drain buffered live PacketEvents without blocking."""
        items: list[PacketEvent] = []
        while len(items) < limit:
            try:
                items.append(self._queue.get_nowait())
            except queue.Empty:
                break
        return items

    def _launch_sniffers(self, AsyncSniffer: Any, target_nets: list[str]) -> list[Any]:
        """Start dual-stack multi-interface AsyncSniffer with safe fallback to IPv4-only."""
        for bpf in ("ip or ip6", "ip"):
            if target_nets:
                try:
                    iface_arg: Any = target_nets[0] if len(target_nets) == 1 else target_nets
                    sniffer = AsyncSniffer(
                        prn=self._handle_packet,
                        store=False,
                        filter=bpf,
                        iface=iface_arg,
                    )
                    sniffer.start()
                    time.sleep(0.15)
                    if not (hasattr(sniffer, "thread") and sniffer.thread is not None and not sniffer.running):
                        return [sniffer]
                    try:
                        sniffer.stop()
                    except Exception:
                        pass
                except Exception:
                    pass

                if len(target_nets) > 1:
                    started: list[Any] = []
                    for net in target_nets:
                        try:
                            sn = AsyncSniffer(
                                prn=self._handle_packet,
                                store=False,
                                filter=bpf,
                                iface=net,
                            )
                            sn.start()
                            time.sleep(0.05)
                            if not (hasattr(sn, "thread") and sn.thread is not None and not sn.running):
                                started.append(sn)
                            else:
                                try:
                                    sn.stop()
                                except Exception:
                                    pass
                        except Exception:
                            continue
                    if started:
                        return started

            try:
                sniffer = AsyncSniffer(prn=self._handle_packet, store=False, filter=bpf)
                sniffer.start()
                time.sleep(0.15)
                if not (hasattr(sniffer, "thread") and sniffer.thread is not None and not sniffer.running):
                    return [sniffer]
                try:
                    sniffer.stop()
                except Exception:
                    pass
            except Exception:
                if bpf == "ip":
                    raise
                continue
        raise RuntimeError("Scapy sniffer stopped immediately; capture driver unavailable.")

    def start(
        self,
        interface: str | None = None,
        on_packet: Callable[[PacketEvent], None] | None = None,
    ) -> tuple[bool, str | None]:
        """Attempt to start Scapy AsyncSniffer across selected or all active NICs."""
        self.stop()
        clean_iface = validate_interface_name(interface)
        self._on_packet = on_packet
        self.fallback_reason = None
        is_auto_all = clean_iface is None or clean_iface.lower() in ("all", "auto", "auto/all")
        self._auto_all = is_auto_all
        self.interface = "auto/all" if is_auto_all else clean_iface
        self.active_interfaces = []
        self._active_net_ifaces = ()

        try:
            import scapy.layers.inet  # noqa: F401
            import scapy.layers.l2  # noqa: F401
            from scapy.config import conf  # type: ignore
            from scapy.interfaces import get_if_list  # type: ignore
            from scapy.sendrecv import AsyncSniffer  # type: ignore

            if os.name == "nt" and not getattr(conf, "use_pcap", False):
                raise RuntimeError(
                    "No Npcap/WinPcap driver detected. Install Npcap (WinPcap API-compatible mode) for live Wi-Fi/NIC capture."
                )

            target_nets: list[str] = []
            target_labels: list[str] = []

            if not is_auto_all and clean_iface:
                available_raw = set(get_if_list() or [])
                matched_iface: str | None = clean_iface if clean_iface in available_raw else None
                if matched_iface is None and hasattr(conf, "ifaces"):
                    for dev in conf.ifaces.values():
                        dev_name = str(getattr(dev, "name", "") or "").strip()
                        dev_net = str(getattr(dev, "network_name", "") or "").strip()
                        if clean_iface == dev_name or clean_iface == dev_net:
                            matched_iface = dev_net or dev_name
                            break
                if matched_iface is None and available_raw:
                    raise ValidationError(f"Unknown network interface: {clean_iface}")
                resolved_net = matched_iface or clean_iface
                target_nets = [resolved_net]
                target_labels = [clean_iface]
            else:
                target_nets, target_labels = _discover_capture_targets(conf, get_if_list)

            started_sniffers = self._launch_sniffers(AsyncSniffer, target_nets)
            self._sniffers = started_sniffers
            self._active_net_ifaces = tuple(target_nets)
            self.active_interfaces = list(target_labels)
            if is_auto_all:
                self.interface = _format_auto_interface_label(target_labels)
            self.is_running = True
            return True, None
        except ValidationError:
            raise
        except Exception as exc:
            self._sniffers = []
            self._active_net_ifaces = ()
            self.active_interfaces = []
            self.is_running = False
            self.fallback_reason = (
                f"Live packet capture unavailable ({type(exc).__name__}: {exc}). "
                "Verify Npcap/WinPcap or administrator/CAP_NET_RAW privileges."
            )
            return False, self.fallback_reason

    def reconcile_auto_interfaces(self) -> bool:
        """Reload multi-NIC capture if adapters were plugged, enabled, or toggled (e.g. Hotspot/Wi-Fi)."""
        if not self.is_running or not self._auto_all:
            return False
        try:
            from scapy.config import conf  # type: ignore
            from scapy.interfaces import get_if_list  # type: ignore

            latest_nets, _ = _discover_capture_targets(conf, get_if_list)
            if tuple(latest_nets) != self._active_net_ifaces and latest_nets:
                started, _ = self.start(interface="all", on_packet=self._on_packet)
                return started
        except Exception:
            pass
        return False

    def stop(self) -> None:
        """Stop all active Scapy AsyncSniffer instances if running."""
        for sniffer in self._sniffers:
            try:
                sniffer.stop()
            except Exception:
                pass
        self._sniffers = []
        self._active_net_ifaces = ()
        self.is_running = False


def list_capture_interfaces() -> list[dict[str, str | None]]:
    """Return local Scapy/Npcap interfaces safe for display and capture selection."""
    try:
        from scapy.config import conf  # type: ignore
        from scapy.interfaces import get_if_list  # type: ignore
    except Exception:
        return []

    results: list[dict[str, str | None]] = [
        {
            "name": "all",
            "description": "All Active Interfaces (Wi-Fi + Ethernet + Hotspot)",
            "ip": None,
        }
    ]
    seen: set[str] = {"all"}
    try:
        if hasattr(conf, "ifaces") and conf.ifaces:
            for dev in conf.ifaces.values():
                raw_name = str(getattr(dev, "name", "") or "").strip()
                desc = str(getattr(dev, "description", "") or raw_name).strip()
                if _is_skipped_virtual_adapter(raw_name, desc):
                    continue
                ip_val = str(getattr(dev, "ip", "") or "").strip() or None
                try:
                    valid_name = validate_interface_name(raw_name)
                except ValidationError:
                    continue
                if not valid_name or valid_name in seen:
                    continue
                seen.add(valid_name)
                results.append(
                    {
                        "name": valid_name,
                        "description": desc[:96] if desc else valid_name,
                        "ip": ip_val,
                    }
                )
        if len(results) == 1:
            for raw_name in get_if_list() or []:
                try:
                    valid_name = validate_interface_name(str(raw_name))
                except ValidationError:
                    continue
                if valid_name and valid_name not in seen:
                    seen.add(valid_name)
                    results.append(
                        {"name": valid_name, "description": valid_name, "ip": None}
                    )
    except Exception:
        return results[:1]

    head = results[:1]
    tail = sorted(
        results[1:],
        key=lambda item: (0 if item.get("ip") else 1, str(item.get("name") or "")),
    )
    return head + tail


def replay_pcap_bytes(raw_bytes: bytes, max_packets: int = 5000) -> list[PacketEvent]:
    """Parse raw .pcap or .pcapng bytes into normalized PacketEvents via Scapy."""
    from scapy.layers.inet import IP
    from scapy.layers.inet6 import IPv6
    from scapy.utils import rdpcap  # type: ignore

    packets = rdpcap(io.BytesIO(raw_bytes), count=max_packets)
    events: list[PacketEvent] = []
    for pkt in packets:
        ev = scapy_packet_to_event(pkt)
        if ev is not None:
            try:
                raw_ip = bytes(pkt[IP]) if pkt.haslayer(IP) else bytes(pkt[IPv6]) if pkt.haslayer(IPv6) else b""
                if raw_ip:
                    evidence_buffer.record_packet(ev.src_ip, ev.dst_ip, raw_ip, ev.timestamp)
            except Exception:
                pass
            events.append(ev)
    return events


def get_capture_environment_hint() -> dict[str, Any]:
    """Detect OS capture driver (Npcap / libpcap) readiness and return a plain-English fix hint."""
    import ctypes.util
    import platform

    sys_name = platform.system()
    if sys_name == "Windows":
        npcap_dll = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "Npcap", "wpcap.dll")
        winpcap_dll = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "wpcap.dll")
        driver_found = os.path.isfile(npcap_dll) or os.path.isfile(winpcap_dll)
        return {
            "os_name": sys_name,
            "capture_driver": "npcap" if driver_found else "missing",
            "capture_ready": bool(driver_found),
            "capture_hint": (
                "Install Npcap in WinPcap API-compatible Mode & run as Administrator"
                if not driver_found
                else "Npcap detected. Run PowerShell as Administrator for live packet capture."
            ),
        }

    libpcap_path = ctypes.util.find_library("pcap")
    has_cap = False
    try:
        has_cap = (os.geteuid() == 0)  # type: ignore[attr-defined]
    except AttributeError:
        has_cap = False

    if sys_name == "Darwin":
        return {
            "os_name": sys_name,
            "capture_driver": "libpcap" if libpcap_path else "missing",
            "capture_ready": bool(libpcap_path and has_cap),
            "capture_hint": "Run with sudo",
        }

    return {
        "os_name": sys_name,
        "capture_driver": "libpcap" if libpcap_path else "missing",
        "capture_ready": bool(libpcap_path and has_cap),
        "capture_hint": "Install libpcap-dev & run with sudo or cap_net_raw",
    }
