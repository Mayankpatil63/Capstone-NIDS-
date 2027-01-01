"""Lightweight remote sensor forwarder sending packet events to a central NIDS-Sentinel server."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import socket
import time
import urllib.error
import urllib.request
from typing import Any

from backend.capture.flow_extractor import PacketEvent
from backend.capture.simulator import TrafficSimulator
from backend.capture.sniffer import LiveSniffer, get_capture_environment_hint


def serialize_event(event: PacketEvent) -> dict[str, Any]:
    """Convert a PacketEvent into a JSON-serializable ingest payload dictionary."""
    return {
        "timestamp": float(event.timestamp),
        "src_ip": event.src_ip,
        "dst_ip": event.dst_ip,
        "src_port": int(event.src_port),
        "dst_port": int(event.dst_port),
        "protocol": event.protocol,
        "service": event.service,
        "flags": event.flags,
        "length": int(event.length),
        "payload_hints": dict(event.payload_hints),
    }


def load_sensor_config(config_path: str | Path) -> dict[str, Any]:
    """Load optional sensor.json config containing server, sensor_id, api_key, interface, interval."""
    raw = json.loads(Path(config_path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("sensor config JSON must be an object.")
    return raw


def forward_events(
    server_url: str,
    sensor_id: str,
    events: list[PacketEvent],
    token: str | None = None,
    api_key: str | None = None,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """POST a batch of PacketEvents to the centralized /api/ingest/events endpoint."""
    endpoint = f"{server_url.rstrip('/')}/api/ingest/events"
    payload = json.dumps(
        {
            "sensor_id": sensor_id,
            "events": [serialize_event(ev) for ev in events[:500]],
        }
    ).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if api_key and api_key.strip():
        headers["X-Sensor-Key"] = api_key.strip()
    elif token and token.strip():
        headers["Authorization"] = f"Bearer {token.strip()}"
    req = urllib.request.Request(endpoint, data=payload, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser(description="NIDS-Sentinel remote sensor forwarder.")
    parser.add_argument("--config", default=None, help="Optional path to sensor.json config file")
    parser.add_argument("--server", default=None, help="Central NIDS API URL (e.g. https://nids.example.com)")
    parser.add_argument("--sensor-id", default=None, help="Unique sensor identifier")
    parser.add_argument("--token", default=None, help="Admin Bearer token for /api/ingest/events")
    parser.add_argument("--api-key", default=None, help="Scoped X-Sensor-Key (or env NIDS_SENSOR_KEY)")
    parser.add_argument("--interface", default=None, help="Optional NIC interface name")
    parser.add_argument("--interval", type=float, default=None, help="Flush interval in seconds")
    parser.add_argument("--batch-size", type=int, default=200, help="Max events per batch (1-500)")
    parser.add_argument("--test-burst", default=None, help="Send one simulated burst (e.g. port_scan) and exit")
    args = parser.parse_args()

    cfg: dict[str, Any] = {}
    if args.config:
        try:
            cfg = load_sensor_config(args.config)
        except Exception as exc:
            print(f"[sensor_agent] Failed to read config '{args.config}': {exc}")
            return 1

    server = args.server or cfg.get("server")
    if not server:
        print("[sensor_agent] Error: --server is required (or set 'server' in sensor.json).")
        return 1
    sensor_id = args.sensor_id or cfg.get("sensor_id") or socket.gethostname()
    api_key = args.api_key or os.getenv("NIDS_SENSOR_KEY") or cfg.get("api_key")
    token = args.token or cfg.get("token")
    interface = args.interface or cfg.get("interface")
    interval = float(args.interval if args.interval is not None else cfg.get("interval", 1.0))

    if args.test_burst:
        sim = TrafficSimulator(scenario=args.test_burst)
        burst = sim.generate_burst(scenario=args.test_burst)
        try:
            result = forward_events(server, sensor_id, burst, token=token, api_key=api_key)
        except urllib.error.HTTPError as exc:
            if exc.code == 401:
                print("[sensor_agent] Auth failed (401): invalid or revoked X-Sensor-Key / Bearer token.")
            elif exc.code == 403:
                print(f"[sensor_agent] Forbidden (403): key does not match --sensor-id '{sensor_id}'.")
            else:
                print(f"[sensor_agent] HTTP error {exc.code}: {exc.reason}")
            return 1
        print(json.dumps(result, indent=2))
        return 0

    env_info = get_capture_environment_hint()
    if env_info.get("capture_driver") == "missing":
        print(f"[sensor_agent] Capture driver not found ({env_info['os_name']}).")
        print(f"[sensor_agent] Fix: {env_info['capture_hint']}")
        if env_info["os_name"] == "Windows":
            print("[sensor_agent] Download Npcap: https://npcap.com/#download")
        elif env_info["os_name"] == "Linux":
            print("[sensor_agent] Debian/Ubuntu: sudo apt install -y libpcap-dev")
            print("[sensor_agent] Non-root tip: sudo setcap cap_net_raw,cap_net_admin=eip $(which python3)")
        return 1

    sniffer = LiveSniffer()
    try:
        started, reason = sniffer.start(interface=interface)
    except PermissionError:
        started, reason = False, "Insufficient privileges for raw packet capture."
    except Exception as exc:
        started, reason = False, str(exc)

    if not started:
        print(f"[sensor_agent] Failed to start capture: {reason}")
        print(f"[sensor_agent] Fix ({env_info['os_name']}): {env_info['capture_hint']}")
        if env_info["os_name"] == "Windows":
            print("[sensor_agent] Download Npcap: https://npcap.com/#download")
        elif env_info["os_name"] == "Linux":
            print("[sensor_agent] Non-root tip: sudo setcap cap_net_raw,cap_net_admin=eip $(which python3)")
        return 1

    print(f"[sensor_agent] Capturing on {interface or 'auto/all'} as '{sensor_id}' -> {server}")
    try:
        while True:
            time.sleep(max(0.2, interval))
            batch = sniffer.drain_events(limit=min(500, max(1, args.batch_size)))
            if batch:
                try:
                    res = forward_events(server, sensor_id, batch, token=token, api_key=api_key)
                    print(f"[sensor_agent] forwarded={res.get('events_processed')} alerts={res.get('alerts_generated')}")
                except urllib.error.HTTPError as exc:
                    if exc.code == 401:
                        print("[sensor_agent] Auth failed (401): key is invalid or revoked. Generate a new key in Connect Device.")
                    elif exc.code == 403:
                        print(f"[sensor_agent] Forbidden (403): X-Sensor-Key is not authorized for sensor_id='{sensor_id}'.")
                    else:
                        print(f"[sensor_agent] HTTP error {exc.code}: {exc.reason}")
                except (urllib.error.URLError, TimeoutError, OSError) as exc:
                    print(f"[sensor_agent] Forward error: {exc}")
    except KeyboardInterrupt:
        return 0
    finally:
        sniffer.stop()


if __name__ == "__main__":
    raise SystemExit(main())
