"""FastAPI REST and WebSocket endpoints for NIDS-Sentinel."""

from __future__ import annotations

import asyncio
import csv
from datetime import datetime, timezone
import io
import ipaddress
import json
import math
import os
import platform
import secrets
import socket
from pathlib import Path
from typing import Any, Literal
import uuid

from fastapi import APIRouter, Depends, File, Header, HTTPException, Query, Response, UploadFile, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, ConfigDict, Field, ValidationError as PydanticValidationError, field_validator

from backend.api.auth import (
    AuthUser,
    authenticate_credentials,
    authenticate_websocket,
    get_optional_user,
    hash_password,
    hash_sensor_api_key,
    issue_access_token,
    require_admin,
    require_authenticated,
    require_viewer,
    verify_password,
)
from backend.api.config import (
    allow_live_capture,
    allow_public_viewer,
    format_webhook_payload,
    get_alert_webhook_format,
    get_alert_webhook_url,
    is_auth_enabled,
    parse_bool_env,
)
from backend.api.host_status import get_host_network_status
from backend.api.rate_limit import limit_requests
from backend.api.runtime import runtime
from backend.ml.schema import DATA_DIR
from backend.api.validation import (
    MAX_PCAP_BYTES,
    MAX_SEARCH_LENGTH,
    MAX_UPLOAD_BYTES,
    MAX_WS_FRAME_BYTES,
    ValidationError,
    reject_control_chars,
    reject_script_injection,
    sanitize_csv_cell,
    sanitize_search_query,
    validate_dataset_upload,
    validate_interface_name,
    validate_pcap_upload,
    validate_sensor_id,
    validate_severity_param,
)
from backend.capture.evidence_buffer import evidence_buffer
from backend.capture.flow_extractor import PacketEvent
from backend.capture.sniffer import list_capture_interfaces, replay_pcap_bytes
from backend.detection.brief import build_incident_brief
from backend.detection.incidents import group_alerts_into_incidents
from backend.detection.mitre import mitre_catalog
from backend.detection.reputation import lookup_ip_reputation
from backend.ml.schema import ALL_FEATURES
from backend.storage.database import (
    create_sensor_key,
    create_user_account,
    get_active_sensor_key_by_hash,
    get_calibration_summary,
    get_false_positive_alerts_for_calibration,
    get_host_profiles,
    get_user_by_username,
    list_sensor_keys,
    query_alerts,
    query_audit_logs,
    revoke_sensor_key,
    touch_sensor_key,
)

router = APIRouter()


class LoginRequest(BaseModel):
    """Strict request payload for POST /api/auth/login."""

    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class SimulateRequest(BaseModel):
    """Strict request payload for POST /api/simulate."""

    model_config = ConfigDict(extra="forbid")

    scenario: Literal["normal", "syn_flood", "port_scan", "icmp_sweep", "sqli", "brute_force", "beaconing", "dns_tunnel", "mixed", "stop"]
    rate: float = Field(default=1.0, ge=0.1, le=10.0, allow_inf_nan=False)

    @field_validator("rate", mode="before")
    @classmethod
    def _reject_non_numeric_rate(cls, val: Any) -> float:
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            raise ValueError("rate must be a finite number between 0.1 and 10.0.")
        num = float(val)
        if not math.isfinite(num):
            raise ValueError("rate must be a finite number.")
        return num


class CaptureModeRequest(BaseModel):
    """Strict request payload for POST /api/capture/mode."""

    model_config = ConfigDict(extra="forbid")

    mode: Literal["live", "idle", "simulator"]
    interface: str | None = Field(default=None, max_length=64)

    @field_validator("interface")
    @classmethod
    def _validate_iface(cls, val: str | None) -> str | None:
        return validate_interface_name(val)


class TelemetryCommand(BaseModel):
    """Strict WebSocket command schema for /ws/telemetry."""

    model_config = ConfigDict(extra="forbid")

    action: Literal["inject", "ping"]
    scenario: Literal["normal", "port_scan", "syn_flood", "icmp_sweep", "sqli", "brute_force", "beaconing", "dns_tunnel"] | None = None


class AlertStatusUpdateRequest(BaseModel):
    """Strict request payload for PATCH /api/alerts/{alert_id}/status."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["OPEN", "ACKNOWLEDGED", "FALSE_POSITIVE", "RESOLVED"]


class AllowlistCreateRequest(BaseModel):
    """Strict request payload for POST /api/allowlist."""

    model_config = ConfigDict(extra="forbid")

    src_ip: str = Field(min_length=3, max_length=64)
    dst_port: int | None = Field(default=None, ge=1, le=65535)
    attack_family: Literal["Normal", "DoS", "Probe", "R2L", "U2R", "Anomaly"] | None = None
    reason: str = Field(default="Trusted endpoint", min_length=1, max_length=256)

    @field_validator("src_ip")
    @classmethod
    def _validate_ip(cls, val: str) -> str:
        cleaned = reject_control_chars(val.strip(), "src_ip")
        return str(ipaddress.ip_address(cleaned))

    @field_validator("reason")
    @classmethod
    def _validate_reason(cls, val: str) -> str:
        cleaned = reject_control_chars(val.strip(), "reason")
        cleaned = reject_script_injection(cleaned, "reason")
        if not cleaned:
            raise ValueError("reason must not be empty.")
        return cleaned


class RetrainRequest(BaseModel):
    """Strict request payload for POST /api/models/retrain."""

    model_config = ConfigDict(extra="forbid")

    filename: str | None = Field(default=None, max_length=128)
    fast_mode: bool = True


class BlockHostRequest(BaseModel):
    """Strict payload for POST /api/response/block."""

    model_config = ConfigDict(extra="forbid")

    ip: str = Field(min_length=3, max_length=64)
    duration_minutes: int = Field(default=15, ge=1, le=1440)
    reason: str = Field(default="Manual SOC containment", min_length=1, max_length=256)

    @field_validator("reason")
    @classmethod
    def _validate_block_reason(cls, val: str) -> str:
        cleaned = reject_control_chars(val.strip(), "reason")
        cleaned = reject_script_injection(cleaned, "reason")
        return cleaned or "Manual SOC containment"


class RuleThresholdsUpdateRequest(BaseModel):
    """Strict bounded payload for PATCH /api/rules/thresholds."""

    model_config = ConfigDict(extra="forbid")

    port_scan_threshold: int | None = Field(default=None, ge=1, le=5000)
    syn_flood_threshold: int | None = Field(default=None, ge=1, le=50000)
    icmp_sweep_threshold: int | None = Field(default=None, ge=1, le=5000)
    brute_force_threshold: int | None = Field(default=None, ge=1, le=5000)


class IngestPacketEventSchema(BaseModel):
    """Strict packet event schema for remote sensor ingestion."""

    model_config = ConfigDict(extra="forbid")

    timestamp: float | None = Field(default=None, gt=0)
    src_ip: str = Field(min_length=3, max_length=64)
    dst_ip: str = Field(min_length=3, max_length=64)
    src_port: int = Field(default=0, ge=0, le=65535)
    dst_port: int = Field(default=0, ge=0, le=65535)
    protocol: Literal["tcp", "udp", "icmp"]
    service: str = Field(default="other", max_length=32)
    flags: str = Field(default="SF", max_length=16)
    length: int = Field(default=128, ge=0, le=65535)
    payload_hints: dict[str, Any] = Field(default_factory=dict)

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def _validate_endpoint_ip(cls, val: str) -> str:
        cleaned = reject_control_chars(val.strip(), "ip")
        return str(ipaddress.ip_address(cleaned))


class IngestEventsRequest(BaseModel):
    """Strict batch payload for POST /api/ingest/events."""

    model_config = ConfigDict(extra="forbid")

    sensor_id: str = Field(min_length=1, max_length=64)
    events: list[IngestPacketEventSchema] = Field(min_length=1, max_length=500)

    @field_validator("sensor_id")
    @classmethod
    def _validate_sensor(cls, val: str) -> str:
        cleaned = validate_sensor_id(val)
        if not cleaned:
            raise ValueError("sensor_id is required.")
        return cleaned


class SensorRegisterRequest(BaseModel):
    """Strict payload for POST /api/sensors/register."""

    model_config = ConfigDict(extra="forbid")

    sensor_id: str = Field(min_length=1, max_length=64)

    @field_validator("sensor_id")
    @classmethod
    def _validate_reg_sensor_id(cls, val: str) -> str:
        cleaned = validate_sensor_id(val)
        if not cleaned:
            raise ValueError("sensor_id is required.")
        return cleaned


class ClientRegisterRequest(BaseModel):
    """Strict payload for POST /api/auth/register."""

    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=3, max_length=32)
    password: str = Field(min_length=6, max_length=128)

    @field_validator("username")
    @classmethod
    def _validate_username(cls, val: str) -> str:
        cleaned = reject_control_chars(val.strip(), "username")
        if not cleaned.replace("_", "").replace("-", "").isalnum():
            raise ValueError("username may only contain letters, digits, '_', and '-'.")
        return cleaned.lower()


@router.post("/api/auth/register", dependencies=[Depends(limit_requests("auth_register", 10, 60.0))])
async def register_client(payload: ClientRegisterRequest) -> dict[str, Any]:
    """Register a new multi-tenant client account (when NIDS_ALLOW_CLIENT_SIGNUP=true)."""
    if not parse_bool_env("NIDS_ALLOW_CLIENT_SIGNUP", True):
        raise HTTPException(status_code=403, detail="Client self-signup is disabled.")
    existing = await get_user_by_username(payload.username)
    if existing is not None:
        raise HTTPException(status_code=409, detail="Username is already taken.")
    user_id = f"usr-{uuid.uuid4().hex[:12]}"
    account = await create_user_account(
        user_id=user_id,
        username=payload.username,
        password_hash=hash_password(payload.password),
        role="client",
    )
    principal = AuthUser(
        username=account["username"],
        role="client",
        authenticated=True,
        owner_id=account["id"],
    )
    token, expires_in = issue_access_token(principal)
    return {
        "auth_enabled": is_auth_enabled(),
        "access_token": token,
        "token_type": "bearer",
        "expires_in": expires_in,
        "username": principal.username,
        "role": principal.role,
        "owner_id": principal.owner_id,
    }


@router.post("/api/auth/login", dependencies=[Depends(limit_requests("auth_login", 15, 60.0))])
async def login(payload: LoginRequest) -> dict[str, Any]:
    """Authenticate an admin, viewer, or registered client user and issue a bearer token."""
    if not is_auth_enabled():
        return {
            "auth_enabled": False,
            "access_token": None,
            "token_type": "bearer",
            "expires_in": 0,
            "username": "local-admin",
            "role": "admin",
            "owner_id": "admin",
        }

    user = authenticate_credentials(payload.username, payload.password)
    if user is None:
        db_user = await get_user_by_username(payload.username)
        if db_user is not None and verify_password(payload.password, db_user["password_hash"]):
            role_val = db_user["role"] if db_user["role"] in ("admin", "viewer", "client") else "client"
            user = AuthUser(
                username=db_user["username"],
                role=role_val,  # type: ignore[arg-type]
                authenticated=True,
                owner_id=db_user["id"] if role_val == "client" else "admin",
            )
    if user is None:
        raise HTTPException(status_code=401, detail="Invalid username or password.")

    token, expires_in = issue_access_token(user)
    return {
        "auth_enabled": True,
        "access_token": token,
        "token_type": "bearer",
        "expires_in": expires_in,
        "username": user.username,
        "role": user.role,
        "owner_id": user.owner_id,
    }


@router.get("/api/auth/me")
async def get_auth_session(user: AuthUser = Depends(get_optional_user)) -> dict[str, Any]:
    """Return active authentication mode and current caller role."""
    auth_on = is_auth_enabled()
    public_viewer = allow_public_viewer()
    return {
        "auth_enabled": auth_on,
        "allow_public_viewer": public_viewer,
        "allow_live_capture": allow_live_capture(),
        "authenticated": user.authenticated or not auth_on,
        "username": user.username,
        "role": user.role,
    }


@router.get("/api/health")
async def get_health() -> dict[str, Any]:
    """Return service health, active capture mode, and model readiness."""
    override = os.getenv("NIDS_SYSTEM_STATUS", "").strip().lower()
    if override in ("maintenance", "degraded", "critical_error"):
        computed_status = override
    elif not runtime.ml_engine.is_loaded:
        computed_status = "degraded"
    else:
        computed_status = "ok"

    return {
        "status": computed_status,
        "mode": runtime.mode,
        "scenario": runtime.scenario,
        "models_loaded": runtime.ml_engine.is_loaded,
        "live_capture_active": runtime.sniffer.is_running,
        "fallback_reason": runtime.fallback_reason,
        "auth_enabled": is_auth_enabled(),
        "allow_public_viewer": allow_public_viewer(),
        "allow_live_capture": allow_live_capture(),
    }


def _resolve_local_ip() -> str:
    """Resolve the active local host IPv4 address without emitting outbound traffic."""
    try:
        hostname = socket.gethostname()
        ip = socket.gethostbyname(hostname)
        if ip and not ip.startswith("127."):
            return ip
    except OSError:
        pass
    return "127.0.0.1"


@router.get("/api/system/profile")
async def get_system_profile(user: AuthUser = Depends(require_viewer)) -> dict[str, Any]:
    """Return host system profile (redacted for non-admins) and NIDS internal telemetry."""
    stat = runtime.current_stat or {}
    rule_events = (
        sum(len(v) for v in runtime.rule_engine._port_history.values())
        + sum(len(v) for v in runtime.rule_engine._syn_by_src.values())
        + sum(len(v) for v in runtime.rule_engine._icmp_history.values())
        + sum(len(v) for v in runtime.rule_engine._brute_history.values())
    )
    active_iface = runtime.sniffer.interface or "auto/default"
    queue_len = runtime.sniffer._queue.qsize()
    is_admin = user.role == "admin"
    from backend.api.config import get_ml_only_min_confidence, suppress_benign_infra_enabled
    from backend.capture.sniffer import get_capture_environment_hint

    env_hint = get_capture_environment_hint()
    capture_ready = bool(runtime.sniffer.is_running or env_hint.get("capture_ready"))

    return {
        "hostname": socket.gethostname() if is_admin else "redacted",
        "os_name": platform.system() if is_admin else "Linux/Container",
        "os_release": platform.release() if is_admin else "restricted",
        "architecture": platform.machine(),
        "cpu_cores": os.cpu_count() or 1,
        "python_version": platform.python_version() if is_admin else "3.x",
        "local_ip": _resolve_local_ip() if is_admin else "0.0.0.0",
        "capture_driver": env_hint["capture_driver"] if is_admin else "protected",
        "capture_ready": capture_ready,
        "capture_hint": env_hint["capture_hint"],
        "noise_filter_enabled": suppress_benign_infra_enabled(),
        "ml_only_min_confidence": get_ml_only_min_confidence(),
        "capture_interface": str(active_iface) if is_admin else "protected",
        "available_interfaces": list_capture_interfaces() if is_admin else [],
        "capture_mode": runtime.mode,
        "models_loaded": runtime.ml_engine.is_loaded,
        "pipeline_caps": {
            "scapy_queue_max": int(runtime.sniffer._queue.maxsize or 2000),
            "flow_window_sec": float(runtime.flow_extractor.window_seconds),
            "flow_deque_max": int(runtime.flow_extractor.max_events),
            "dedup_cooldown_sec": float(runtime.correlator.cooldown_seconds),
        },
        "live_counters": {
            "total_packets": int(runtime.total_packets),
            "total_alerts": int(runtime.total_alerts),
            "packets_per_sec": float(stat.get("packets_per_sec", 0.0)),
            "bytes_per_sec": float(stat.get("bytes_per_sec", 0.0)),
            "flow_window_len": int(len(runtime.flow_extractor._window)),
            "active_flows": int(len(runtime.flow_extractor._flows)),
            "scapy_queue_len": int(queue_len),
            "dedup_cache_len": int(len(runtime.correlator._dedup_cache)),
            "rule_tracked_events": int(rule_events),
            "avg_confidence": float(stat.get("avg_model_confidence", 0.0)),
        },
        "telemetry_nodes": {k: dict(v) for k, v in runtime._telemetry_nodes.items()},
        "host_status": get_host_network_status(redact=not is_admin),
    }


@router.get("/api/alerts")
async def list_alerts(
    severity: str | None = Query(default=None, max_length=16),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0, le=50000),
    search: str | None = Query(default=None, max_length=MAX_SEARCH_LENGTH),
    sensor_id: str | None = Query(default=None, max_length=64),
    user: AuthUser = Depends(require_viewer),
) -> dict[str, Any]:
    """Query persisted alerts with strict severity/search/sensor/tenant scoping."""
    try:
        clean_severity = validate_severity_param(severity)
        clean_search = sanitize_search_query(search)
        clean_sensor = validate_sensor_id(sensor_id)
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    owner_scope = user.owner_id if user.role == "client" else None
    items, total = await query_alerts(
        severity=clean_severity,
        limit=limit,
        offset=offset,
        search=clean_search,
        sensor_id=clean_sensor,
        owner_id=owner_scope,
    )
    return {"items": items, "total": total}


@router.get("/api/stats", dependencies=[Depends(require_viewer)])
async def get_stats() -> dict[str, Any]:
    """Return current TrafficStat snapshot and recent throughput history."""
    return {
        "current": runtime.current_stat,
        "history": list(runtime.stats_history),
    }


@router.get("/api/metrics", dependencies=[Depends(require_viewer)])
async def get_metrics() -> dict[str, Any]:
    """Return trained ML/DL model evaluation metrics."""
    return runtime.ml_engine.get_metrics()


@router.get("/api/metrics/benchmarks", dependencies=[Depends(require_viewer)])
async def get_dataset_benchmarks() -> dict[str, Any]:
    """Return side-by-side comparison metrics pulled strictly from saved JSON artifacts."""
    from backend.ml.benchmark import BENCHMARKS_DIR, load_saved_benchmarks

    items = load_saved_benchmarks()
    return {
        "items": items,
        "total": len(items),
        "modern_count": sum(1 for item in items if not item.get("is_live_model")),
        "benchmarks_dir": str(BENCHMARKS_DIR),
    }


@router.get("/api/datasets", dependencies=[Depends(require_viewer)])
async def get_dataset_catalog() -> dict[str, Any]:
    """Return the pulled NIDS dataset catalog alongside active trained dataset status."""
    catalog_path = Path(__file__).resolve().parent.parent / "ml" / "datasets_catalog.json"
    if not catalog_path.is_file():
        return {"source": "", "pulled_at": "", "active_metrics": runtime.ml_engine.get_metrics(), "items": []}

    raw = json.loads(catalog_path.read_text(encoding="utf-8"))
    datasets_by_cat = raw.get("datasets", {})
    items: list[dict[str, Any]] = []
    for category in ("network", "host", "multi_modal"):
        for entry in datasets_by_cat.get(category, []):
            items.append(
                {
                    "name": entry.get("name", ""),
                    "category": category,
                    "attacks": entry.get("attacks", "N/A"),
                    "description": entry.get("description", ""),
                    "links": entry.get("links", []),
                    "status": "ready_to_train" if entry.get("links") else "no_direct_link",
                }
            )

    return {
        "source": raw.get("source", ""),
        "pulled_at": raw.get("pulled_at", ""),
        "total": len(items),
        "active_metrics": runtime.ml_engine.get_metrics(),
        "items": items,
    }


@router.get("/api/training/history", dependencies=[Depends(require_viewer)])
async def get_training_history(limit: int = Query(default=40, ge=1, le=300)) -> dict[str, Any]:
    """Return recent epoch checkpoints from the latest model training run."""
    history_path = Path(__file__).resolve().parent.parent / "ml" / "artifacts" / "training_history.json"
    if not history_path.is_file():
        return {"items": [], "total": 0}
    try:
        rows = json.loads(history_path.read_text(encoding="utf-8"))
        if not isinstance(rows, list):
            rows = []
    except Exception:
        rows = []
    return {"items": rows[-limit:], "total": len(rows)}


@router.post(
    "/api/datasets/upload",
    dependencies=[Depends(require_admin), Depends(limit_requests("dataset_upload", 10, 60.0))],
)
async def upload_dataset_csv(file: UploadFile = File(...)) -> dict[str, Any]:
    """Validate and safely store an uploaded CSV/TXT NIDS dataset inside DATA_DIR/uploads."""
    raw = await file.read(MAX_UPLOAD_BYTES + 1)
    try:
        safe_name, safe_bytes = validate_dataset_upload(
            file.filename,
            raw,
            max_bytes=MAX_UPLOAD_BYTES,
        )
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    upload_dir = (DATA_DIR / "uploads").resolve()
    upload_dir.mkdir(parents=True, exist_ok=True)
    dest = (upload_dir / safe_name).resolve()
    if upload_dir not in dest.parents:
        raise HTTPException(status_code=400, detail="Resolved upload path escapes sandbox directory.")

    tmp = dest.with_suffix(".tmp")
    try:
        from backend.ml.preprocess import load_or_generate_dataset

        tmp.write_bytes(safe_bytes)
        tmp.replace(dest)
        parsed = load_or_generate_dataset(csv_path=dest)
    except (ValidationError, ValueError) as exc:
        dest.unlink(missing_ok=True)
        tmp.unlink(missing_ok=True)
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        dest.unlink(missing_ok=True)
        tmp.unlink(missing_ok=True)
        raise HTTPException(status_code=400, detail="Invalid dataset CSV structure.") from exc

    return {
        "status": "uploaded",
        "filename": safe_name,
        "rows": int(len(parsed)),
        "size_bytes": len(safe_bytes),
    }


@router.post(
    "/api/models/retrain",
    status_code=202,
    dependencies=[Depends(require_admin), Depends(limit_requests("model_retrain", 5, 60.0))],
)
async def trigger_model_retrain(payload: RetrainRequest) -> dict[str, Any]:
    """Start background model retraining on an uploaded CSV or built-in dataset."""
    try:
        return await runtime.start_retrain(
            filename=payload.filename,
            fast_mode=payload.fast_mode,
        )
    except ValidationError as exc:
        detail = str(exc)
        code = 409 if "already in progress" in detail.lower() else 400
        raise HTTPException(status_code=code, detail=detail) from exc


@router.get("/api/models/retrain/status", dependencies=[Depends(require_viewer)])
async def get_retrain_status() -> dict[str, Any]:
    """Return current status of background model retraining and hot-reload."""
    return runtime.get_retrain_status()


@router.post(
    "/api/ingest/events",
    dependencies=[Depends(limit_requests("ingest_events", 120, 60.0))],
)
async def ingest_remote_events(
    payload: IngestEventsRequest,
    user: AuthUser = Depends(get_optional_user),
    x_sensor_key: str | None = Header(default=None, alias="X-Sensor-Key"),
) -> dict[str, Any]:
    """Ingest packet events using either an admin Bearer token OR a scoped X-Sensor-Key."""
    owner_id = "admin"
    if x_sensor_key and x_sensor_key.strip():
        key_hash = hash_sensor_api_key(x_sensor_key.strip())
        key_row = await get_active_sensor_key_by_hash(key_hash)
        if key_row is None:
            raise HTTPException(status_code=401, detail="Invalid or revoked X-Sensor-Key.")
        if key_row["sensor_id"] != payload.sensor_id:
            raise HTTPException(
                status_code=403,
                detail=f"X-Sensor-Key is scoped to '{key_row['sensor_id']}' and cannot ingest for '{payload.sensor_id}'.",
            )
        owner_id = str(key_row.get("owner_id") or "admin")
        await touch_sensor_key(key_row["sensor_id"])
    elif is_auth_enabled():
        if not user.authenticated:
            raise HTTPException(status_code=401, detail="Admin Bearer token or X-Sensor-Key required.")
        if user.role != "admin":
            raise HTTPException(status_code=403, detail="Admin role or X-Sensor-Key required.")
        owner_id = user.owner_id

    now_ts = datetime.now(timezone.utc).timestamp()
    packet_events = [
        PacketEvent(
            timestamp=float(ev.timestamp if ev.timestamp is not None else now_ts),
            src_ip=ev.src_ip,
            dst_ip=ev.dst_ip,
            src_port=ev.src_port,
            dst_port=ev.dst_port,
            protocol=ev.protocol,
            service=ev.service,
            flags=ev.flags,
            length=ev.length,
            payload_hints=dict(ev.payload_hints),
        )
        for ev in payload.events
    ]
    alerts = await runtime.process_events(
        packet_events,
        source_mode="sensor",
        sensor_id=payload.sensor_id,
        owner_id=owner_id,
    )
    await runtime.emit_stats_tick(persist=True, broadcast=True)
    return {
        "status": "ingested",
        "sensor_id": payload.sensor_id,
        "events_processed": len(packet_events),
        "alerts_generated": len(alerts),
    }


@router.post(
    "/api/simulate",
    dependencies=[Depends(require_admin), Depends(limit_requests("simulate", 30, 60.0))],
)
async def control_simulator(payload: SimulateRequest) -> dict[str, Any]:
    """Start, switch, or stop synthetic attack simulation scenarios."""
    try:
        return await runtime.set_simulation(payload.scenario, payload.rate)
    except (ValidationError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post(
    "/api/capture/mode",
    dependencies=[Depends(require_admin), Depends(limit_requests("capture_mode", 20, 60.0))],
)
async def switch_capture_mode(payload: CaptureModeRequest) -> dict[str, Any]:
    """Switch between live packet capture and idle mode."""
    try:
        return runtime.set_capture_mode(payload.mode, payload.interface)
    except (ValidationError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post(
    "/api/capture/pcap",
    dependencies=[Depends(require_admin), Depends(limit_requests("pcap_replay", 10, 60.0))],
)
async def replay_pcap_upload(file: UploadFile = File(...)) -> dict[str, Any]:
    """Validate an uploaded .pcap/.pcapng trace and replay packets through detection."""
    raw = await file.read(MAX_PCAP_BYTES + 1)
    try:
        safe_name, safe_bytes = validate_pcap_upload(
            file.filename,
            raw,
            max_bytes=MAX_PCAP_BYTES,
        )
        events = await asyncio.to_thread(replay_pcap_bytes, safe_bytes)
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid or corrupted PCAP/PCAPNG file.") from exc

    total_alerts = 0
    for idx in range(0, len(events), 500):
        batch = events[idx : idx + 500]
        alerts = await runtime.process_events(batch, source_mode="pcap")
        total_alerts += len(alerts)
    if events:
        await runtime.emit_stats_tick(persist=True, broadcast=True)

    return {
        "status": "replayed",
        "filename": safe_name,
        "packets_parsed": len(events),
        "alerts_generated": total_alerts,
        "stats": runtime.current_stat,
    }


@router.get("/api/export/csv", dependencies=[Depends(limit_requests("export_csv", 20, 60.0))])
async def export_alerts_csv(
    severity: str | None = Query(default=None, max_length=16),
    search: str | None = Query(default=None, max_length=MAX_SEARCH_LENGTH),
    user: AuthUser = Depends(require_viewer),
) -> Response:
    """Export stored alerts as a formula-safe downloadable CSV attachment."""
    try:
        clean_severity = validate_severity_param(severity)
        clean_search = sanitize_search_query(search)
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    owner_scope = user.owner_id if user.role == "client" else None
    items, _ = await query_alerts(
        severity=clean_severity,
        limit=5000,
        offset=0,
        search=clean_search,
        owner_id=owner_scope,
    )

    fieldnames = [
        "id",
        "timestamp",
        "src_ip",
        "dst_ip",
        "src_port",
        "dst_port",
        "protocol",
        "service",
        "severity",
        "attack_family",
        "rule_triggered",
        "ml_prediction",
        "ml_confidence",
        "anomaly_score",
        "cnn_confidence",
        "source_mode",
        "summary",
    ]

    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    for item in items:
        safe_row = {key: sanitize_csv_cell(item.get(key)) for key in fieldnames}
        writer.writerow(safe_row)

    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="nids_alerts.csv"'},
    )


@router.delete("/api/alerts", dependencies=[Depends(require_admin)])
async def delete_all_alerts(user: AuthUser = Depends(require_admin)) -> dict[str, Any]:
    """Delete all stored alerts for clean test or demo resets."""
    deleted = await runtime.reset_alerts()
    await runtime.record_audit(
        actor=user.username,
        role=user.role,
        action="alerts_cleared",
        target="alerts",
        details={"deleted": deleted},
    )
    return {"status": "cleared", "deleted": deleted}


@router.patch("/api/alerts/{alert_id}/status", dependencies=[Depends(require_admin)])
async def patch_alert_status(alert_id: str, payload: AlertStatusUpdateRequest) -> dict[str, Any]:
    """Update analyst triage status (OPEN, ACKNOWLEDGED, FALSE_POSITIVE, RESOLVED)."""
    try:
        clean_id = reject_control_chars(alert_id.strip(), "alert_id")
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    updated = await runtime.set_alert_status(clean_id, payload.status)
    if updated is None:
        raise HTTPException(status_code=404, detail="Alert not found.")
    return updated


@router.get("/api/allowlist", dependencies=[Depends(require_viewer)])
async def get_allowlist() -> dict[str, Any]:
    """List persisted allowlist suppression rules."""
    items = await runtime.refresh_allowlist()
    return {"items": items, "total": len(items)}


@router.post("/api/allowlist", dependencies=[Depends(require_admin)])
async def add_allowlist(
    payload: AllowlistCreateRequest,
    user: AuthUser = Depends(require_admin),
) -> dict[str, Any]:
    """Create a new allowlist rule suppressing alerts for a trusted endpoint."""
    rule = {
        "id": str(uuid.uuid4()),
        "src_ip": payload.src_ip,
        "dst_port": payload.dst_port,
        "attack_family": payload.attack_family,
        "reason": payload.reason,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    created = await runtime.add_allowlist_rule(rule)
    await runtime.record_audit(
        actor=user.username,
        role=user.role,
        action="allowlist_added",
        target=payload.src_ip,
        details={"dst_port": payload.dst_port, "attack_family": payload.attack_family},
    )
    return created


@router.delete("/api/allowlist/{rule_id}", dependencies=[Depends(require_admin)])
async def remove_allowlist(
    rule_id: str,
    user: AuthUser = Depends(require_admin),
) -> dict[str, Any]:
    """Remove an allowlist suppression rule by ID."""
    try:
        clean_id = reject_control_chars(rule_id.strip(), "rule_id")
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    removed = await runtime.remove_allowlist_rule(clean_id)
    if not removed:
        raise HTTPException(status_code=404, detail="Allowlist rule not found.")
    await runtime.record_audit(
        actor=user.username,
        role=user.role,
        action="allowlist_removed",
        target=clean_id,
    )
    return {"status": "deleted", "id": clean_id}


@router.get("/api/rules", dependencies=[Depends(require_viewer)])
async def get_detection_rules() -> dict[str, Any]:
    """Return all stateful signature rules, active thresholds, and hit counts."""
    items = runtime.rule_engine.get_rule_specs()
    return {"items": items, "total": len(items)}


@router.patch(
    "/api/rules/thresholds",
    dependencies=[Depends(require_admin), Depends(limit_requests("rule_thresholds", 30, 60.0))],
)
async def update_rule_thresholds(payload: RuleThresholdsUpdateRequest) -> dict[str, Any]:
    """Update stateful rule engine thresholds at runtime."""
    thresholds = runtime.rule_engine.update_thresholds(
        port_scan_threshold=payload.port_scan_threshold,
        syn_flood_threshold=payload.syn_flood_threshold,
        icmp_sweep_threshold=payload.icmp_sweep_threshold,
        brute_force_threshold=payload.brute_force_threshold,
    )
    items = runtime.rule_engine.get_rule_specs()
    return {"status": "ok", "thresholds": thresholds, "items": items}


@router.post("/api/sensors/register", dependencies=[Depends(limit_requests("sensor_register", 20, 60.0))])
async def register_sensor_device(
    payload: SensorRegisterRequest,
    user: AuthUser = Depends(require_authenticated),
) -> dict[str, Any]:
    """Generate a scoped X-Sensor-Key for one client/admin device (plaintext returned once)."""
    raw_key = f"sk_{secrets.token_urlsafe(32)}"
    key_prefix = raw_key[:11]
    key_hash = hash_sensor_api_key(raw_key)
    owner_id = user.owner_id if user.role == "client" else "admin"

    record = await create_sensor_key(
        record_id=str(uuid.uuid4()),
        sensor_id=payload.sensor_id,
        owner_id=owner_id,
        key_prefix=key_prefix,
        key_hash=key_hash,
    )
    await runtime.record_audit(
        actor=user.username,
        role=user.role,
        action="sensor_key_created",
        target=payload.sensor_id,
        details={"owner_id": owner_id, "key_prefix": key_prefix},
    )
    return {
        **record,
        "api_key": raw_key,
    }


@router.get("/api/sensors/keys")
async def get_registered_sensor_keys(
    user: AuthUser = Depends(require_authenticated),
) -> dict[str, Any]:
    """List registered sensor keys (prefix & status only, never plaintext or hash)."""
    owner_scope = user.owner_id if user.role == "client" else None
    items = await list_sensor_keys(owner_id=owner_scope)
    return {"items": items, "total": len(items)}


@router.delete("/api/sensors/{sensor_id}/key")
async def delete_sensor_key(
    sensor_id: str,
    user: AuthUser = Depends(require_authenticated),
) -> dict[str, Any]:
    """Revoke a registered sensor API key so it can no longer ingest packets."""
    try:
        clean_sensor = validate_sensor_id(sensor_id)
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if not clean_sensor:
        raise HTTPException(status_code=422, detail="Invalid sensor_id.")
    owner_scope = user.owner_id if user.role == "client" else None
    revoked = await revoke_sensor_key(clean_sensor, owner_id=owner_scope)
    if not revoked:
        raise HTTPException(status_code=404, detail="Active sensor key not found.")
    await runtime.record_audit(
        actor=user.username,
        role=user.role,
        action="sensor_key_revoked",
        target=clean_sensor,
    )
    return {"status": "revoked", "sensor_id": clean_sensor}


@router.get("/api/sensors")
async def get_sensor_fleet(user: AuthUser = Depends(require_viewer)) -> dict[str, Any]:
    """Return local and remote sensor heartbeats scoped by tenant owner_id."""
    items = runtime.get_sensors_snapshot()
    if user.role == "client":
        items = [s for s in items if s.get("owner_id") == user.owner_id]
    return {"items": items, "total": len(items)}


@router.get("/api/reputation/{raw_ip}", dependencies=[Depends(require_viewer)])
async def get_ip_reputation(raw_ip: str) -> dict[str, Any]:
    """Return local CDN/DNS/RFC1918 and optional cached external IP reputation."""
    try:
        ipaddress.ip_address(raw_ip.strip())
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"Invalid IP address: {raw_ip}") from exc
    return await asyncio.to_thread(lookup_ip_reputation, raw_ip.strip(), allow_external=True)


@router.get("/api/incidents")
async def list_incidents(
    limit: int = Query(default=50, ge=1, le=200),
    window_seconds: float = Query(default=300.0, ge=30.0, le=3600.0),
    user: AuthUser = Depends(require_viewer),
) -> dict[str, Any]:
    """Return multi-stage MITRE ATT&CK correlated incident stories with plain-English briefs."""
    owner_scope = user.owner_id if user.role == "client" else None
    alerts, _ = await query_alerts(limit=500, offset=0, owner_id=owner_scope)
    blocks = await runtime.get_blocked_hosts()
    blocked_ips = {str(b["ip"]) for b in blocks}
    hosts_map = {
        h["ip"]: h for h in await get_host_profiles(blocked_ips=blocked_ips, limit=500, owner_id=owner_scope)
    }
    items = group_alerts_into_incidents(alerts, window_seconds=window_seconds)[:limit]
    for inc in items:
        inc["plain_english_brief"] = build_incident_brief(inc, hosts_map.get(inc.get("src_ip", "")))
    return {"items": items, "total": len(items), "mitre_catalog": mitre_catalog()}


@router.get("/api/response/blocks", dependencies=[Depends(require_viewer)])
async def list_containment_blocks() -> dict[str, Any]:
    """Return active reversible firewall containment rules."""
    items = await runtime.get_blocked_hosts()
    return {"items": items, "total": len(items)}


@router.post(
    "/api/response/block",
    dependencies=[Depends(require_admin), Depends(limit_requests("response_block", 20, 60.0))],
)
async def create_containment_block(
    payload: BlockHostRequest,
    user: AuthUser = Depends(require_admin),
) -> dict[str, Any]:
    """Contain an offending IP address with TTL auto-expiry (dry_run by default)."""
    try:
        record = await runtime.block_host(
            ip=payload.ip,
            duration_minutes=payload.duration_minutes,
            reason=payload.reason,
        )
    except ValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await runtime.record_audit(
        actor=user.username,
        role=user.role,
        action="host_contained",
        target=record["ip"],
        details={"mode": record["mode"], "duration_minutes": record["duration_minutes"]},
    )
    return record


@router.delete(
    "/api/response/block/{raw_ip}",
    dependencies=[Depends(require_admin), Depends(limit_requests("response_unblock", 20, 60.0))],
)
async def remove_containment_block(
    raw_ip: str,
    user: AuthUser = Depends(require_admin),
) -> dict[str, Any]:
    """Undo/remove an active firewall containment rule by IP."""
    try:
        clean_ip = str(ipaddress.ip_address(raw_ip.strip()))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"Invalid IP address: {raw_ip}") from exc
    removed = await runtime.unblock_host(clean_ip)
    if removed is None:
        raise HTTPException(status_code=404, detail="Containment rule not found.")
    await runtime.record_audit(
        actor=user.username,
        role=user.role,
        action="host_unblocked",
        target=clean_ip,
    )
    return {"status": "unblocked", "ip": clean_ip}


@router.get("/api/hosts")
async def list_host_profiles(
    limit: int = Query(default=100, ge=1, le=500),
    user: AuthUser = Depends(require_viewer),
) -> dict[str, Any]:
    """Return entity-centric host risk profiles (0-100) sorted by risk score."""
    owner_scope = user.owner_id if user.role == "client" else None
    blocks = await runtime.get_blocked_hosts()
    blocked_ips = {str(b["ip"]) for b in blocks}
    items = await get_host_profiles(blocked_ips=blocked_ips, limit=limit, owner_id=owner_scope)
    return {"items": items, "total": len(items)}


@router.get("/api/calibration/summary", dependencies=[Depends(require_viewer)])
async def calibration_summary() -> dict[str, Any]:
    """Summarize FALSE_POSITIVE feedback counts and suggest allowlist entries."""
    return await get_calibration_summary()


@router.post(
    "/api/calibration/export-dataset",
    dependencies=[Depends(require_admin), Depends(limit_requests("calibration_export", 10, 60.0))],
)
async def export_fp_calibration_dataset() -> dict[str, Any]:
    """Export analyst-marked FALSE_POSITIVE alerts as labeled 'normal' rows for Fast Retrain."""
    fp_alerts = await get_false_positive_alerts_for_calibration()
    if not fp_alerts:
        raise HTTPException(
            status_code=400,
            detail="No FALSE_POSITIVE alerts recorded yet. Mark false alarms before calibrating.",
        )

    upload_dir = (DATA_DIR / "uploads").resolve()
    upload_dir.mkdir(parents=True, exist_ok=True)
    out_path = upload_dir / "fp_calibration.csv"
    fieldnames = list(ALL_FEATURES) + ["attack_type"]

    with out_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for alert in fp_alerts:
            feats = alert.get("flow_features") or {}
            row = {col: feats.get(col, 0) for col in ALL_FEATURES}
            row["attack_type"] = "normal"
            writer.writerow(row)

    return {
        "status": "exported",
        "filename": "fp_calibration.csv",
        "rows": len(fp_alerts),
    }


@router.get(
    "/api/alerts/{alert_id}/evidence.pcap",
    dependencies=[Depends(require_viewer), Depends(limit_requests("evidence_pcap", 30, 60.0))],
)
async def download_alert_evidence_pcap(alert_id: str) -> Response:
    """Export recent buffered raw packets for an alert's source IP as a Wireshark .pcap file."""
    try:
        clean_id = reject_control_chars(alert_id.strip(), "alert_id")
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if ".." in clean_id or "/" in clean_id or "\\" in clean_id:
        raise HTTPException(status_code=422, detail="Invalid alert_id.")

    alerts, _ = await query_alerts(limit=500, offset=0)
    match = next((a for a in alerts if str(a.get("id")) == clean_id), None)
    if match is None:
        raise HTTPException(status_code=404, detail="Alert not found.")

    src_ip = str(match.get("src_ip") or "")
    pcap_bytes = evidence_buffer.export_pcap_bytes(src_ip)
    if not pcap_bytes:
        raise HTTPException(
            status_code=404,
            detail="No buffered raw packets remain for this IP (evidence covers live/replayed packets in the last 15 min).",
        )

    safe_name = "".join(ch for ch in clean_id if ch.isalnum() or ch in ("-", "_"))[:40] or "alert"
    return Response(
        content=pcap_bytes,
        media_type="application/vnd.tcpdump.pcap",
        headers={"Content-Disposition": f'attachment; filename="nids_evidence_{safe_name}.pcap"'},
    )


@router.get("/api/models/drift", dependencies=[Depends(require_viewer)])
async def get_model_drift_report() -> dict[str, Any]:
    """Return live PSI feature-distribution drift health relative to training baseline."""
    return runtime.drift_monitor.get_report()


@router.get("/api/selftest/latest", dependencies=[Depends(require_viewer)])
async def get_latest_selftest() -> dict[str, Any]:
    """Return the latest Purple-Team self-test report or an empty placeholder."""
    if runtime.last_selftest_report is None:
        return {
            "score_pct": None,
            "passed": 0,
            "total": 0,
            "run_at": None,
            "results": [],
            "mitre_coverage": [
                {**entry, "state": "untested"} for entry in mitre_catalog()
            ],
        }
    return runtime.last_selftest_report


@router.post(
    "/api/selftest/run",
    dependencies=[Depends(require_admin), Depends(limit_requests("selftest_run", 10, 60.0))],
)
async def execute_selftest(user: AuthUser = Depends(require_admin)) -> dict[str, Any]:
    """Execute isolated Purple-Team detection self-test across all attack scenarios."""
    report = await runtime.run_selftest()
    await runtime.record_audit(
        actor=user.username,
        role=user.role,
        action="selftest_executed",
        target="detection_engine",
        details={"passed": report["passed"], "total": report["total"], "score_pct": report["score_pct"]},
    )
    return report


@router.get("/api/audit-logs")
async def get_audit_logs(
    limit: int = Query(default=100, ge=1, le=500),
    action: str | None = Query(default=None, max_length=64),
    user: AuthUser | None = Depends(get_optional_user),
) -> dict[str, Any]:
    """Return append-only admin audit trail (admin-only when auth is enabled)."""
    if is_auth_enabled():
        if user is None:
            raise HTTPException(status_code=401, detail="Authentication required.")
        if user.role != "admin":
            raise HTTPException(status_code=403, detail="Admin role required.")
    clean_action = reject_control_chars(action.strip(), "action") if action else None
    items = await query_audit_logs(limit=limit, action=clean_action)
    return {"items": items, "total": len(items)}


@router.get("/api/reports/posture.html", dependencies=[Depends(require_viewer)])
async def export_security_posture_report() -> Response:
    """Generate a print-ready, HTML-escaped Executive Security Posture & Audit Report."""
    import html as html_lib
    from backend.ml.benchmark import load_saved_benchmarks

    esc = html_lib.escape
    alerts, total_alerts = await query_alerts(limit=200, offset=0)
    blocks = await runtime.get_blocked_hosts()
    blocked_ips = {str(b["ip"]) for b in blocks}
    hosts = await get_host_profiles(blocked_ips=blocked_ips, limit=10)
    allowlist_items = await runtime.refresh_allowlist()
    calib = await get_calibration_summary()
    audit_items = await query_audit_logs(limit=15)
    selftest = runtime.last_selftest_report
    benchmarks = load_saved_benchmarks()
    rule_specs = runtime.rule_engine.get_rule_specs()
    sensors = runtime.get_sensors_snapshot()

    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for a in alerts:
        s = str(a.get("severity") or "LOW").upper()
        sev_counts[s] = sev_counts.get(s, 0) + 1

    fp_total = int(calib.get("false_positive_total") or 0)
    fp_rate = f"{(fp_total / total_alerts) * 100:.1f}%" if total_alerts > 0 else "0.0%"
    selftest_line = (
        f"{selftest['passed']}/{selftest['total']} ({selftest['score_pct']}%)"
        if selftest
        else "Not run yet"
    )

    def _pct(val: Any) -> str:
        return f"{float(val) * 100:.2f}%" if isinstance(val, (int, float)) else "—"

    def _num(val: Any) -> str:
        return f"{int(val):,}" if isinstance(val, (int, float)) else "—"

    def _auc(val: Any) -> str:
        return f"{float(val):.3f}" if isinstance(val, (int, float)) else "—"

    benchmark_rows = "".join(
        f"<tr>"
        f"<td><strong>{esc(str(b.get('dataset_name', '')))}</strong><div class='sub'>{esc(str(b.get('model_family', b.get('schema', ''))))}</div></td>"
        f"<td class='num'>{esc(_pct(b.get('binary_accuracy')))}</td>"
        f"<td class='num'>{esc(_pct(b.get('multiclass_f1')))}</td>"
        f"<td class='num'>{esc(_auc(b.get('roc_auc')))}</td>"
        f"<td class='num'>{esc(_pct(b.get('false_positive_rate')))}</td>"
        f"<td class='num'>{esc(_num(b.get('test_samples')))}</td>"
        f"</tr>"
        for b in benchmarks
    ) or "<tr><td colspan='6' class='muted'>No saved model metric artifacts found.</td></tr>"

    mitre_items = (selftest or {}).get("mitre_coverage") or []
    mitre_rows = "".join(
        f"<tr>"
        f"<td class='mono'>{esc(str(m.get('mitre_technique_id', '')))}</td>"
        f"<td>{esc(str(m.get('rule', '')))}</td>"
        f"<td><span class='badge badge-{esc(str(m.get('state', 'untested')).lower())}'>{esc(str(m.get('state', 'untested')).upper())}</span></td>"
        f"</tr>"
        for m in mitre_items
    ) or "<tr><td colspan='3' class='muted'>Run Purple-Team Self-Test in Alert History to populate MITRE coverage.</td></tr>"

    rule_rows = "".join(
        f"<tr><td class='mono'>{esc(str(r.get('rule', '')))}</td><td class='num mono'>{esc(str(r.get('threshold', '—')))} ({esc(str(r.get('window_sec', '—')))}s · hits {esc(str(r.get('hits', 0)))})</td></tr>"
        for r in rule_specs
    ) or "<tr><td colspan='2' class='muted'>Default thresholds active.</td></tr>"

    host_rows = "".join(
        f"<tr><td class='mono'>{esc(str(h['ip']))}</td><td>{esc(str(h['inferred_role']))}</td>"
        f"<td class='num mono'><strong>{esc(str(h['risk_score']))}/100</strong></td>"
        f"<td class='num mono'>{esc(str(h['alert_count']))}</td>"
        f"<td>{'CONTAINED' if h.get('is_blocked') else 'ACTIVE'}</td></tr>"
        for h in hosts
    ) or "<tr><td colspan='5' class='muted'>No hosts recorded yet.</td></tr>"

    alert_rows = "".join(
        f"<tr><td class='mono'>{esc(str(a.get('timestamp', ''))[:19])}</td>"
        f"<td><span class='sev sev-{esc(str(a.get('severity', 'LOW')).lower())}'>{esc(str(a.get('severity', '')))}</span></td>"
        f"<td class='mono'>{esc(str(a.get('src_ip', '')))}</td>"
        f"<td class='mono'>{esc(str(a.get('mitre_technique_id', '') or '—'))}</td>"
        f"<td>{esc(str(a.get('summary', '')))}</td></tr>"
        for a in alerts[:15]
    ) or "<tr><td colspan='5' class='muted'>No alerts recorded yet.</td></tr>"

    audit_rows = "".join(
        f"<tr><td class='mono'>{esc(str(x.get('timestamp', ''))[:19])}</td>"
        f"<td>{esc(str(x.get('actor', '')))} ({esc(str(x.get('role', '')))})</td>"
        f"<td class='mono'>{esc(str(x.get('action', '')))}</td>"
        f"<td class='mono'>{esc(str(x.get('target', '')))}</td></tr>"
        for x in audit_items
    ) or "<tr><td colspan='4' class='muted'>No audit entries recorded yet.</td></tr>"

    generated = esc(datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))
    mode_label = esc(str(runtime.mode).upper())
    packets_label = esc(f"{int(runtime.total_packets):,}")
    sensors_count = len(sensors)

    logo_svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100" width="38" height="38">'
        '<rect x="2" y="2" width="96" height="96" rx="22" fill="#0A0A0A" stroke="rgba(255,255,255,0.22)" stroke-width="2"/>'
        '<circle cx="50" cy="50" r="28" fill="none" stroke="#FFFFFF" stroke-width="11.5" stroke-dasharray="154 22" transform="rotate(-32 50 50)"/>'
        '<circle cx="50" cy="50" r="7.2" fill="#E6C280"/>'
        '</svg>'
    )

    doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>NIDS Sentinel — Security Posture &amp; Audit Report</title>
<style>
  :root {{
    --bg: #050505;
    --card: #0c0c0c;
    --border: rgba(255,255,255,0.14);
    --text: #e5e5e5;
    --muted: #8a8a8a;
    --brass: #e6c280;
    --red: #ef4444;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    font-family: 'Inter', system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    margin: 0;
    padding: 32px 24px 56px;
    line-height: 1.5;
  }}
  .wrap {{ max-width: 1020px; margin: 0 auto; }}
  header {{
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
    gap: 16px; border-bottom: 1px solid var(--border); padding-bottom: 20px; margin-bottom: 24px;
  }}
  .brand {{ display: flex; align-items: center; gap: 14px; }}
  .brand h1 {{ font-size: 22px; letter-spacing: -0.03em; margin: 0; color: #fff; }}
  .brand .dot {{ color: var(--brass); }}
  .meta {{ font-family: 'JetBrains Mono', ui-monospace, monospace; font-size: 11px; color: var(--muted); margin-top: 2px; }}
  .print-btn {{
    font-family: 'JetBrains Mono', ui-monospace, monospace;
    font-size: 12px; font-weight: 700;
    background: #fff; color: #050505;
    border: 1px solid #fff; border-radius: 4px;
    padding: 9px 16px; cursor: pointer;
  }}
  .kpis {{ display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 10px; margin-bottom: 26px; }}
  .kpi {{ background: var(--card); border: 1px solid var(--border); border-radius: 4px; padding: 14px; }}
  .kpi.hero {{ background: #fff; color: #050505; border-color: #fff; }}
  .kpi .lbl {{ font-family: 'JetBrains Mono', ui-monospace, monospace; font-size: 10px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); }}
  .kpi.hero .lbl {{ color: #404040; }}
  .kpi .val {{ font-family: 'JetBrains Mono', ui-monospace, monospace; font-size: 22px; font-weight: 700; color: #fff; margin-top: 6px; }}
  .kpi.hero .val {{ color: #050505; }}
  .kpi .sub {{ font-size: 11px; color: var(--muted); margin-top: 2px; }}
  h2 {{
    font-size: 14px; letter-spacing: -0.01em; text-transform: uppercase;
    color: #fff; margin: 26px 0 10px; padding-bottom: 6px;
    border-bottom: 1px solid var(--border);
  }}
  .split {{ display: grid; grid-template-columns: 1.25fr 0.75fr; gap: 16px; }}
  table {{ width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--border); border-radius: 4px; overflow: hidden; font-size: 12px; }}
  th, td {{ border-bottom: 1px solid var(--border); text-align: left; padding: 8px 10px; vertical-align: top; }}
  th {{ font-family: 'JetBrains Mono', ui-monospace, monospace; font-size: 10px; text-transform: uppercase; letter-spacing: 0.07em; color: var(--muted); background: #101010; }}
  tr:last-child td {{ border-bottom: none; }}
  .num {{ text-align: right; font-variant-numeric: tabular-nums; }}
  .mono {{ font-family: 'JetBrains Mono', ui-monospace, monospace; font-size: 11px; }}
  .sub {{ font-size: 10px; color: var(--muted); margin-top: 1px; }}
  .muted {{ color: var(--muted); font-style: italic; }}
  .sev {{ font-family: 'JetBrains Mono', ui-monospace, monospace; font-size: 10px; font-weight: 700; padding: 2px 6px; border-radius: 3px; border: 1px solid var(--border); }}
  .sev-critical {{ color: #fca5a5; border-color: rgba(239,68,68,0.5); background: rgba(239,68,68,0.12); }}
  .sev-high {{ color: var(--brass); border-color: rgba(230,194,128,0.48); background: rgba(230,194,128,0.10); }}
  .badge {{ font-family: 'JetBrains Mono', ui-monospace, monospace; font-size: 10px; font-weight: 700; padding: 2px 6px; border-radius: 3px; border: 1px solid var(--border); }}
  .badge-verified {{ color: var(--brass); border-color: rgba(230,194,128,0.48); }}
  footer {{ margin-top: 32px; padding-top: 12px; border-top: 1px solid var(--border); font-family: 'JetBrains Mono', ui-monospace, monospace; font-size: 10px; color: var(--muted); display: flex; justify-content: space-between; }}
  @media (max-width: 760px) {{
    .kpis {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
    .split {{ grid-template-columns: 1fr; }}
  }}
  @media print {{
    body {{ background: #ffffff !important; color: #0f172a !important; padding: 0; font-size: 11px; }}
    .print-btn {{ display: none !important; }}
    header {{ border-bottom-color: #cbd5e1; }}
    .brand h1, h2, .kpi .val, .kpi.hero .val {{ color: #0a0a0a !important; }}
    .kpi, .kpi.hero, table {{ background: #ffffff !important; border-color: #cbd5e1 !important; }}
    th {{ background: #f1f5f9 !important; color: #334155 !important; border-bottom-color: #cbd5e1 !important; }}
    td {{ border-bottom-color: #e2e8f0 !important; }}
    .sev-critical {{ color: #b91c1c !important; border-color: #fca5a5 !important; background: #fef2f2 !important; }}
    .sev-high, .badge-verified {{ color: #92400e !important; border-color: #fcd34d !important; background: #fffbeb !important; }}
    table, .kpis {{ break-inside: avoid; }}
  }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      {logo_svg}
      <div>
        <h1>NIDS SENTINEL<span class="dot">.</span> Security Posture Report</h1>
        <div class="meta">GENERATED {generated} · MODE {mode_label} · SENSORS {sensors_count}</div>
      </div>
    </div>
    <button class="print-btn" onclick="window.print()">Print / Save as PDF</button>
  </header>

  <section class="kpis">
    <div class="kpi hero"><div class="lbl">Packets Inspected</div><div class="val">{packets_label}</div><div class="sub">Active session</div></div>
    <div class="kpi"><div class="lbl">Stored Alerts</div><div class="val">{total_alerts:,}</div><div class="sub">FP Rate: {esc(fp_rate)}</div></div>
    <div class="kpi"><div class="lbl">Critical / High</div><div class="val">{sev_counts['CRITICAL']} / {sev_counts['HIGH']}</div><div class="sub">Med {sev_counts['MEDIUM']} · Low {sev_counts['LOW']}</div></div>
    <div class="kpi"><div class="lbl">Contained / Allowlist</div><div class="val">{len(blocks)} / {len(allowlist_items)}</div><div class="sub">Active controls</div></div>
    <div class="kpi"><div class="lbl">Coverage Self-Test</div><div class="val" style="font-size:15px;">{esc(selftest_line)}</div><div class="sub">Purple-team check</div></div>
  </section>

  <h2>Model Accuracy &amp; Generalization (Live &amp; Saved Benchmarks)</h2>
  <table>
    <thead><tr><th>Dataset</th><th class="num">Binary Acc</th><th class="num">Weighted F1</th><th class="num">AUC</th><th class="num">FPR</th><th class="num">Test Rows</th></tr></thead>
    <tbody>{benchmark_rows}</tbody>
  </table>

  <div class="split">
    <div>
      <h2>MITRE ATT&amp;CK Detection Coverage</h2>
      <table>
        <thead><tr><th>Technique</th><th>Rule</th><th>State</th></tr></thead>
        <tbody>{mitre_rows}</tbody>
      </table>
    </div>
    <div>
      <h2>Active Rule Thresholds</h2>
      <table>
        <thead><tr><th>Parameter</th><th class="num">Value</th></tr></thead>
        <tbody>{rule_rows}</tbody>
      </table>
    </div>
  </div>

  <h2>Top Risky Hosts</h2>
  <table>
    <thead><tr><th>IP Address</th><th>Inferred Role</th><th class="num">Risk Score</th><th class="num">Alerts</th><th>Status</th></tr></thead>
    <tbody>{host_rows}</tbody>
  </table>

  <h2>Top 15 Recent Alerts (Sanitized)</h2>
  <table>
    <thead><tr><th>UTC Time</th><th>Severity</th><th>Source IP</th><th>MITRE</th><th>Summary</th></tr></thead>
    <tbody>{alert_rows}</tbody>
  </table>

  <h2>Recent Admin Audit Trail</h2>
  <table>
    <thead><tr><th>UTC Time</th><th>Actor</th><th>Action</th><th>Target</th></tr></thead>
    <tbody>{audit_rows}</tbody>
  </table>

  <footer>
    <span>NIDS SENTINEL · AUTOMATED COMPLIANCE &amp; POSTURE EXPORT</span>
    <span>ALL METRICS SOURCED LIVE FROM LOCAL ENGINE &amp; SAVED ARTIFACTS</span>
  </footer>
</div>
</body>
</html>"""
    return Response(
        content=doc,
        media_type="text/html; charset=utf-8",
        headers={"Content-Disposition": 'inline; filename="nids_posture_report.html"'},
    )


class WebhookConfigPatch(BaseModel):
    url: str | None = Field(default=None, max_length=500)
    format: str | None = Field(default=None, max_length=20)
    min_severity: str | None = Field(default=None, max_length=16)
    enabled: bool | None = None


@router.get("/api/webhooks/config", dependencies=[Depends(require_viewer)])
async def get_webhook_config() -> dict[str, Any]:
    """Return masked alert webhook configuration safe for UI display."""
    from backend.api.webhook_store import get_public_webhook_config

    return get_public_webhook_config()


@router.patch(
    "/api/webhooks/config",
    dependencies=[Depends(require_admin), Depends(limit_requests("webhook_config", 20, 60.0))],
)
async def update_webhook_config(payload: WebhookConfigPatch) -> dict[str, Any]:
    """Validate and persist alert webhook settings with SSRF protection."""
    from backend.api.webhook_store import save_webhook_config

    try:
        return save_webhook_config(
            url=payload.url,
            fmt=payload.format,
            min_severity=payload.min_severity,
            enabled=payload.enabled,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post(
    "/api/webhooks/test",
    dependencies=[Depends(require_admin), Depends(limit_requests("webhook_test", 10, 60.0))],
)
@router.post(
    "/api/integrations/webhook/test",
    dependencies=[Depends(require_admin), Depends(limit_requests("webhook_test", 10, 60.0))],
)
async def send_test_webhook() -> dict[str, Any]:
    """Dispatch a safe synthetic test alert using the active webhook configuration and return status + latency."""
    import httpx
    import time
    from backend.api.webhook_store import get_effective_webhook_config

    cfg = get_effective_webhook_config()
    url = cfg["url"]
    if not url:
        raise HTTPException(
            status_code=400,
            detail="No webhook URL configured yet. Save a Slack, Discord, or HTTPS endpoint first.",
        )
    fmt = cfg["format"]
    sample_alert = {
        "id": "webhook-test",
        "severity": "HIGH",
        "attack_family": "Probe",
        "rule_triggered": "PORT_SCAN",
        "mitre_technique_id": "T1046",
        "src_ip": "203.0.113.77",
        "dst_ip": "10.0.1.10",
        "dst_port": 443,
        "summary": "NIDS Sentinel webhook integration connectivity test.",
    }
    payload = (
        {
            "event": "nids_alert_test",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            **sample_alert,
        }
        if fmt == "generic"
        else format_webhook_payload(sample_alert, fmt=fmt)
    )
    started = time.monotonic()
    try:
        async with httpx.AsyncClient(timeout=6.0) as client:
            resp = await client.post(url, json=payload)
        latency_ms = round((time.monotonic() - started) * 1000.0, 1)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Webhook dispatch failed: {exc}") from exc
    return {
        "status": "sent" if 200 <= resp.status_code < 300 else "error",
        "http_status": resp.status_code,
        "latency_ms": latency_ms,
        "format": fmt,
    }


@router.websocket("/ws/alerts")
async def alerts_websocket(websocket: WebSocket) -> None:
    """Stream real-time alerts and 1-second telemetry stats over WebSocket."""
    user = authenticate_websocket(websocket)
    if user is None:
        await websocket.close(code=1008, reason="Unauthorized or disallowed origin.")
        return
    if not await runtime.ws_manager.connect(websocket):
        return
    try:
        owner_scope = user.owner_id if user.role == "client" else None
        recent_alerts, _ = await query_alerts(limit=50, offset=0, owner_id=owner_scope)
        await runtime.ws_manager.send_personal(
            websocket,
            {
                "type": "snapshot",
                "alerts": recent_alerts,
                "stats": runtime.current_stat,
            },
        )
        while True:
            msg = await websocket.receive_text()
            if len(msg) > MAX_WS_FRAME_BYTES:
                await runtime.ws_manager.send_personal(
                    websocket,
                    {"type": "error", "detail": "WebSocket frame exceeds size limit."},
                )
    except WebSocketDisconnect:
        await runtime.ws_manager.disconnect(websocket)
    except Exception:
        await runtime.ws_manager.disconnect(websocket)


@router.websocket("/ws/telemetry")
async def telemetry_websocket(websocket: WebSocket) -> None:
    """Stream 5-stage NIDS pipeline node telemetry and handle strictly validated commands."""
    user = authenticate_websocket(websocket)
    if user is None:
        await websocket.close(code=1008, reason="Unauthorized or disallowed origin.")
        return
    if not await runtime.telemetry_ws_manager.connect(websocket):
        return
    try:
        await runtime.telemetry_ws_manager.send_personal(
            websocket,
            runtime.get_telemetry_snapshot(),
        )
        while True:
            raw_text = await websocket.receive_text()
            if len(raw_text.encode("utf-8", errors="ignore")) > MAX_WS_FRAME_BYTES:
                await runtime.telemetry_ws_manager.send_personal(
                    websocket,
                    {"type": "telemetry_error", "detail": "WebSocket frame exceeds max size."},
                )
                continue
            try:
                cmd = TelemetryCommand.model_validate_json(raw_text)
            except PydanticValidationError:
                await runtime.telemetry_ws_manager.send_personal(
                    websocket,
                    {"type": "telemetry_error", "detail": "Invalid telemetry command payload."},
                )
                continue

            if cmd.action == "inject":
                if is_auth_enabled() and (not user.authenticated or user.role != "admin"):
                    await runtime.telemetry_ws_manager.send_personal(
                        websocket,
                        {"type": "telemetry_error", "detail": "Admin role required to inject telemetry bursts."},
                    )
                    continue
                if not cmd.scenario:
                    await runtime.telemetry_ws_manager.send_personal(
                        websocket,
                        {"type": "telemetry_error", "detail": "Scenario is required for inject action."},
                    )
                    continue
                try:
                    await runtime.inject_telemetry_burst(cmd.scenario)
                except (ValidationError, ValueError) as exc:
                    await runtime.telemetry_ws_manager.send_personal(
                        websocket,
                        {"type": "telemetry_error", "detail": str(exc)},
                    )
            elif cmd.action == "ping":
                await runtime.telemetry_ws_manager.send_personal(
                    websocket,
                    {"type": "pong"},
                )
    except WebSocketDisconnect:
        await runtime.telemetry_ws_manager.disconnect(websocket)
    except Exception:
        await runtime.telemetry_ws_manager.disconnect(websocket)
