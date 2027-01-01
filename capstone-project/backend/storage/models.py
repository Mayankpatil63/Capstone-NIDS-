"""SQLAlchemy ORM models for Alert and TrafficStat persistence."""

from __future__ import annotations

from typing import Any

from sqlalchemy import JSON, Float, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    """Declarative base for NIDS-Sentinel ORM models."""


class AlertModel(Base):
    """Persisted intrusion detection alert."""

    __tablename__ = "alerts"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    timestamp: Mapped[str] = mapped_column(String(64), index=True)
    src_ip: Mapped[str] = mapped_column(String(64), index=True)
    dst_ip: Mapped[str] = mapped_column(String(64), index=True)
    src_port: Mapped[int] = mapped_column(Integer)
    dst_port: Mapped[int] = mapped_column(Integer)
    protocol: Mapped[str] = mapped_column(String(16))
    service: Mapped[str] = mapped_column(String(32))
    severity: Mapped[str] = mapped_column(String(16), index=True)
    attack_family: Mapped[str] = mapped_column(String(32), index=True)
    rule_triggered: Mapped[str | None] = mapped_column(String(64), nullable=True)
    detection_source: Mapped[str] = mapped_column(
        String(24),
        default="ml_suspicion",
        server_default="ml_suspicion",
        index=True,
    )
    ml_prediction: Mapped[str] = mapped_column(String(32))
    ml_confidence: Mapped[float] = mapped_column(Float)
    anomaly_score: Mapped[float] = mapped_column(Float)
    cnn_confidence: Mapped[float] = mapped_column(Float)
    source_mode: Mapped[str] = mapped_column(String(16))
    sensor_id: Mapped[str] = mapped_column(
        String(64),
        default="local-sensor",
        server_default="local-sensor",
        index=True,
    )
    owner_id: Mapped[str] = mapped_column(
        String(64),
        default="admin",
        server_default="admin",
        index=True,
    )
    alert_status: Mapped[str] = mapped_column(
        String(24),
        default="OPEN",
        server_default="OPEN",
        index=True,
    )
    reputation_label: Mapped[str] = mapped_column(
        String(32),
        default="unknown",
        server_default="unknown",
    )
    reputation_provider: Mapped[str] = mapped_column(
        String(64),
        default="Unclassified Public IP",
        server_default="Unclassified Public IP",
    )
    mitre_tactic: Mapped[str] = mapped_column(
        String(64),
        default="",
        server_default="",
    )
    mitre_technique_id: Mapped[str] = mapped_column(
        String(24),
        default="",
        server_default="",
    )
    mitre_technique_name: Mapped[str] = mapped_column(
        String(128),
        default="",
        server_default="",
    )
    process_pid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    process_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    process_exe: Mapped[str | None] = mapped_column(String(256), nullable=True)
    summary: Mapped[str] = mapped_column(Text)
    explanation_reasons: Mapped[list[str]] = mapped_column(JSON, default=list)
    remediation_steps: Mapped[list[str]] = mapped_column(JSON, default=list)
    flow_features: Mapped[dict[str, Any]] = mapped_column(JSON)

    def to_dict(self) -> dict[str, Any]:
        """Serialize ORM row into the canonical API/WebSocket alert dictionary."""
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "service": self.service,
            "severity": self.severity,
            "attack_family": self.attack_family,
            "rule_triggered": self.rule_triggered,
            "detection_source": self.detection_source or ("rule_confirmed" if self.rule_triggered else "ml_suspicion"),
            "ml_prediction": self.ml_prediction,
            "ml_confidence": self.ml_confidence,
            "anomaly_score": self.anomaly_score,
            "cnn_confidence": self.cnn_confidence,
            "source_mode": self.source_mode,
            "sensor_id": self.sensor_id or "local-sensor",
            "owner_id": self.owner_id or "admin",
            "alert_status": self.alert_status or "OPEN",
            "reputation_label": self.reputation_label or "unknown",
            "reputation_provider": self.reputation_provider or "Unclassified Public IP",
            "mitre_tactic": self.mitre_tactic or "",
            "mitre_technique_id": self.mitre_technique_id or "",
            "mitre_technique_name": self.mitre_technique_name or "",
            "process_pid": self.process_pid,
            "process_name": self.process_name,
            "process_exe": self.process_exe,
            "summary": self.summary,
            "explanation_reasons": list(self.explanation_reasons or []),
            "remediation_steps": list(self.remediation_steps or []),
            "flow_features": self.flow_features,
        }


class AllowlistRuleModel(Base):
    """Persisted allowlist rule suppressing alerts for trusted endpoints."""

    __tablename__ = "allowlist_rules"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    src_ip: Mapped[str] = mapped_column(String(64), index=True)
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    attack_family: Mapped[str | None] = mapped_column(String(32), nullable=True)
    reason: Mapped[str] = mapped_column(String(256))
    created_at: Mapped[str] = mapped_column(String(64), index=True)

    def to_dict(self) -> dict[str, Any]:
        """Serialize allowlist ORM row into a JSON-safe dictionary."""
        return {
            "id": self.id,
            "src_ip": self.src_ip,
            "dst_port": self.dst_port,
            "attack_family": self.attack_family,
            "reason": self.reason,
            "created_at": self.created_at,
        }


class BlockedHostModel(Base):
    """Persisted reversible active-response firewall containment record."""

    __tablename__ = "blocked_hosts"

    ip: Mapped[str] = mapped_column(String(64), primary_key=True)
    mode: Mapped[str] = mapped_column(String(16), default="dry_run")
    duration_minutes: Mapped[int] = mapped_column(Integer, default=15)
    reason: Mapped[str] = mapped_column(String(256))
    created_at: Mapped[str] = mapped_column(String(64), index=True)
    expires_at: Mapped[str] = mapped_column(String(64), index=True)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "mode": self.mode,
            "duration_minutes": self.duration_minutes,
            "reason": self.reason,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
        }


class AuditLogModel(Base):
    """Append-only immutable audit log for security-sensitive admin actions."""

    __tablename__ = "audit_logs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    timestamp: Mapped[str] = mapped_column(String(64), index=True)
    actor: Mapped[str] = mapped_column(String(64), index=True)
    role: Mapped[str] = mapped_column(String(24))
    action: Mapped[str] = mapped_column(String(64), index=True)
    target: Mapped[str] = mapped_column(String(128), default="")
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "actor": self.actor,
            "role": self.role,
            "action": self.action,
            "target": self.target,
            "details": dict(self.details or {}),
        }


class UserAccountModel(Base):
    """Registered client or admin account for multi-tenant isolation."""

    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(256))
    role: Mapped[str] = mapped_column(String(24), default="client")
    created_at: Mapped[str] = mapped_column(String(64))

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "username": self.username,
            "role": self.role,
            "created_at": self.created_at,
        }


class SensorKeyModel(Base):
    """Hashed per-sensor API key scoped strictly to one sensor_id and owner_id."""

    __tablename__ = "sensor_keys"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    sensor_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    owner_id: Mapped[str] = mapped_column(String(64), default="admin", index=True)
    key_prefix: Mapped[str] = mapped_column(String(16))
    key_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    revoked: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[str] = mapped_column(String(64))
    last_used_at: Mapped[str | None] = mapped_column(String(64), nullable=True)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "sensor_id": self.sensor_id,
            "owner_id": self.owner_id,
            "key_prefix": self.key_prefix,
            "revoked": bool(self.revoked),
            "created_at": self.created_at,
            "last_used_at": self.last_used_at,
        }


class TrafficStatModel(Base):
    """Persisted 1-second traffic telemetry snapshot."""

    __tablename__ = "traffic_stats"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[str] = mapped_column(String(64), index=True)
    packets_per_sec: Mapped[float] = mapped_column(Float)
    bytes_per_sec: Mapped[float] = mapped_column(Float)
    total_packets: Mapped[int] = mapped_column(Integer)
    total_alerts: Mapped[int] = mapped_column(Integer)
    critical_count: Mapped[int] = mapped_column(Integer)
    high_count: Mapped[int] = mapped_column(Integer)
    medium_count: Mapped[int] = mapped_column(Integer)
    low_count: Mapped[int] = mapped_column(Integer)
    active_mode: Mapped[str] = mapped_column(String(16))
    scenario: Mapped[str] = mapped_column(String(32))

    def to_dict(self) -> dict[str, Any]:
        """Serialize ORM row into the API/WebSocket TrafficStat dictionary."""
        return {
            "timestamp": self.timestamp,
            "packets_per_sec": self.packets_per_sec,
            "bytes_per_sec": self.bytes_per_sec,
            "total_packets": self.total_packets,
            "total_alerts": self.total_alerts,
            "active_threats": self.total_alerts,
            "flagged_ips": 0,
            "avg_model_confidence": 0.0,
            "critical_count": self.critical_count,
            "high_count": self.high_count,
            "medium_count": self.medium_count,
            "low_count": self.low_count,
            "severity_counts": {
                "CRITICAL": self.critical_count,
                "HIGH": self.high_count,
                "MEDIUM": self.medium_count,
                "LOW": self.low_count,
            },
            "family_counts": {},
            "active_mode": self.active_mode,
            "capture_mode": self.active_mode,
            "scenario": self.scenario,
            "simulation_scenario": self.scenario,
        }
