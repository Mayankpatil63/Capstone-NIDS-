"""Async SQLAlchemy engine, session factory, and CRUD helpers for SQLite."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
from typing import Any

from sqlalchemy import delete, func, or_, select, text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from backend.api.validation import (
    escape_like_pattern,
    sanitize_search_query,
    validate_severity_param,
)
from backend.storage.models import (
    AlertModel,
    AllowlistRuleModel,
    AuditLogModel,
    Base,
    BlockedHostModel,
    SensorKeyModel,
    TrafficStatModel,
    UserAccountModel,
)

DEFAULT_DB_PATH: Path = Path(__file__).resolve().parent.parent / "nids_sentinel.db"

_engine: AsyncEngine | None = None
_session_factory: async_sessionmaker[AsyncSession] | None = None
_current_db_url: str | None = None


def get_db_url() -> str:
    """Resolve the active async SQLAlchemy database URL."""
    env_url = os.environ.get("NIDS_DB_URL")
    if env_url:
        return env_url
    return f"sqlite+aiosqlite:///{DEFAULT_DB_PATH.as_posix()}"


def get_engine() -> AsyncEngine:
    """Return the active AsyncEngine, recreating it if NIDS_DB_URL changed."""
    global _engine, _session_factory, _current_db_url
    target_url = get_db_url()
    if _engine is None or _current_db_url != target_url:
        _engine = create_async_engine(target_url, echo=False, future=True)
        _session_factory = async_sessionmaker(_engine, expire_on_commit=False)
        _current_db_url = target_url
    return _engine


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    """Return the active async_sessionmaker bound to the current engine."""
    get_engine()
    assert _session_factory is not None
    return _session_factory


async def init_db() -> None:
    """Create database tables and apply lightweight additive migrations."""
    engine = get_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        if engine.url.get_backend_name() == "sqlite":
            cols = (await conn.execute(text("PRAGMA table_info(alerts)"))).fetchall()
            col_names = {row[1] for row in cols}
            if "alert_status" not in col_names:
                await conn.execute(
                    text("ALTER TABLE alerts ADD COLUMN alert_status VARCHAR(24) NOT NULL DEFAULT 'OPEN'")
                )
            if "explanation_reasons" not in col_names:
                await conn.execute(
                    text("ALTER TABLE alerts ADD COLUMN explanation_reasons JSON NOT NULL DEFAULT '[]'")
                )
            if "remediation_steps" not in col_names:
                await conn.execute(
                    text("ALTER TABLE alerts ADD COLUMN remediation_steps JSON NOT NULL DEFAULT '[]'")
                )
            if "sensor_id" not in col_names:
                await conn.execute(
                    text("ALTER TABLE alerts ADD COLUMN sensor_id VARCHAR(64) NOT NULL DEFAULT 'local-sensor'")
                )
            for col_name, ddl in (
                ("reputation_label", "ALTER TABLE alerts ADD COLUMN reputation_label VARCHAR(32) NOT NULL DEFAULT 'unknown'"),
                ("reputation_provider", "ALTER TABLE alerts ADD COLUMN reputation_provider VARCHAR(64) NOT NULL DEFAULT 'Unclassified Public IP'"),
                ("mitre_tactic", "ALTER TABLE alerts ADD COLUMN mitre_tactic VARCHAR(64) NOT NULL DEFAULT ''"),
                ("mitre_technique_id", "ALTER TABLE alerts ADD COLUMN mitre_technique_id VARCHAR(24) NOT NULL DEFAULT ''"),
                ("mitre_technique_name", "ALTER TABLE alerts ADD COLUMN mitre_technique_name VARCHAR(128) NOT NULL DEFAULT ''"),
                ("process_pid", "ALTER TABLE alerts ADD COLUMN process_pid INTEGER"),
                ("process_name", "ALTER TABLE alerts ADD COLUMN process_name VARCHAR(64)"),
                ("process_exe", "ALTER TABLE alerts ADD COLUMN process_exe VARCHAR(256)"),
                ("owner_id", "ALTER TABLE alerts ADD COLUMN owner_id VARCHAR(64) NOT NULL DEFAULT 'admin'"),
                ("detection_source", "ALTER TABLE alerts ADD COLUMN detection_source VARCHAR(24) NOT NULL DEFAULT 'ml_suspicion'"),
            ):
                if col_name not in col_names:
                    await conn.execute(text(ddl))


async def close_db() -> None:
    """Dispose the active database engine."""
    global _engine, _session_factory, _current_db_url
    if _engine is not None:
        await _engine.dispose()
    _engine = None
    _session_factory = None
    _current_db_url = None


async def insert_alerts(alerts: list[dict[str, Any]]) -> None:
    """Persist a batch of alert dictionaries."""
    if not alerts:
        return
    factory = get_session_factory()
    async with factory() as session:
        rows = [AlertModel(**alert) for alert in alerts]
        session.add_all(rows)
        await session.commit()


async def insert_traffic_stat(stat: dict[str, Any]) -> None:
    """Persist a single TrafficStat snapshot."""
    factory = get_session_factory()
    async with factory() as session:
        model_fields = {
            col.name for col in TrafficStatModel.__table__.columns if col.name != "id"
        }
        filtered = {k: v for k, v in stat.items() if k in model_fields}
        session.add(TrafficStatModel(**filtered))
        await session.commit()


def _apply_alert_filters(
    stmt: Any,
    severity: str | None = None,
    search: str | None = None,
    sensor_id: str | None = None,
    owner_id: str | None = None,
) -> Any:
    clean_severity = validate_severity_param(severity)
    if clean_severity:
        stmt = stmt.where(AlertModel.severity == clean_severity)
    if sensor_id:
        stmt = stmt.where(AlertModel.sensor_id == sensor_id)
    if owner_id:
        stmt = stmt.where(AlertModel.owner_id == owner_id)
    clean_search = sanitize_search_query(search)
    if clean_search:
        escaped = escape_like_pattern(clean_search)
        term = f"%{escaped}%"
        stmt = stmt.where(
            or_(
                AlertModel.src_ip.ilike(term, escape="\\"),
                AlertModel.dst_ip.ilike(term, escape="\\"),
                AlertModel.attack_family.ilike(term, escape="\\"),
                AlertModel.rule_triggered.ilike(term, escape="\\"),
                AlertModel.service.ilike(term, escape="\\"),
                AlertModel.summary.ilike(term, escape="\\"),
            )
        )
    return stmt


async def query_alerts(
    severity: str | None = None,
    limit: int = 50,
    offset: int = 0,
    search: str | None = None,
    sensor_id: str | None = None,
    owner_id: str | None = None,
) -> tuple[list[dict[str, Any]], int]:
    """Query alerts ordered newest-first with total matching count."""
    factory = get_session_factory()
    async with factory() as session:
        count_stmt = _apply_alert_filters(
            select(func.count()).select_from(AlertModel),
            severity=severity,
            search=search,
            sensor_id=sensor_id,
            owner_id=owner_id,
        )
        total = int((await session.execute(count_stmt)).scalar_one() or 0)

        items_stmt = _apply_alert_filters(
            select(AlertModel),
            severity=severity,
            search=search,
            sensor_id=sensor_id,
            owner_id=owner_id,
        )
        items_stmt = (
            items_stmt.order_by(AlertModel.timestamp.desc())
            .offset(max(0, offset))
            .limit(max(1, limit))
        )
        rows = (await session.execute(items_stmt)).scalars().all()
        return [row.to_dict() for row in rows], total


async def get_severity_counts() -> dict[str, int]:
    """Return total alert counts broken down by severity."""
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "TOTAL": 0}
    factory = get_session_factory()
    async with factory() as session:
        stmt = select(AlertModel.severity, func.count()).group_by(AlertModel.severity)
        rows = (await session.execute(stmt)).all()
        for sev, cnt in rows:
            key = str(sev).upper()
            if key in counts:
                counts[key] = int(cnt)
            counts["TOTAL"] += int(cnt)
    return counts


async def get_alert_summary_stats() -> dict[str, Any]:
    """Hydrate distinct flagged IPs, attack family counts, and confidence sum from SQLite."""
    factory = get_session_factory()
    async with factory() as session:
        ip_stmt = select(AlertModel.src_ip).distinct()
        flagged_ips = {str(row[0]) for row in (await session.execute(ip_stmt)).all() if row[0]}

        fam_stmt = select(AlertModel.attack_family, func.count()).group_by(AlertModel.attack_family)
        family_counts = {
            str(fam): int(cnt) for fam, cnt in (await session.execute(fam_stmt)).all() if fam
        }

        conf_stmt = select(
            func.coalesce(func.sum(AlertModel.ml_confidence), 0.0),
            func.count(AlertModel.ml_confidence),
        ).where(AlertModel.ml_confidence > 0)
        conf_sum, conf_count = (await session.execute(conf_stmt)).one()

        return {
            "flagged_ips": flagged_ips,
            "family_counts": family_counts,
            "confidence_sum": float(conf_sum or 0.0),
            "confidence_count": int(conf_count or 0),
        }


async def clear_alerts() -> int:
    """Delete all alerts from SQLite and return the number of deleted rows."""
    factory = get_session_factory()
    async with factory() as session:
        res = await session.execute(delete(AlertModel))
        await session.commit()
        return int(res.rowcount or 0)


async def query_recent_stats(limit: int = 60) -> list[dict[str, Any]]:
    """Fetch the most recent TrafficStat snapshots in chronological order."""
    factory = get_session_factory()
    async with factory() as session:
        stmt = (
            select(TrafficStatModel)
            .order_by(TrafficStatModel.id.desc())
            .limit(max(1, limit))
        )
        rows = (await session.execute(stmt)).scalars().all()
        return [row.to_dict() for row in reversed(rows)]


async def prune_old_records(
    stat_retention_hours: int = 72,
    alert_retention_days: int = 30,
) -> dict[str, int]:
    """Delete expired TrafficStat and Alert rows to bound database growth."""
    deleted_stats = 0
    deleted_alerts = 0
    now = datetime.now(timezone.utc)
    factory = get_session_factory()
    async with factory() as session:
        if stat_retention_hours > 0:
            stat_cutoff = (now - timedelta(hours=stat_retention_hours)).isoformat()
            res_stats = await session.execute(
                delete(TrafficStatModel).where(TrafficStatModel.timestamp < stat_cutoff)
            )
            deleted_stats = int(res_stats.rowcount or 0)
        if alert_retention_days > 0:
            alert_cutoff = (now - timedelta(days=alert_retention_days)).isoformat()
            res_alerts = await session.execute(
                delete(AlertModel).where(AlertModel.timestamp < alert_cutoff)
            )
            deleted_alerts = int(res_alerts.rowcount or 0)
        if deleted_stats or deleted_alerts:
            await session.commit()
    return {"stats_deleted": deleted_stats, "alerts_deleted": deleted_alerts}


async def update_alert_status(alert_id: str, status: str) -> dict[str, Any] | None:
    """Update analyst triage status on a persisted alert."""
    factory = get_session_factory()
    async with factory() as session:
        row = await session.get(AlertModel, alert_id)
        if row is None:
            return None
        row.alert_status = status
        await session.commit()
        await session.refresh(row)
        return row.to_dict()


async def list_allowlist_rules() -> list[dict[str, Any]]:
    """Return all allowlist suppression rules ordered newest-first."""
    factory = get_session_factory()
    async with factory() as session:
        stmt = select(AllowlistRuleModel).order_by(AllowlistRuleModel.created_at.desc())
        rows = (await session.execute(stmt)).scalars().all()
        return [row.to_dict() for row in rows]


async def create_allowlist_rule(rule: dict[str, Any]) -> dict[str, Any]:
    """Persist a new allowlist suppression rule."""
    factory = get_session_factory()
    async with factory() as session:
        row = AllowlistRuleModel(**rule)
        session.add(row)
        await session.commit()
        return row.to_dict()


async def delete_allowlist_rule(rule_id: str) -> bool:
    """Delete an allowlist rule by ID, returning True if a row was removed."""
    factory = get_session_factory()
    async with factory() as session:
        res = await session.execute(
            delete(AllowlistRuleModel).where(AllowlistRuleModel.id == rule_id)
        )
        await session.commit()
        return bool(res.rowcount and res.rowcount > 0)


async def list_blocked_hosts() -> list[dict[str, Any]]:
    """Return active blocked host containment rules ordered newest-first."""
    factory = get_session_factory()
    async with factory() as session:
        stmt = select(BlockedHostModel).order_by(BlockedHostModel.created_at.desc())
        rows = (await session.execute(stmt)).scalars().all()
        return [row.to_dict() for row in rows]


async def upsert_blocked_host(record: dict[str, Any]) -> dict[str, Any]:
    """Insert or update a blocked host containment record."""
    factory = get_session_factory()
    async with factory() as session:
        existing = await session.get(BlockedHostModel, record["ip"])
        if existing is not None:
            for key, val in record.items():
                setattr(existing, key, val)
            row = existing
        else:
            row = BlockedHostModel(**record)
            session.add(row)
        await session.commit()
        await session.refresh(row)
        return row.to_dict()


async def delete_blocked_host(ip_str: str) -> dict[str, Any] | None:
    """Delete a blocked host record by IP and return the removed dict or None."""
    factory = get_session_factory()
    async with factory() as session:
        row = await session.get(BlockedHostModel, ip_str)
        if row is None:
            return None
        data = row.to_dict()
        await session.delete(row)
        await session.commit()
        return data


async def pop_expired_blocks() -> list[dict[str, Any]]:
    """Remove and return expired containment records."""
    now_iso = datetime.now(timezone.utc).isoformat()
    factory = get_session_factory()
    async with factory() as session:
        stmt = select(BlockedHostModel).where(BlockedHostModel.expires_at <= now_iso)
        rows = (await session.execute(stmt)).scalars().all()
        if not rows:
            return []
        expired = [row.to_dict() for row in rows]
        for row in rows:
            await session.delete(row)
        await session.commit()
        return expired


async def get_host_profiles(
    blocked_ips: set[str] | None = None,
    limit: int = 100,
    owner_id: str | None = None,
) -> list[dict[str, Any]]:
    """Aggregate alert history into entity-centric host risk profiles (0-100)."""
    import ipaddress

    blocked = blocked_ips or set()
    sev_weights = {"CRITICAL": 35.0, "HIGH": 20.0, "MEDIUM": 10.0, "LOW": 4.0}
    factory = get_session_factory()
    async with factory() as session:
        stmt = select(AlertModel)
        if owner_id:
            stmt = stmt.where(AlertModel.owner_id == owner_id)
        stmt = stmt.order_by(AlertModel.timestamp.desc()).limit(2000)
        rows = (await session.execute(stmt)).scalars().all()

    by_ip: dict[str, dict[str, Any]] = {}
    for row in rows:
        ip_str = str(row.src_ip or "").strip()
        if not ip_str:
            continue
        entry = by_ip.get(ip_str)
        if entry is None:
            role = "External Host"
            try:
                ip_obj = ipaddress.ip_address(ip_str)
                rfc1918_nets = (
                    ipaddress.ip_network("10.0.0.0/8"),
                    ipaddress.ip_network("172.16.0.0/12"),
                    ipaddress.ip_network("192.168.0.0/16"),
                )
                is_lan = (
                    ip_obj.is_loopback
                    or ip_obj.is_link_local
                    or any(ip_obj in net for net in rfc1918_nets)
                )
                if is_lan:
                    role = "Gateway" if ip_str.endswith(".1") else "Local Host"
            except ValueError:
                pass
            if row.reputation_label in ("dns", "trusted_cdn"):
                role = "DNS / CDN"
            entry = {
                "ip": ip_str,
                "inferred_role": role,
                "score_raw": 0.0,
                "alert_count": 0,
                "distinct_families": set(),
                "first_seen": row.timestamp,
                "last_seen": row.timestamp,
                "is_blocked": ip_str in blocked,
                "reputation_label": row.reputation_label or "unknown",
            }
            by_ip[ip_str] = entry
        entry["alert_count"] += 1
        entry["score_raw"] += sev_weights.get(str(row.severity).upper(), 4.0)
        if row.attack_family:
            entry["distinct_families"].add(str(row.attack_family))
        if row.timestamp < entry["first_seen"]:
            entry["first_seen"] = row.timestamp
        if row.timestamp > entry["last_seen"]:
            entry["last_seen"] = row.timestamp

    profiles: list[dict[str, Any]] = []
    for entry in by_ip.values():
        fam_bonus = max(0, len(entry["distinct_families"]) - 1) * 10.0
        risk_score = int(min(100, round(entry["score_raw"] + fam_bonus)))
        profiles.append(
            {
                "ip": entry["ip"],
                "inferred_role": entry["inferred_role"],
                "risk_score": risk_score,
                "alert_count": int(entry["alert_count"]),
                "distinct_families": sorted(entry["distinct_families"]),
                "first_seen": entry["first_seen"],
                "last_seen": entry["last_seen"],
                "is_blocked": bool(entry["is_blocked"]),
                "reputation_label": entry["reputation_label"],
            }
        )

    profiles.sort(key=lambda p: (p["risk_score"], p["alert_count"]), reverse=True)
    return profiles[: max(1, limit)]


async def get_calibration_summary() -> dict[str, Any]:
    """Summarize analyst feedback statuses and suggest allowlist candidates."""
    allowlist = await list_allowlist_rules()
    existing_keys = {
        (
            str(r.get("src_ip") or ""),
            str(r.get("attack_family") or "").lower(),
            r.get("dst_port"),
        )
        for r in allowlist
    }
    factory = get_session_factory()
    async with factory() as session:
        rows = (await session.execute(select(AlertModel).limit(5000))).scalars().all()

    status_counts: dict[str, int] = {"OPEN": 0, "ACKNOWLEDGED": 0, "FALSE_POSITIVE": 0, "RESOLVED": 0}
    fp_groups: dict[tuple[str, str, int], int] = {}
    for row in rows:
        st = str(row.alert_status or "OPEN").upper()
        status_counts[st] = status_counts.get(st, 0) + 1
        if st == "FALSE_POSITIVE":
            key = (str(row.src_ip), str(row.attack_family), int(row.dst_port))
            fp_groups[key] = fp_groups.get(key, 0) + 1

    suggestions: list[dict[str, Any]] = []
    for (src_ip, fam, dport), cnt in sorted(fp_groups.items(), key=lambda item: item[1], reverse=True):
        if cnt < 2:
            continue
        is_covered = (
            (src_ip, fam.lower(), dport) in existing_keys
            or (src_ip, fam.lower(), None) in existing_keys
            or (src_ip, "", dport) in existing_keys
            or (src_ip, "", None) in existing_keys
        )
        if not is_covered:
            suggestions.append(
                {
                    "src_ip": src_ip,
                    "attack_family": fam,
                    "dst_port": dport,
                    "fp_count": cnt,
                    "reason": f"Analyst marked {cnt} false positive(s) for {fam} on port {dport}",
                }
            )

    return {
        "status_counts": status_counts,
        "false_positive_total": status_counts.get("FALSE_POSITIVE", 0),
        "suggested_allowlist": suggestions[:20],
    }


async def get_false_positive_alerts_for_calibration() -> list[dict[str, Any]]:
    """Return flow feature dicts for all alerts marked FALSE_POSITIVE."""
    factory = get_session_factory()
    async with factory() as session:
        stmt = select(AlertModel).where(AlertModel.alert_status == "FALSE_POSITIVE").limit(5000)
        rows = (await session.execute(stmt)).scalars().all()
        return [row.to_dict() for row in rows]


async def append_audit_log(
    *,
    log_id: str,
    actor: str,
    role: str,
    action: str,
    target: str = "",
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Append an immutable audit log record (no update/delete API exposed)."""
    factory = get_session_factory()
    record = AuditLogModel(
        id=log_id,
        timestamp=datetime.now(timezone.utc).isoformat(),
        actor=str(actor or "anonymous")[:64],
        role=str(role or "viewer")[:24],
        action=str(action)[:64],
        target=str(target or "")[:128],
        details=dict(details or {}),
    )
    async with factory() as session:
        session.add(record)
        await session.commit()
        return record.to_dict()


async def query_audit_logs(
    *,
    limit: int = 100,
    action: str | None = None,
) -> list[dict[str, Any]]:
    """Return audit log entries ordered newest-first."""
    factory = get_session_factory()
    async with factory() as session:
        stmt = select(AuditLogModel)
        if action and action.strip():
            stmt = stmt.where(AuditLogModel.action == action.strip())
        stmt = stmt.order_by(AuditLogModel.timestamp.desc()).limit(max(1, min(500, limit)))
        rows = (await session.execute(stmt)).scalars().all()
        return [row.to_dict() for row in rows]


async def create_user_account(
    *,
    user_id: str,
    username: str,
    password_hash: str,
    role: str = "client",
) -> dict[str, Any]:
    """Create a new user account row."""
    factory = get_session_factory()
    row = UserAccountModel(
        id=user_id,
        username=username.strip(),
        password_hash=password_hash,
        role=role,
        created_at=datetime.now(timezone.utc).isoformat(),
    )
    async with factory() as session:
        session.add(row)
        await session.commit()
        return row.to_dict()


async def get_user_by_username(username: str) -> dict[str, Any] | None:
    """Look up a user account including password_hash for login verification."""
    factory = get_session_factory()
    async with factory() as session:
        stmt = select(UserAccountModel).where(UserAccountModel.username == username.strip())
        row = (await session.execute(stmt)).scalars().first()
        if row is None:
            return None
        return {
            "id": row.id,
            "username": row.username,
            "password_hash": row.password_hash,
            "role": row.role,
            "created_at": row.created_at,
        }


async def create_sensor_key(
    *,
    record_id: str,
    sensor_id: str,
    owner_id: str,
    key_prefix: str,
    key_hash: str,
) -> dict[str, Any]:
    """Create or replace a sensor API key record (storing only SHA-256 hash)."""
    factory = get_session_factory()
    now_iso = datetime.now(timezone.utc).isoformat()
    async with factory() as session:
        existing = (
            await session.execute(
                select(SensorKeyModel).where(SensorKeyModel.sensor_id == sensor_id)
            )
        ).scalars().first()
        if existing is not None:
            existing.owner_id = owner_id
            existing.key_prefix = key_prefix
            existing.key_hash = key_hash
            existing.revoked = 0
            existing.created_at = now_iso
            existing.last_used_at = None
            row = existing
        else:
            row = SensorKeyModel(
                id=record_id,
                sensor_id=sensor_id,
                owner_id=owner_id,
                key_prefix=key_prefix,
                key_hash=key_hash,
                revoked=0,
                created_at=now_iso,
                last_used_at=None,
            )
            session.add(row)
        await session.commit()
        await session.refresh(row)
        return row.to_dict()


async def list_sensor_keys(owner_id: str | None = None) -> list[dict[str, Any]]:
    """List registered sensor keys without ever returning key hashes."""
    factory = get_session_factory()
    async with factory() as session:
        stmt = select(SensorKeyModel)
        if owner_id:
            stmt = stmt.where(SensorKeyModel.owner_id == owner_id)
        stmt = stmt.order_by(SensorKeyModel.created_at.desc())
        rows = (await session.execute(stmt)).scalars().all()
        return [row.to_dict() for row in rows]


async def get_active_sensor_key_by_hash(key_hash: str) -> dict[str, Any] | None:
    """Return an active (non-revoked) sensor key record matching key_hash."""
    factory = get_session_factory()
    async with factory() as session:
        stmt = select(SensorKeyModel).where(
            SensorKeyModel.key_hash == key_hash,
            SensorKeyModel.revoked == 0,
        )
        row = (await session.execute(stmt)).scalars().first()
        return row.to_dict() if row is not None else None


async def touch_sensor_key(sensor_id: str) -> None:
    """Update last_used_at timestamp for a sensor key."""
    factory = get_session_factory()
    async with factory() as session:
        row = (
            await session.execute(
                select(SensorKeyModel).where(SensorKeyModel.sensor_id == sensor_id)
            )
        ).scalars().first()
        if row is not None:
            row.last_used_at = datetime.now(timezone.utc).isoformat()
            await session.commit()


async def revoke_sensor_key(sensor_id: str, owner_id: str | None = None) -> bool:
    """Mark a sensor key revoked; returns True if an active record was revoked."""
    factory = get_session_factory()
    async with factory() as session:
        stmt = select(SensorKeyModel).where(SensorKeyModel.sensor_id == sensor_id)
        if owner_id:
            stmt = stmt.where(SensorKeyModel.owner_id == owner_id)
        row = (await session.execute(stmt)).scalars().first()
        if row is None or bool(row.revoked):
            return False
        row.revoked = 1
        await session.commit()
        return True
