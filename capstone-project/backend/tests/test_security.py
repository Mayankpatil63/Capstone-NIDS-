"""Security validation tests covering SQLi, command injection, XSS/CSV injection, and uploads."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from backend.api.main import app
from backend.api.validation import (
    ValidationError,
    sanitize_csv_cell,
    sanitize_text_output,
    validate_dataset_path,
)


def test_output_and_csv_sanitizers_neutralize_script_and_formula_payloads() -> None:
    xss = "<script>alert('xss')</script>\x00\n"
    cleaned = sanitize_text_output(xss)
    assert "<script" not in cleaned.lower()
    assert "\x00" not in cleaned
    assert "&lt;script&gt;" in cleaned

    for dangerous in ("=cmd|' /C calc'!A0", "+SUM(A1:A2)", "-2+3", "@SUM(1,1)", "\t=1+1"):
        safe_cell = sanitize_csv_cell(dangerous)
        assert safe_cell.startswith("'")


def test_dataset_path_validation_blocks_traversal_and_binary(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        validate_dataset_path("../secret.csv", allowed_dirs=(tmp_path,))

    exe_masked = tmp_path / "malware.csv"
    exe_masked.write_bytes(b"MZ\x90\x00\x03\x00\x00\x00")
    with pytest.raises(ValidationError):
        validate_dataset_path(exe_masked, allowed_dirs=(tmp_path,))


def test_api_rejects_invalid_types_sqli_xss_command_injection_and_unsafe_uploads(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_file = tmp_path / "sec_test.db"
    monkeypatch.setenv("NIDS_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")

    with TestClient(app) as client:
        # 1. Security headers & restricted CORS (no wildcard origin)
        resp = client.get("/api/health", headers={"Origin": "https://evil.example"})
        assert resp.status_code == 200
        assert resp.headers.get("x-content-type-options") == "nosniff"
        assert resp.headers.get("x-frame-options") == "DENY"
        assert "access-control-allow-origin" not in {
            k.lower(): v for k, v in resp.headers.items()
        }

        # 2. Query parameter strict validation & SQLi / XSS rejection
        assert client.get("/api/alerts", params={"severity": "INVALID_TIER"}).status_code == 422
        assert client.get("/api/alerts", params={"search": "<script>alert(1)</script>"}).status_code == 422
        assert client.get("/api/alerts", params={"search": "a" * 200}).status_code == 422
        assert client.get("/api/alerts", params={"limit": 99999}).status_code == 422

        # SQL injection / wildcard characters are safely escaped and never execute SQL
        sqli_resp = client.get("/api/alerts", params={"search": "10.0.0.1' OR 1=1-- %_"})
        assert sqli_resp.status_code == 200
        assert sqli_resp.json()["total"] == 0

        # 3. Command / argument injection & extra fields rejected on capture mode / simulate
        for bad_iface in ("eth0; whoami", "eth0 && calc", "-i eth0", "../../etc/passwd", "eth0\x00"):
            r = client.post("/api/capture/mode", json={"mode": "live", "interface": bad_iface})
            assert r.status_code in (400, 422)

        assert client.post(
            "/api/capture/mode",
            json={"mode": "idle", "unexpected_field": "x"},
        ).status_code == 422

        assert client.post(
            "/api/simulate",
            json={"scenario": "normal", "rate": True},
        ).status_code == 422
        assert client.post(
            "/api/simulate",
            json={"scenario": "normal", "rate": "fast"},
        ).status_code == 422

        # 4. Unsafe file upload rejections
        bad_uploads = [
            ("../../evil.csv", b"col1,col2\n1,2\n", "text/csv"),
            ("evil.exe.csv", b"col1,col2\n1,2\n", "text/csv"),
            ("binary.csv", b"MZ\x90\x00\x03\x00", "text/csv"),
            ("xss.csv", b"label,service\nnormal,<script>alert(1)</script>\n", "text/csv"),
            ("empty.csv", b"", "text/csv"),
            ("no_rows.csv", b"label,service\n", "text/csv"),
        ]
        for fname, content, ctype in bad_uploads:
            up = client.post(
                "/api/datasets/upload",
                files={"file": (fname, content, ctype)},
            )
            assert up.status_code == 400

        # 5. WebSocket /ws/telemetry rejects unknown extra keys and invalid actions
        with client.websocket_connect("/ws/telemetry") as ws:
            snap = ws.receive_json()
            assert snap["type"] == "telemetry_snapshot"
            ws.send_json({"action": "exec", "scenario": "rm -rf", "extra": 1})
            err = ws.receive_json()
            assert err["type"] == "telemetry_error"


def test_auth_rbac_rate_limit_and_live_capture_policy(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from backend.api.rate_limit import rate_limiter

    rate_limiter.reset()
    db_file = tmp_path / "auth_sec_test.db"
    monkeypatch.setenv("NIDS_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("NIDS_AUTH_ENABLED", "true")
    monkeypatch.setenv("NIDS_ALLOW_PUBLIC_VIEWER", "true")
    monkeypatch.setenv("NIDS_ALLOW_LIVE_CAPTURE", "false")
    monkeypatch.setenv("NIDS_ADMIN_USERNAME", "soc_admin")
    monkeypatch.setenv("NIDS_ADMIN_PASSWORD", "super-secret-admin-pw")
    monkeypatch.setenv("NIDS_VIEWER_USERNAME", "soc_viewer")
    monkeypatch.setenv("NIDS_VIEWER_PASSWORD", "super-secret-viewer-pw")
    monkeypatch.setenv("NIDS_JWT_SECRET", "unit-test-hmac-secret-123456")

    with TestClient(app) as client:
        # Health remains reachable for probes and reports policy flags
        health = client.get("/api/health")
        assert health.status_code == 200
        h_body = health.json()
        assert h_body["auth_enabled"] is True
        assert h_body["allow_public_viewer"] is True
        assert h_body["allow_live_capture"] is False

        # Public viewer can read alerts & redacted profile, but cannot mutate
        assert client.get("/api/alerts").status_code == 200
        prof = client.get("/api/system/profile")
        assert prof.status_code == 200
        assert prof.json()["hostname"] == "redacted"
        assert prof.json()["local_ip"] == "0.0.0.0"

        assert client.delete("/api/alerts").status_code == 401
        assert client.post("/api/simulate", json={"scenario": "normal"}).status_code == 401

        # Viewer login succeeds with viewer role, still forbidden on admin routes (403)
        v_login = client.post(
            "/api/auth/login",
            json={"username": "soc_viewer", "password": "super-secret-viewer-pw"},
        )
        assert v_login.status_code == 200
        v_token = v_login.json()["access_token"]
        assert v_login.json()["role"] == "viewer"
        assert (
            client.delete(
                "/api/alerts",
                headers={"Authorization": f"Bearer {v_token}"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/allowlist",
                json={"src_ip": "10.0.0.50", "reason": "viewer attempt"},
                headers={"Authorization": f"Bearer {v_token}"},
            ).status_code
            == 403
        )
        assert (
            client.patch(
                "/api/alerts/nonexistent/status",
                json={"status": "FALSE_POSITIVE"},
                headers={"Authorization": f"Bearer {v_token}"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/models/retrain",
                json={"filename": None},
                headers={"Authorization": f"Bearer {v_token}"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/capture/pcap",
                files={"file": ("trace.pcap", b"\xd4\xc3\xb2\xa1" + b"\x00" * 32, "application/octet-stream")},
                headers={"Authorization": f"Bearer {v_token}"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/ingest/events",
                json={
                    "sensor_id": "sensor-dmz-01",
                    "events": [
                        {
                            "src_ip": "10.0.0.5",
                            "dst_ip": "10.0.1.10",
                            "protocol": "tcp",
                        }
                    ],
                },
                headers={"Authorization": f"Bearer {v_token}"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/models/retrain",
                json={"filename": None},
                headers={"Authorization": f"Bearer {v_token}"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/capture/pcap",
                files={"file": ("trace.pcap", b"\xd4\xc3\xb2\xa1" + b"\x00" * 32, "application/octet-stream")},
                headers={"Authorization": f"Bearer {v_token}"},
            ).status_code
            == 403
        )

        # Viewer WS /ws/telemetry cannot inject telemetry bursts (including brute_force)
        with client.websocket_connect(f"/ws/telemetry?token={v_token}") as ws:
            _ = ws.receive_json()
            ws.send_json({"action": "inject", "scenario": "brute_force"})
            err = ws.receive_json()
            assert err["type"] == "telemetry_error"
            assert "Admin role required" in err["detail"]

        # Viewer cannot tune rule thresholds or switch NIC capture interface
        assert (
            client.patch(
                "/api/rules/thresholds",
                json={"port_scan_threshold": 5},
                headers={"Authorization": f"Bearer {v_token}"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/capture/mode",
                json={"mode": "live", "interface": "Ethernet"},
                headers={"Authorization": f"Bearer {v_token}"},
            ).status_code
            == 403
        )
        # Viewer cannot contain/unblock hosts or export FP calibration datasets
        assert (
            client.post(
                "/api/response/block",
                json={"ip": "203.0.113.120", "duration_minutes": 15, "reason": "viewer attempt"},
                headers={"Authorization": f"Bearer {v_token}"},
            ).status_code
            == 403
        )
        assert (
            client.delete(
                "/api/response/block/203.0.113.120",
                headers={"Authorization": f"Bearer {v_token}"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/calibration/export-dataset",
                headers={"Authorization": f"Bearer {v_token}"},
            ).status_code
            == 403
        )
        assert (
            client.get(
                "/api/reputation/not-an-ip",
                headers={"Authorization": f"Bearer {v_token}"},
            ).status_code
            == 422
        )
        # Viewer cannot run self-test, read audit logs when auth is enabled, or test webhooks
        assert (
            client.post(
                "/api/selftest/run",
                headers={"Authorization": f"Bearer {v_token}"},
            ).status_code
            == 403
        )
        assert (
            client.get(
                "/api/audit-logs",
                headers={"Authorization": f"Bearer {v_token}"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/integrations/webhook/test",
                headers={"Authorization": f"Bearer {v_token}"},
            ).status_code
            == 403
        )

        # Admin login succeeds, unlocks admin routes & full system profile
        a_login = client.post(
            "/api/auth/login",
            json={"username": "soc_admin", "password": "super-secret-admin-pw"},
        )
        assert a_login.status_code == 200
        a_token = a_login.json()["access_token"]
        admin_headers = {"Authorization": f"Bearer {a_token}"}

        admin_prof = client.get("/api/system/profile", headers=admin_headers)
        assert admin_prof.status_code == 200
        assert admin_prof.json()["hostname"] != "redacted"

        # Live capture disabled by policy
        live_res = client.post(
            "/api/capture/mode",
            json={"mode": "live"},
            headers=admin_headers,
        )
        assert live_res.status_code == 400

        # Invalid allowlist IP/port and alert status payloads rejected with 422
        assert (
            client.post(
                "/api/allowlist",
                json={"src_ip": "not-an-ip", "reason": "bad ip"},
                headers=admin_headers,
            ).status_code
            == 422
        )
        assert (
            client.post(
                "/api/allowlist",
                json={"src_ip": "10.0.0.5", "dst_port": 70000, "reason": "bad port"},
                headers=admin_headers,
            ).status_code
            == 422
        )
        assert (
            client.patch(
                "/api/alerts/some-id/status",
                json={"status": "INVALID_STATE"},
                headers=admin_headers,
            ).status_code
            == 422
        )
        assert (
            client.patch(
                "/api/rules/thresholds",
                json={"port_scan_threshold": -1},
                headers=admin_headers,
            ).status_code
            == 422
        )

        # Remote sensor ingest validation (401 unauthenticated, 422 invalid IP / sensor_id / oversized batch)
        sample_ev = {"src_ip": "10.0.0.5", "dst_ip": "10.0.1.10", "protocol": "tcp"}
        assert (
            client.post(
                "/api/ingest/events",
                json={"sensor_id": "sensor-dmz-01", "events": [sample_ev]},
            ).status_code
            == 401
        )
        assert (
            client.post(
                "/api/ingest/events",
                json={"sensor_id": "../bad-sensor", "events": [sample_ev]},
                headers=admin_headers,
            ).status_code
            == 422
        )
        assert (
            client.post(
                "/api/ingest/events",
                json={
                    "sensor_id": "sensor-dmz-01",
                    "events": [{"src_ip": "not-an-ip", "dst_ip": "10.0.1.10", "protocol": "tcp"}],
                },
                headers=admin_headers,
            ).status_code
            == 422
        )
        assert (
            client.post(
                "/api/ingest/events",
                json={"sensor_id": "sensor-dmz-01", "events": [sample_ev] * 501},
                headers=admin_headers,
            ).status_code
            == 422
        )
        assert (
            client.post(
                "/api/models/retrain",
                json={"filename": "../../etc/passwd"},
            ).status_code
            == 401
        )
        assert (
            client.post(
                "/api/models/retrain",
                json={"filename": "../../etc/passwd"},
                headers=admin_headers,
            ).status_code
            == 400
        )

        # Reject invalid/executable PCAP uploads & SSRF loopback webhook URLs
        assert (
            client.post(
                "/api/capture/pcap",
                files={"file": ("evil.exe.pcap", b"MZ\x90\x00" + b"\x00" * 32, "application/octet-stream")},
                headers=admin_headers,
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/capture/pcap",
                files={"file": ("bad.pcap", b"NOT_A_PCAP_FILE_HEADER_BYTES", "application/octet-stream")},
                headers=admin_headers,
            ).status_code
            == 400
        )
        from backend.api.config import get_alert_webhook_url

        monkeypatch.setenv("NIDS_ALERT_WEBHOOK_URL", "http://127.0.0.1:9999/hook")
        assert get_alert_webhook_url() is None
        monkeypatch.setenv("NIDS_ALERT_WEBHOOK_URL", "file:///etc/passwd")
        assert get_alert_webhook_url() is None

        # When NIDS_ALLOW_PUBLIC_VIEWER=false, anonymous reads are rejected
        monkeypatch.setenv("NIDS_ALLOW_PUBLIC_VIEWER", "false")
        assert client.get("/api/alerts").status_code == 401
        assert client.get("/api/alerts", headers=admin_headers).status_code == 200

        # Rate limiter triggers 429 on excessive login attempts
        for _ in range(15):
            client.post(
                "/api/auth/login",
                json={"username": "soc_admin", "password": "wrong"},
            )
        throttled = client.post(
            "/api/auth/login",
            json={"username": "soc_admin", "password": "wrong"},
        )
        assert throttled.status_code == 429
    rate_limiter.reset()


@pytest.mark.asyncio
async def test_database_retention_prunes_expired_rows(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from datetime import datetime, timedelta, timezone

    from backend.storage.database import (
        close_db,
        init_db,
        insert_alerts,
        insert_traffic_stat,
        prune_old_records,
        query_alerts,
        query_recent_stats,
    )

    db_file = tmp_path / "retention_test.db"
    monkeypatch.setenv("NIDS_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    await close_db()
    await init_db()

    now = datetime.now(timezone.utc)
    old_ts = (now - timedelta(days=45)).isoformat()
    fresh_ts = now.isoformat()

    await insert_traffic_stat(
        {
            "timestamp": old_ts,
            "packets_per_sec": 1.0,
            "bytes_per_sec": 100.0,
            "total_packets": 1,
            "total_alerts": 0,
            "critical_count": 0,
            "high_count": 0,
            "medium_count": 0,
            "low_count": 0,
            "active_mode": "idle",
            "scenario": "stop",
        }
    )
    await insert_traffic_stat(
        {
            "timestamp": fresh_ts,
            "packets_per_sec": 2.0,
            "bytes_per_sec": 200.0,
            "total_packets": 2,
            "total_alerts": 0,
            "critical_count": 0,
            "high_count": 0,
            "medium_count": 0,
            "low_count": 0,
            "active_mode": "idle",
            "scenario": "stop",
        }
    )
    await insert_alerts(
        [
            {
                "id": "old-alert",
                "timestamp": old_ts,
                "src_ip": "10.0.0.1",
                "dst_ip": "10.0.0.2",
                "src_port": 1234,
                "dst_port": 80,
                "protocol": "TCP",
                "service": "http",
                "severity": "LOW",
                "attack_family": "Probe",
                "rule_triggered": None,
                "ml_prediction": "Probe",
                "ml_confidence": 0.7,
                "anomaly_score": 0.4,
                "cnn_confidence": 0.6,
                "source_mode": "simulator",
                "summary": "old",
                "flow_features": {},
            },
            {
                "id": "fresh-alert",
                "timestamp": fresh_ts,
                "src_ip": "10.0.0.1",
                "dst_ip": "10.0.0.2",
                "src_port": 1234,
                "dst_port": 80,
                "protocol": "TCP",
                "service": "http",
                "severity": "HIGH",
                "attack_family": "Probe",
                "rule_triggered": None,
                "ml_prediction": "Probe",
                "ml_confidence": 0.9,
                "anomaly_score": 0.8,
                "cnn_confidence": 0.9,
                "source_mode": "simulator",
                "summary": "fresh",
                "flow_features": {},
            },
        ]
    )

    pruned = await prune_old_records(stat_retention_hours=72, alert_retention_days=30)
    assert pruned["stats_deleted"] == 1
    assert pruned["alerts_deleted"] == 1

    alerts_left, total = await query_alerts(limit=10)
    assert total == 1
    assert alerts_left[0]["id"] == "fresh-alert"
    stats_left = await query_recent_stats(limit=10)
    assert len(stats_left) == 1
    assert stats_left[0]["timestamp"] == fresh_ts
    await close_db()


def test_end_to_end_client_sensor_onboarding(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from backend.api.rate_limit import rate_limiter
    from backend.capture.sensor_agent import serialize_event
    from backend.capture.simulator import TrafficSimulator

    rate_limiter.reset()
    db_file = tmp_path / "multitenant_test.db"
    monkeypatch.setenv("NIDS_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("NIDS_AUTH_ENABLED", "true")
    monkeypatch.setenv("NIDS_ALLOW_PUBLIC_VIEWER", "false")
    monkeypatch.setenv("NIDS_ALLOW_LIVE_CAPTURE", "false")
    monkeypatch.setenv("NIDS_ALLOW_CLIENT_SIGNUP", "true")
    monkeypatch.setenv("NIDS_ADMIN_USERNAME", "superadmin")
    monkeypatch.setenv("NIDS_ADMIN_PASSWORD", "super-admin-pw-123")
    monkeypatch.setenv("NIDS_JWT_SECRET", "multitenant-hmac-secret-abcdef")

    scan_events = [serialize_event(ev) for ev in TrafficSimulator(scenario="port_scan", seed=31).generate_burst("port_scan")]
    sqli_events = [serialize_event(ev) for ev in TrafficSimulator(scenario="sqli", seed=32).generate_burst("sqli")]

    with TestClient(app) as client:
        # 1. Register two client accounts (Alice & Bob) + sign in admin
        alice_reg = client.post("/api/auth/register", json={"username": "alice", "password": "alice-password"})
        assert alice_reg.status_code == 200
        alice_headers = {"Authorization": f"Bearer {alice_reg.json()['access_token']}"}
        assert alice_reg.json()["role"] == "client"

        bob_reg = client.post("/api/auth/register", json={"username": "bob", "password": "bob-password"})
        assert bob_reg.status_code == 200
        bob_headers = {"Authorization": f"Bearer {bob_reg.json()['access_token']}"}

        admin_login = client.post("/api/auth/login", json={"username": "superadmin", "password": "super-admin-pw-123"})
        assert admin_login.status_code == 200
        admin_headers = {"Authorization": f"Bearer {admin_login.json()['access_token']}"}

        # 2. Register scoped sensor keys for pc-a (Alice) and pc-b (Bob)
        reg_a = client.post("/api/sensors/register", json={"sensor_id": "pc-a"}, headers=alice_headers)
        assert reg_a.status_code == 200
        key_a = reg_a.json()["api_key"]
        assert key_a.startswith("sk_")

        reg_b = client.post("/api/sensors/register", json={"sensor_id": "pc-b"}, headers=bob_headers)
        assert reg_b.status_code == 200
        key_b = reg_b.json()["api_key"]

        # Listed keys never expose plaintext or hash
        listed_a = client.get("/api/sensors/keys", headers=alice_headers).json()["items"]
        assert len(listed_a) == 1
        assert "api_key" not in listed_a[0] and "key_hash" not in listed_a[0]

        # 3. pc-a key succeeds ingesting for pc-a
        ok_a = client.post(
            "/api/ingest/events",
            json={"sensor_id": "pc-a", "events": scan_events},
            headers={"X-Sensor-Key": key_a},
        )
        assert ok_a.status_code == 200
        assert ok_a.json()["alerts_generated"] >= 1

        # 4. pc-a key CANNOT spoof pc-b (403)
        spoof = client.post(
            "/api/ingest/events",
            json={"sensor_id": "pc-b", "events": sqli_events},
            headers={"X-Sensor-Key": key_a},
        )
        assert spoof.status_code == 403

        # 5. pc-a key CANNOT access admin endpoints
        assert client.delete("/api/alerts", headers={"X-Sensor-Key": key_a}).status_code in (401, 403)
        assert (
            client.post(
                "/api/response/block",
                json={"ip": "203.0.113.10", "duration_minutes": 15, "reason": "nope"},
                headers={"X-Sensor-Key": key_a},
            ).status_code
            in (401, 403)
        )
        assert client.get("/api/audit-logs", headers={"X-Sensor-Key": key_a}).status_code in (401, 403)

        # Ingest Bob's pc-b traffic legitimately
        ok_b = client.post(
            "/api/ingest/events",
            json={"sensor_id": "pc-b", "events": sqli_events},
            headers={"X-Sensor-Key": key_b},
        )
        assert ok_b.status_code == 200
        assert ok_b.json()["alerts_generated"] >= 1

        # 6. Strict multi-tenant isolation on alerts, incidents & hosts
        alice_alerts = client.get("/api/alerts", headers=alice_headers).json()["items"]
        bob_alerts = client.get("/api/alerts", headers=bob_headers).json()["items"]
        admin_alerts = client.get("/api/alerts", headers=admin_headers).json()["items"]

        assert len(alice_alerts) >= 1 and all(a["sensor_id"] == "pc-a" for a in alice_alerts)
        assert len(bob_alerts) >= 1 and all(a["sensor_id"] == "pc-b" for a in bob_alerts)
        assert {a["sensor_id"] for a in admin_alerts}.issuperset({"pc-a", "pc-b"})

        alice_incs = client.get("/api/incidents", headers=alice_headers).json()["items"]
        assert all(inc["src_ip"] != "198.51.100.64" for inc in alice_incs)

        # 7. Revoking pc-a key immediately blocks ingestion (401)
        rev = client.delete("/api/sensors/pc-a/key", headers=alice_headers)
        assert rev.status_code == 200
        blocked_after = client.post(
            "/api/ingest/events",
            json={"sensor_id": "pc-a", "events": scan_events[:1]},
            headers={"X-Sensor-Key": key_a},
        )
        assert blocked_after.status_code == 401
    rate_limiter.reset()
