"""End-to-end tests for flow extraction, rule/ML detection, and FastAPI/WS APIs."""

from __future__ import annotations

import csv
import io
import time
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from backend.api.main import app
from backend.capture.flow_extractor import FlowWindowExtractor, PacketEvent
from backend.capture.simulator import TrafficSimulator
from backend.detection.correlator import AlertCorrelator
from backend.detection.ml_engine import MLEngine
from backend.detection.rules import StatefulRuleEngine
from backend.ml.preprocess import ALL_FEATURES, CATEGORICAL_FEATURES, NUMERIC_FEATURES

REQUIRED_ALERT_KEYS: set[str] = {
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
    "flow_features",
}


def test_flow_window_extractor_produces_valid_nsl_kdd_vectors() -> None:
    extractor = FlowWindowExtractor(window_seconds=10.0)
    base_ts = 1_700_000_000.0

    last_features: dict = {}
    for idx in range(5):
        pkt = PacketEvent(
            timestamp=base_ts + idx * 0.2,
            src_ip="10.0.2.15",
            dst_ip="10.0.1.10",
            src_port=50000 + idx,
            dst_port=80,
            protocol="tcp",
            service="http",
            flags="SF",
            length=400,
            payload_hints={"dst_bytes": 1200, "logged_in": 1},
        )
        returned_event, features = extractor.process_packet(pkt)
        assert returned_event is pkt
        last_features = features

    assert set(ALL_FEATURES).issubset(last_features.keys())
    for num_col in NUMERIC_FEATURES:
        assert isinstance(last_features[num_col], (int, float))
    for cat_col in CATEGORICAL_FEATURES:
        assert isinstance(last_features[cat_col], str)

    assert last_features["protocol_type"] == "tcp"
    assert last_features["service"] == "http"
    assert last_features["flag"] == "SF"
    assert last_features["count"] == 5.0
    assert last_features["same_srv_rate"] == 1.0
    assert last_features["serror_rate"] == 0.0


def test_simulated_port_scan_triggers_rule_and_alert() -> None:
    simulator = TrafficSimulator(scenario="port_scan", seed=7)
    extractor = FlowWindowExtractor(window_seconds=10.0)
    rules = StatefulRuleEngine()
    ml_engine = MLEngine()
    correlator = AlertCorrelator(rule_engine=rules, ml_engine=ml_engine, cooldown_seconds=2.5)

    events = simulator.generate_burst(scenario="port_scan", base_ts=time.time())
    pairs = [extractor.process_packet(ev) for ev in events]
    alerts = correlator.correlate_batch(pairs, source_mode="simulator")

    port_scan_alerts = [a for a in alerts if a["rule_triggered"] == "PORT_SCAN"]
    assert len(port_scan_alerts) == 1

    alert = port_scan_alerts[0]
    assert REQUIRED_ALERT_KEYS.issubset(alert.keys())
    assert alert["severity"] == "HIGH"
    assert alert["attack_family"] == "Probe"
    assert alert["source_mode"] == "simulator"


def test_simulated_syn_flood_triggers_critical_alert() -> None:
    simulator = TrafficSimulator(scenario="syn_flood", seed=11)
    extractor = FlowWindowExtractor(window_seconds=10.0)
    rules = StatefulRuleEngine()
    ml_engine = MLEngine()
    correlator = AlertCorrelator(rule_engine=rules, ml_engine=ml_engine, cooldown_seconds=2.5)

    events = simulator.generate_burst(scenario="syn_flood", base_ts=time.time())
    pairs = [extractor.process_packet(ev) for ev in events]
    alerts = correlator.correlate_batch(pairs, source_mode="simulator")

    syn_alerts = [a for a in alerts if a["rule_triggered"] == "SYN_FLOOD"]
    assert len(syn_alerts) == 1

    alert = syn_alerts[0]
    assert REQUIRED_ALERT_KEYS.issubset(alert.keys())
    assert alert["severity"] == "CRITICAL"
    assert alert["attack_family"] == "DoS"


def test_simulated_icmp_sweep_triggers_medium_alert() -> None:
    simulator = TrafficSimulator(scenario="icmp_sweep", seed=13)
    rules = StatefulRuleEngine()
    events = simulator.generate_burst(scenario="icmp_sweep", base_ts=time.time())

    hits = [rules.evaluate(ev) for ev in events]
    icmp_hits = [h for h in hits if h is not None and h.rule_triggered == "ICMP_SWEEP"]
    assert len(icmp_hits) >= 1
    assert icmp_hits[0].severity == "MEDIUM"
    assert icmp_hits[0].attack_family == "Probe"


def test_ml_engine_scores_normal_vs_attack_flows() -> None:
    engine = MLEngine()
    metrics = engine.get_metrics()
    assert metrics["binary_accuracy"] >= 0.85
    assert metrics["multiclass_accuracy"] >= 0.80
    assert metrics["cnn_accuracy"] >= 0.85

    normal_flow = {
        "duration": 2.0,
        "src_bytes": 480.0,
        "dst_bytes": 2400.0,
        "wrong_fragment": 0.0,
        "urgent": 0.0,
        "hot": 0.0,
        "num_failed_logins": 0.0,
        "logged_in": 1.0,
        "num_compromised": 0.0,
        "root_shell": 0.0,
        "su_attempted": 0.0,
        "num_root": 0.0,
        "num_file_creations": 0.0,
        "count": 4.0,
        "srv_count": 4.0,
        "serror_rate": 0.0,
        "srv_serror_rate": 0.0,
        "rerror_rate": 0.0,
        "srv_rerror_rate": 0.0,
        "same_srv_rate": 1.0,
        "diff_srv_rate": 0.0,
        "srv_diff_host_rate": 0.0,
        "dst_host_count": 18.0,
        "dst_host_srv_count": 16.0,
        "dst_host_same_srv_rate": 0.95,
        "dst_host_diff_srv_rate": 0.05,
        "dst_host_serror_rate": 0.0,
        "protocol_type": "tcp",
        "service": "http",
        "flag": "SF",
    }
    dos_flow = {
        "duration": 0.0,
        "src_bytes": 0.0,
        "dst_bytes": 0.0,
        "wrong_fragment": 0.0,
        "urgent": 0.0,
        "hot": 0.0,
        "num_failed_logins": 0.0,
        "logged_in": 0.0,
        "num_compromised": 0.0,
        "root_shell": 0.0,
        "su_attempted": 0.0,
        "num_root": 0.0,
        "num_file_creations": 0.0,
        "count": 240.0,
        "srv_count": 220.0,
        "serror_rate": 1.0,
        "srv_serror_rate": 1.0,
        "rerror_rate": 0.0,
        "srv_rerror_rate": 0.0,
        "same_srv_rate": 1.0,
        "diff_srv_rate": 0.0,
        "srv_diff_host_rate": 0.0,
        "dst_host_count": 255.0,
        "dst_host_srv_count": 240.0,
        "dst_host_same_srv_rate": 1.0,
        "dst_host_diff_srv_rate": 0.0,
        "dst_host_serror_rate": 1.0,
        "protocol_type": "tcp",
        "service": "http",
        "flag": "S0",
    }

    normal_score = engine.score_flow(normal_flow)
    dos_score = engine.score_flow(dos_flow)

    assert normal_score["ml_prediction"] == "Normal"
    assert normal_score["is_attack"] is False
    assert 0.0 <= normal_score["anomaly_score"] <= 1.0
    assert 0.0 <= normal_score["cnn_confidence"] <= 1.0

    assert dos_score["is_attack"] is True
    assert dos_score["ml_prediction"] == "DoS"
    assert dos_score["binary_attack_prob"] >= 0.7
    assert dos_score["cnn_confidence"] >= 0.7


def test_fastapi_endpoints_and_websocket_end_to_end(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_file = tmp_path / "test_nids.db"
    monkeypatch.setenv("NIDS_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")

    with TestClient(app) as client:
        # Clean initial state
        del_resp = client.delete("/api/alerts")
        assert del_resp.status_code == 200

        health = client.get("/api/health")
        assert health.status_code == 200
        health_data = health.json()
        assert health_data["status"] == "ok"
        assert health_data["models_loaded"] is True

        metrics = client.get("/api/metrics")
        assert metrics.status_code == 200
        assert "binary_accuracy" in metrics.json()

        datasets_resp = client.get("/api/datasets")
        assert datasets_resp.status_code == 200
        datasets_payload = datasets_resp.json()
        assert datasets_payload["total"] >= 20
        assert len(datasets_payload["items"]) >= 20

        history_resp = client.get("/api/training/history")
        assert history_resp.status_code == 200
        assert "items" in history_resp.json()

        # Trigger SYN flood simulation
        sim_resp = client.post(
            "/api/simulate",
            json={"scenario": "syn_flood", "rate": 1.0},
        )
        assert sim_resp.status_code == 200
        assert sim_resp.json()["scenario"] == "syn_flood"

        # Verify alerts persisted and filterable
        alerts_resp = client.get("/api/alerts", params={"severity": "CRITICAL", "limit": 20})
        assert alerts_resp.status_code == 200
        alerts_payload = alerts_resp.json()
        assert alerts_payload["total"] >= 1
        assert any(item["rule_triggered"] == "SYN_FLOOD" for item in alerts_payload["items"])

        # Verify stats endpoint
        stats_resp = client.get("/api/stats")
        assert stats_resp.status_code == 200
        stats_data = stats_resp.json()
        assert "current" in stats_data and "history" in stats_data
        assert stats_data["current"]["total_alerts"] >= 1
        assert stats_data["current"]["critical_count"] >= 1

        # Verify CSV export
        csv_resp = client.get("/api/export/csv")
        assert csv_resp.status_code == 200
        assert "text/csv" in csv_resp.headers["content-type"]
        rows = list(csv.DictReader(io.StringIO(csv_resp.text)))
        assert len(rows) >= 1
        assert "rule_triggered" in rows[0]

        # Verify WebSocket snapshot on connect
        with client.websocket_connect("/ws/alerts") as ws:
            snapshot = ws.receive_json()
            assert snapshot["type"] == "snapshot"
            assert isinstance(snapshot["alerts"], list)
            assert len(snapshot["alerts"]) >= 1
            assert "stats" in snapshot

        # Verify safe idle state when live capture fails
        with patch("backend.capture.sniffer.LiveSniffer.start", return_value=(False, "Npcap missing")):
            mode_resp = client.post("/api/capture/mode", json={"mode": "live"})
            assert mode_resp.status_code == 200
            mode_data = mode_resp.json()
            assert mode_data["mode"] == "idle"
            assert mode_data["fallback_reason"] == "Npcap missing"

        # Verify /ws/telemetry snapshot and real-time burst injection
        with client.websocket_connect("/ws/telemetry") as tws:
            tsnap = tws.receive_json()
            assert tsnap["type"] == "telemetry_snapshot"
            assert {"capture", "extractor", "detector", "scorer", "responder"}.issubset(
                tsnap["nodes"].keys()
            )
            tws.send_json({"action": "inject", "scenario": "sqli"})
            ttick = tws.receive_json()
            assert ttick["type"] == "telemetry_tick"
            assert len(ttick["events"]) >= 1
            assert any(ev.get("rule_triggered") == "SQLI_SIGNATURE" for ev in ttick["events"])
            assert ttick["nodes"]["responder"]["status"] == "BLOCK"

        # Stop simulator cleanly
        stop_resp = client.post("/api/simulate", json={"scenario": "stop", "rate": 1.0})
        assert stop_resp.status_code == 200


def test_brute_force_rule_and_simulation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    simulator = TrafficSimulator(scenario="brute_force", seed=17)
    extractor = FlowWindowExtractor(window_seconds=10.0)
    rules = StatefulRuleEngine()
    ml_engine = MLEngine()
    correlator = AlertCorrelator(rule_engine=rules, ml_engine=ml_engine, cooldown_seconds=2.5)

    # 1. Normal single SSH logins from distinct IPs must not trigger BRUTE_FORCE
    base_ts = time.time()
    for idx in range(5):
        benign = PacketEvent(
            timestamp=base_ts + idx * 0.2,
            src_ip=f"10.0.2.{20 + idx}",
            dst_ip="10.0.1.22",
            src_port=51000 + idx,
            dst_port=22,
            protocol="tcp",
            service="ssh",
            flags="PA",
            length=220,
            payload_hints={"dst_bytes": 400, "logged_in": 1},
        )
        assert rules.evaluate(benign) is None

    # 2. Live-packet style repeated auth-port resets (no payload hints) trigger BRUTE_FORCE
    live_hits = []
    for idx in range(10):
        pkt = PacketEvent(
            timestamp=base_ts + idx * 0.1,
            src_ip="203.0.113.55",
            dst_ip="10.0.1.22",
            src_port=48000 + idx,
            dst_port=22,
            protocol="tcp",
            service="ssh",
            flags="R",
            length=64,
            payload_hints={},
        )
        hit = rules.evaluate(pkt)
        if hit is not None:
            live_hits.append(hit)
    assert any(h.rule_triggered == "BRUTE_FORCE" for h in live_hits)

    # 3. Simulator brute_force burst correlates to HIGH / R2L alert
    events = simulator.generate_burst(scenario="brute_force", base_ts=base_ts + 20.0)
    pairs = [extractor.process_packet(ev) for ev in events]
    alerts = correlator.correlate_batch(pairs, source_mode="simulator")
    bf_alerts = [a for a in alerts if a["rule_triggered"] == "BRUTE_FORCE"]
    assert len(bf_alerts) >= 1
    assert REQUIRED_ALERT_KEYS.issubset(bf_alerts[0].keys())
    assert bf_alerts[0]["severity"] == "HIGH"
    assert bf_alerts[0]["attack_family"] == "R2L"

    # 4. End-to-end API /api/simulate -> /api/alerts persistence
    db_file = tmp_path / "bf_test.db"
    monkeypatch.setenv("NIDS_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    with TestClient(app) as client:
        client.delete("/api/alerts")
        sim_resp = client.post(
            "/api/simulate",
            json={"scenario": "brute_force", "rate": 1.0},
        )
        assert sim_resp.status_code == 200
        assert sim_resp.json()["scenario"] == "brute_force"

        alerts_resp = client.get("/api/alerts", params={"severity": "HIGH", "limit": 20})
        assert alerts_resp.status_code == 200
        assert any(
            item["rule_triggered"] == "BRUTE_FORCE"
            for item in alerts_resp.json()["items"]
        )
        client.post("/api/simulate", json={"scenario": "stop", "rate": 1.0})


def test_fpr_metrics_allowlist_suppression_and_alert_status(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_file = tmp_path / "prompt2_test.db"
    monkeypatch.setenv("NIDS_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")

    with TestClient(app) as client:
        client.delete("/api/alerts")

        # 1. /api/metrics exposes FPR, precision, recall, and confusion_matrix
        metrics_resp = client.get("/api/metrics")
        assert metrics_resp.status_code == 200
        metrics_data = metrics_resp.json()
        for key in ("false_positive_rate", "precision", "recall"):
            assert key in metrics_data
            assert 0.0 <= float(metrics_data[key]) <= 1.0
        assert "confusion_matrix" in metrics_data
        assert len(metrics_data["confusion_matrix"]["labels"]) == 5

        # 2. Allowlist rule for 198.51.100.42 suppresses syn_flood alerts
        allow_resp = client.post(
            "/api/allowlist",
            json={"src_ip": "198.51.100.42", "reason": "Trusted load generator"},
        )
        assert allow_resp.status_code == 200
        rule_id = allow_resp.json()["id"]

        sim_suppressed = client.post(
            "/api/simulate",
            json={"scenario": "syn_flood", "rate": 1.0},
        )
        assert sim_suppressed.status_code == 200
        assert sim_suppressed.json()["alerts_generated"] == 0
        assert client.get("/api/alerts").json()["total"] == 0

        # 3. Deleting allowlist rule resumes alert generation & supports status triage
        del_rule = client.delete(f"/api/allowlist/{rule_id}")
        assert del_rule.status_code == 200

        sim_active = client.post(
            "/api/simulate",
            json={"scenario": "syn_flood", "rate": 1.0},
        )
        assert sim_active.status_code == 200
        assert sim_active.json()["alerts_generated"] >= 1

        alerts_list = client.get("/api/alerts").json()["items"]
        assert len(alerts_list) >= 1
        alert_id = alerts_list[0]["id"]
        assert alerts_list[0]["alert_status"] == "OPEN"

        patch_resp = client.patch(
            f"/api/alerts/{alert_id}/status",
            json={"status": "FALSE_POSITIVE"},
        )
        assert patch_resp.status_code == 200
        assert patch_resp.json()["alert_status"] == "FALSE_POSITIVE"

        refetched = client.get("/api/alerts").json()["items"]
        assert any(a["id"] == alert_id and a["alert_status"] == "FALSE_POSITIVE" for a in refetched)
        client.post("/api/simulate", json={"scenario": "stop", "rate": 1.0})


def test_alert_explainability_and_remediation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    extractor = FlowWindowExtractor(window_seconds=10.0)
    rules = StatefulRuleEngine()
    ml_engine = MLEngine()
    correlator = AlertCorrelator(rule_engine=rules, ml_engine=ml_engine, cooldown_seconds=0.1)

    # 1. Verify tailored explanations & remediation across syn_flood, port_scan, and XSS-containing SQLi
    sqli_xss_pkt = PacketEvent(
        timestamp=time.time(),
        src_ip="198.51.100.70",
        dst_ip="10.0.1.10",
        src_port=51200,
        dst_port=80,
        protocol="tcp",
        service="http",
        flags="PA",
        length=512,
        payload_hints={
            "payload_preview": "GET /?q=1' UNION SELECT <script>alert(1)</script>-- HTTP/1.1"
        },
    )
    pair = extractor.process_packet(sqli_xss_pkt)
    sqli_alert = correlator.correlate(pair[0], pair[1], source_mode="simulator")
    assert sqli_alert is not None
    assert len(sqli_alert["explanation_reasons"]) >= 1
    assert len(sqli_alert["remediation_steps"]) >= 2
    assert all("<script" not in r.lower() for r in sqli_alert["explanation_reasons"])
    assert any("parameterized" in step.lower() or "waf" in step.lower() for step in sqli_alert["remediation_steps"])

    # 2. Verify REST /api/alerts and WS /ws/alerts carry explanation_reasons & remediation_steps
    db_file = tmp_path / "prompt3_test.db"
    monkeypatch.setenv("NIDS_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    with TestClient(app) as client:
        client.delete("/api/alerts")
        for scenario in ("syn_flood", "port_scan", "sqli"):
            resp = client.post("/api/simulate", json={"scenario": scenario, "rate": 1.0})
            assert resp.status_code == 200
        client.post("/api/simulate", json={"scenario": "stop", "rate": 1.0})

        items = client.get("/api/alerts", params={"limit": 50}).json()["items"]
        assert len(items) >= 3
        for item in items:
            assert isinstance(item["explanation_reasons"], list) and len(item["explanation_reasons"]) >= 1
            assert isinstance(item["remediation_steps"], list) and len(item["remediation_steps"]) >= 2

        with client.websocket_connect("/ws/alerts") as ws:
            snap = ws.receive_json()
            assert snap["type"] == "snapshot"
            assert len(snap["alerts"]) >= 3
            first = snap["alerts"][0]
            assert isinstance(first["explanation_reasons"], list) and len(first["explanation_reasons"]) >= 1
            assert isinstance(first["remediation_steps"], list) and len(first["remediation_steps"]) >= 2


def test_multi_sensor_ingest_and_filtering(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from backend.capture.sensor_agent import serialize_event

    db_file = tmp_path / "prompt4_test.db"
    monkeypatch.setenv("NIDS_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")

    sim_scan = TrafficSimulator(scenario="port_scan", seed=21)
    sim_sqli = TrafficSimulator(scenario="sqli", seed=22)
    scan_events = [serialize_event(ev) for ev in sim_scan.generate_burst(scenario="port_scan")]
    sqli_events = [serialize_event(ev) for ev in sim_sqli.generate_burst(scenario="sqli")]

    with TestClient(app) as client:
        client.delete("/api/alerts")

        with client.websocket_connect("/ws/alerts") as ws:
            _ = ws.receive_json()

            res1 = client.post(
                "/api/ingest/events",
                json={"sensor_id": "sensor-dmz-01", "events": scan_events},
            )
            assert res1.status_code == 200
            body1 = res1.json()
            assert body1["sensor_id"] == "sensor-dmz-01"
            assert body1["events_processed"] == len(scan_events)
            assert body1["alerts_generated"] >= 1

            # Drain WS messages until we observe the sensor-dmz-01 alert broadcast
            seen_ws_sensor = False
            for _ in range(10):
                msg = ws.receive_json()
                if msg.get("type") == "alert" and msg.get("data", {}).get("sensor_id") == "sensor-dmz-01":
                    seen_ws_sensor = True
                    break
            assert seen_ws_sensor

        res2 = client.post(
            "/api/ingest/events",
            json={"sensor_id": "sensor-db-02", "events": sqli_events},
        )
        assert res2.status_code == 200
        assert res2.json()["alerts_generated"] >= 1

        dmz_alerts = client.get("/api/alerts", params={"sensor_id": "sensor-dmz-01"}).json()
        assert dmz_alerts["total"] >= 1
        assert all(item["sensor_id"] == "sensor-dmz-01" for item in dmz_alerts["items"])

        db_alerts = client.get("/api/alerts", params={"sensor_id": "sensor-db-02"}).json()
        assert db_alerts["total"] >= 1
        assert all(item["sensor_id"] == "sensor-db-02" for item in db_alerts["items"])


def test_model_retrain_and_hot_reload(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from backend.api.runtime import runtime
    from backend.ml.schema import DATA_DIR

    db_file = tmp_path / "prompt5_test.db"
    temp_artifacts = tmp_path / "artifacts"
    temp_artifacts.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("NIDS_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")

    # Create a small modern-alias flow CSV (proto, sbytes, dbytes, dur, spkts, label)
    csv_lines = ["proto,service,state,dur,sbytes,dbytes,spkts,label"]
    for i in range(18):
        csv_lines.append(f"tcp,http,SF,1.2,{300 + i},{1200 + i},4,BENIGN")
    for i in range(12):
        csv_lines.append(f"tcp,http,REQ,0.0,0,0,{180 + i},DDoS")
    for i in range(10):
        csv_lines.append(f"tcp,private,RST,0.1,64,0,{25 + i},PortScan")
    for i in range(10):
        csv_lines.append(f"tcp,ssh,RST,2.0,420,180,{12 + i},SSH-Patator")
    csv_bytes = ("\n".join(csv_lines) + "\n").encode("utf-8")

    orig_artifacts_dir = runtime.ml_engine.artifacts_dir
    uploaded_name = "prompt5_modern_flows.csv"
    uploaded_path = (DATA_DIR / "uploads" / uploaded_name).resolve()

    try:
        with TestClient(app) as client:
            monkeypatch.setattr(runtime.ml_engine, "artifacts_dir", temp_artifacts)

            up_resp = client.post(
                "/api/datasets/upload",
                files={"file": (uploaded_name, csv_bytes, "text/csv")},
            )
            assert up_resp.status_code == 200
            assert up_resp.json()["rows"] == 50

            trig = client.post(
                "/api/models/retrain",
                json={"filename": uploaded_name, "fast_mode": True},
            )
            assert trig.status_code == 202
            trig_data = trig.json()
            assert trig_data["state"] == "running"
            assert trig_data["fast_mode"] is True
            assert "stage" in trig_data and "progress_pct" in trig_data

            final_status: dict = {}
            deadline = time.monotonic() + 60.0
            while time.monotonic() < deadline:
                st_resp = client.get("/api/models/retrain/status")
                assert st_resp.status_code == 200
                final_status = st_resp.json()
                if final_status["state"] in ("completed", "failed"):
                    break
                time.sleep(0.25)

            assert final_status.get("state") == "completed", f"Retrain failed: {final_status}"
            assert final_status.get("progress_pct") == 100.0
            assert final_status.get("stage") == "Completed"
            assert (temp_artifacts / "training_history.json").exists()
            metrics = client.get("/api/metrics").json()
            assert metrics["dataset_source"] == f"csv:{uploaded_name}"

            scored = runtime.ml_engine.score_flow({"protocol_type": "tcp", "service": "http", "flag": "S0", "count": 200})
            assert "ml_prediction" in scored and "cnn_confidence" in scored
    finally:
        runtime.ml_engine.reload(orig_artifacts_dir)
        uploaded_path.unlink(missing_ok=True)


def test_pcap_replay_and_webhook_dispatch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from scapy.layers.inet import IP, TCP
    from scapy.packet import Raw
    from scapy.utils import wrpcap

    from backend.api.runtime import runtime

    db_file = tmp_path / "prompt6_test.db"
    pcap_file = tmp_path / "scan_trace.pcap"
    monkeypatch.setenv("NIDS_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")

    # 1. Build a synthetic .pcap with a 20-port TCP SYN scan
    pkts = [
        IP(src="203.0.113.77", dst="10.0.1.15") / TCP(sport=45000 + i, dport=20 + i, flags="S") / Raw(b"probe")
        for i in range(20)
    ]
    wrpcap(str(pcap_file), pkts)
    pcap_bytes = pcap_file.read_bytes()

    sent_webhooks: list[tuple[str, dict]] = []

    async def fake_send_webhook(url: str, payload: dict) -> None:
        sent_webhooks.append((url, payload))

    monkeypatch.setenv("NIDS_ALERT_WEBHOOK_URL", "https://hooks.example.org/nids")
    monkeypatch.setenv("NIDS_ALERT_WEBHOOK_MIN_SEVERITY", "CRITICAL")
    monkeypatch.setattr(runtime, "send_webhook_payload", fake_send_webhook)

    with TestClient(app) as client:
        client.delete("/api/alerts")

        # 2. Replay .pcap and verify PORT_SCAN alert persisted with source_mode='pcap'
        replay_resp = client.post(
            "/api/capture/pcap",
            files={"file": ("scan_trace.pcap", pcap_bytes, "application/octet-stream")},
        )
        assert replay_resp.status_code == 200
        rdata = replay_resp.json()
        assert rdata["packets_parsed"] == 20
        assert rdata["alerts_generated"] >= 1

        alerts = client.get("/api/alerts").json()["items"]
        assert any(
            a["rule_triggered"] == "PORT_SCAN" and a["source_mode"] == "pcap"
            for a in alerts
        )
        # PORT_SCAN is HIGH, below CRITICAL min severity -> no webhook yet
        assert len(sent_webhooks) == 0

        # 3. Trigger CRITICAL syn_flood and verify a single webhook dispatch fires
        sim_resp = client.post("/api/simulate", json={"scenario": "syn_flood", "rate": 1.0})
        assert sim_resp.status_code == 200
        client.post("/api/simulate", json={"scenario": "stop", "rate": 1.0})

    assert len(sent_webhooks) == 1
    hook_url, hook_body = sent_webhooks[0]
    assert hook_url == "https://hooks.example.org/nids"
    assert hook_body["event"] == "nids_alert"
    assert hook_body["alert"]["severity"] == "CRITICAL"


def test_architecture_tab_upgrades_and_sensors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_file = tmp_path / "arch_upgrades_test.db"
    monkeypatch.setenv("NIDS_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")

    with TestClient(app) as client:
        client.delete("/api/alerts")

        # Prompt 7: /api/system/profile exposes pipeline_caps, live_counters, available_interfaces
        prof_resp = client.get("/api/system/profile")
        assert prof_resp.status_code == 200
        prof = prof_resp.json()
        assert {"scapy_queue_max", "flow_window_sec", "flow_deque_max", "dedup_cooldown_sec"}.issubset(
            prof["pipeline_caps"].keys()
        )
        assert {"scapy_queue_len", "flow_window_len", "dedup_cache_len", "rule_tracked_events"}.issubset(
            prof["live_counters"].keys()
        )
        assert isinstance(prof["available_interfaces"], list)

        with patch("backend.capture.sniffer.LiveSniffer.start", return_value=(True, None)) as mock_start:
            mode_resp = client.post(
                "/api/capture/mode",
                json={"mode": "live", "interface": "Ethernet"},
            )
            assert mode_resp.status_code == 200
            assert mode_resp.json()["mode"] == "live"
            assert mode_resp.json()["interface"] == "Ethernet"
            mock_start.assert_called_once()

        # Prompt 8: metrics confusion_matrix (5x5), training history, and datasets catalog
        metrics = client.get("/api/metrics").json()
        cm = metrics.get("confusion_matrix")
        assert cm is not None
        assert len(cm["labels"]) == 5
        assert len(cm["matrix"]) == 5 and all(len(row) == 5 for row in cm["matrix"])
        assert len(client.get("/api/training/history").json()["items"]) >= 1
        assert len(client.get("/api/datasets").json()["items"]) >= 1

        # Prompt 9: GET /api/rules + PATCH /api/rules/thresholds
        rules_resp = client.get("/api/rules")
        assert rules_resp.status_code == 200
        rule_names = {item["rule"] for item in rules_resp.json()["items"]}
        assert {"SQLI_SIGNATURE", "SYN_FLOOD", "BRUTE_FORCE", "PORT_SCAN", "ICMP_SWEEP", "C2_BEACONING", "DNS_DGA_TUNNEL"} == rule_names

        tune_resp = client.patch("/api/rules/thresholds", json={"port_scan_threshold": 5})
        assert tune_resp.status_code == 200
        assert tune_resp.json()["thresholds"]["port_scan_threshold"] == 5
        try:
            scan_events = [
                {
                    "src_ip": "198.51.100.88",
                    "dst_ip": "10.0.1.25",
                    "src_port": 41000 + i,
                    "dst_port": 1000 + i,
                    "protocol": "tcp",
                    "flags": "S",
                    "length": 64,
                }
                for i in range(6)
            ]
            ingest_scan = client.post(
                "/api/ingest/events",
                json={"sensor_id": "sensor-edge-02", "events": scan_events},
            )
            assert ingest_scan.status_code == 200
            assert ingest_scan.json()["alerts_generated"] >= 1
            alerts_data = client.get("/api/alerts", params={"sensor_id": "sensor-edge-02"}).json()["items"]
            assert any(a["rule_triggered"] == "PORT_SCAN" for a in alerts_data)
        finally:
            client.patch("/api/rules/thresholds", json={"port_scan_threshold": 15})

        # Prompt 10: Admin /ws/telemetry live inject supports brute_force
        with client.websocket_connect("/ws/telemetry") as tws:
            _ = tws.receive_json()
            tws.send_json({"action": "inject", "scenario": "brute_force"})
            tick = tws.receive_json()
            assert tick["type"] == "telemetry_tick"
            assert any(
                ev.get("rule_triggered") == "BRUTE_FORCE" or ev.get("ml_prediction") == "R2L"
                for ev in tick["events"]
            )

        # Prompt 11: GET /api/sensors tracks local-sensor & ingested remote sensors
        sensors_resp = client.get("/api/sensors")
        assert sensors_resp.status_code == 200
        sensors_map = {s["sensor_id"]: s for s in sensors_resp.json()["items"]}
        assert "local-sensor" in sensors_map
        assert sensors_map["local-sensor"]["status"] == "online"
        assert "sensor-edge-02" in sensors_map
        assert sensors_map["sensor-edge-02"]["packets_ingested"] >= 6
        assert sensors_map["sensor-edge-02"]["alerts_generated"] >= 1

        client.post("/api/capture/mode", json={"mode": "idle"})


def test_multi_interface_wifi_ethernet_hotspot_discovery(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from types import SimpleNamespace

    from backend.api.validation import validate_interface_name
    from backend.capture.sniffer import _discover_capture_targets, LiveSniffer

    # Windows Mobile Hotspot names containing '*' must validate cleanly
    assert validate_interface_name("Local Area Connection* 1") == "Local Area Connection* 1"
    assert validate_interface_name("all") == "all"

    fake_conf = SimpleNamespace(
        use_pcap=True,
        ifaces={
            "wan": SimpleNamespace(
                name="Local Area Connection* 10",
                description="WAN Miniport (Network Monitor)",
                network_name=r"\Device\NPF_{WAN}",
                ip="",
            ),
            "wifi": SimpleNamespace(
                name="Wi-Fi",
                description="MediaTek Wi-Fi 6",
                network_name=r"\Device\NPF_{WIFI}",
                ip="",  # Even without an internet IP, adapter should be discovered
            ),
            "eth": SimpleNamespace(
                name="Ethernet",
                description="Realtek PCIe GbE",
                network_name=r"\Device\NPF_{ETH}",
                ip="192.168.1.104",
            ),
            "hotspot": SimpleNamespace(
                name="Local Area Connection* 1",
                description="Microsoft Wi-Fi Direct Virtual Adapter",
                network_name=r"\Device\NPF_{HOTSPOT}",
                ip="192.168.137.1",
            ),
            "lo": SimpleNamespace(
                name="Loopback Pseudo-Interface 1",
                description="Software Loopback Interface 1",
                network_name=r"\Device\NPF_Loopback",
                ip="127.0.0.1",
            ),
        },
    )

    nets, labels = _discover_capture_targets(fake_conf, lambda: [])
    assert r"\Device\NPF_{WIFI}" in nets
    assert r"\Device\NPF_{ETH}" in nets
    assert r"\Device\NPF_{HOTSPOT}" in nets
    assert r"\Device\NPF_{WAN}" not in nets
    assert r"\Device\NPF_Loopback" not in nets
    assert {"Wi-Fi", "Ethernet", "Local Area Connection* 1"}.issubset(set(labels))

    # Offline loopback-only fallback when no non-loopback adapters exist
    lo_only_conf = SimpleNamespace(
        ifaces={
            "lo": fake_conf.ifaces["lo"],
        }
    )
    lo_nets, lo_labels = _discover_capture_targets(lo_only_conf, lambda: [])
    assert lo_nets == [r"\Device\NPF_Loopback"]
    assert lo_labels == ["Loopback Pseudo-Interface 1"]

    # Verify LiveSniffer.start(interface=None) selects auto/all across multiple interfaces
    class FakeSniffer:
        def __init__(self, **kwargs):
            self.kwargs = kwargs
            self.running = True
            self.thread = object()

        def start(self):
            return None

        def stop(self):
            self.running = False

    monkeypatch.setitem(
        __import__("sys").modules,
        "scapy.config",
        SimpleNamespace(conf=fake_conf),
    )
    monkeypatch.setitem(
        __import__("sys").modules,
        "scapy.interfaces",
        SimpleNamespace(get_if_list=lambda: nets + [r"\Device\NPF_Loopback"]),
    )
    monkeypatch.setitem(
        __import__("sys").modules,
        "scapy.sendrecv",
        SimpleNamespace(AsyncSniffer=FakeSniffer),
    )
    sn = LiveSniffer()
    ok, reason = sn.start()
    assert ok is True and reason is None
    assert sn._auto_all is True
    assert set(sn.active_interfaces) == {"Wi-Fi", "Ethernet", "Local Area Connection* 1"}
    assert sn.interface and sn.interface.startswith("auto/all")
    sn.stop()


def test_ip_reputation_enrichment_and_cdn_downgrade(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_file = tmp_path / "rep_test.db"
    monkeypatch.setenv("NIDS_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")

    # 1. API reputation checks (DNS lookup + invalid IP 422)
    with TestClient(app) as client:
        dns_resp = client.get("/api/reputation/8.8.8.8")
        assert dns_resp.status_code == 200
        assert dns_resp.json()["reputation_label"] == "dns"

        cdn_resp = client.get("/api/reputation/104.16.1.1")
        assert cdn_resp.status_code == 200
        assert cdn_resp.json()["reputation_label"] == "trusted_cdn"

        bad_resp = client.get("/api/reputation/not-an-ip")
        assert bad_resp.status_code == 422

    # 2. Ambiguous ML-only hit toward trusted CDN is downgraded to LOW; deterministic SYN_FLOOD stays CRITICAL
    class StubLowConfML:
        def score_flow(self, features: dict) -> dict:
            return {
                "ml_prediction": "DoS",
                "ml_confidence": 0.85,
                "binary_attack_prob": 0.82,
                "anomaly_score": 0.72,
                "cnn_confidence": 0.80,
                "is_attack": True,
            }

        def score_batch(self, items: list[dict]) -> list[dict]:
            return [self.score_flow(f) for f in items]

    correlator = AlertCorrelator(rule_engine=StatefulRuleEngine(), ml_engine=StubLowConfML(), cooldown_seconds=0.1)  # type: ignore[arg-type]
    extractor = FlowWindowExtractor(window_seconds=10.0)

    cdn_pkt = PacketEvent(
        timestamp=1_700_000_100.0,
        src_ip="198.51.100.12",
        dst_ip="104.16.10.10",
        src_port=52000,
        dst_port=443,
        protocol="tcp",
        service="http",
        flags="SF",
        length=512,
        payload_hints={},
    )
    _, cdn_feats = extractor.process_packet(cdn_pkt)
    cdn_alert = correlator.correlate(cdn_pkt, cdn_feats, source_mode="simulator")
    assert cdn_alert is not None
    assert cdn_alert["reputation_label"] == "trusted_cdn"
    assert cdn_alert["severity"] == "LOW"

    # Deterministic SYN_FLOOD toward CDN must NEVER be suppressed or downgraded
    syn_alerts: list[dict] = []
    for idx in range(55):
        syn_pkt = PacketEvent(
            timestamp=1_700_000_200.0 + idx * 0.01,
            src_ip="198.51.100.13",
            dst_ip="104.16.10.10",
            src_port=40000 + idx,
            dst_port=443,
            protocol="tcp",
            service="http",
            flags="S",
            length=60,
            payload_hints={},
        )
        _, syn_feats = extractor.process_packet(syn_pkt)
        res = correlator.correlate(syn_pkt, syn_feats, source_mode="simulator")
        if res is not None and res["rule_triggered"] == "SYN_FLOOD":
            syn_alerts.append(res)
    assert len(syn_alerts) >= 1
    assert syn_alerts[0]["severity"] == "CRITICAL"


def test_tls_metadata_and_c2_beaconing_rule() -> None:
    import struct

    from backend.capture.sniffer import extract_tls_client_hello_metadata

    # 1. Build a minimal synthetic TLS ClientHello containing SNI "c2.example.org"
    sni_bytes = b"c2.example.org"
    sni_entry = b"\x00" + struct.pack("!H", len(sni_bytes)) + sni_bytes
    sni_ext_body = struct.pack("!H", len(sni_entry)) + sni_entry
    sni_ext = struct.pack("!HH", 0x0000, len(sni_ext_body)) + sni_ext_body
    extensions = struct.pack("!H", len(sni_ext)) + sni_ext

    cipher_suites = struct.pack("!HH", 0x1301, 0xC02F)
    client_hello_body = (
        struct.pack("!H", 0x0303)  # TLS 1.2 legacy version
        + (b"\xAA" * 32)  # random
        + b"\x00"  # session_id length
        + struct.pack("!H", len(cipher_suites))
        + cipher_suites
        + b"\x01\x00"  # compression methods
        + extensions
    )
    handshake = b"\x01" + len(client_hello_body).to_bytes(3, "big") + client_hello_body
    record = b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake

    meta = extract_tls_client_hello_metadata(record)
    assert meta.get("tls_sni") == "c2.example.org"
    assert isinstance(meta.get("ja3_hash"), str) and len(meta["ja3_hash"]) == 32
    assert extract_tls_client_hello_metadata(b"\x16\x03\x01\x00\x05abc") == {}

    # 2. Periodic 2.0s TCP/443 packets trigger C2_BEACONING
    rules = StatefulRuleEngine()
    base_ts = 1_700_001_000.0
    beacon_hits = []
    for idx in range(8):
        pkt = PacketEvent(
            timestamp=base_ts + idx * 2.0,
            src_ip="10.0.2.55",
            dst_ip="198.51.100.200",
            src_port=55000 + idx,
            dst_port=443,
            protocol="tcp",
            service="https",
            flags="PA",
            length=180,
            payload_hints=dict(meta),
        )
        hit = rules.evaluate(pkt)
        if hit is not None:
            beacon_hits.append(hit)
    assert any(h.rule_triggered == "C2_BEACONING" for h in beacon_hits)

    # 3. Erratic intervals must NOT trigger C2_BEACONING
    erratic_rules = StatefulRuleEngine()
    erratic_offsets = [0.0, 0.2, 3.8, 4.1, 12.0, 12.3, 19.5, 29.0]
    for idx, off in enumerate(erratic_offsets):
        pkt = PacketEvent(
            timestamp=base_ts + off,
            src_ip="10.0.2.56",
            dst_ip="198.51.100.201",
            src_port=56000 + idx,
            dst_port=443,
            protocol="tcp",
            service="https",
            flags="PA",
            length=180,
            payload_hints={},
        )
        assert erratic_rules.evaluate(pkt) is None


def test_mitre_tagging_and_incident_grouping(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from backend.capture.sensor_agent import serialize_event

    db_file = tmp_path / "mitre_inc_test.db"
    monkeypatch.setenv("NIDS_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")

    attacker = "198.51.100.99"
    base_ts = time.time()
    events: list[dict] = []
    # Stage 1: Port scan (T1046)
    for i in range(18):
        events.append(
            serialize_event(
                PacketEvent(
                    timestamp=base_ts + i * 0.02,
                    src_ip=attacker,
                    dst_ip="10.0.1.50",
                    src_port=42000 + i,
                    dst_port=100 + i,
                    protocol="tcp",
                    service="other",
                    flags="S",
                    length=64,
                    payload_hints={},
                )
            )
        )
    # Stage 2: Brute force (T1110)
    for i in range(10):
        events.append(
            serialize_event(
                PacketEvent(
                    timestamp=base_ts + 2.0 + i * 0.05,
                    src_ip=attacker,
                    dst_ip="10.0.1.50",
                    src_port=43000 + i,
                    dst_port=22,
                    protocol="tcp",
                    service="ssh",
                    flags="R",
                    length=64,
                    payload_hints={},
                )
            )
        )
    # Stage 3: SQLi (T1190)
    events.append(
        serialize_event(
            PacketEvent(
                timestamp=base_ts + 4.0,
                src_ip=attacker,
                dst_ip="10.0.1.50",
                src_port=44001,
                dst_port=80,
                protocol="tcp",
                service="http",
                flags="PA",
                length=420,
                payload_hints={"payload_preview": "GET /login?user=admin' UNION SELECT password--"},
            )
        )
    )

    with TestClient(app) as client:
        client.delete("/api/alerts")
        res = client.post(
            "/api/ingest/events",
            json={"sensor_id": "sensor-mitre-01", "events": events},
        )
        assert res.status_code == 200
        assert res.json()["alerts_generated"] >= 3

        alerts = client.get("/api/alerts", params={"search": attacker, "limit": 50}).json()["items"]
        tech_ids = {a.get("mitre_technique_id") for a in alerts}
        assert {"T1046", "T1110", "T1190"}.issubset(tech_ids)

        inc_resp = client.get("/api/incidents")
        assert inc_resp.status_code == 200
        matching = [inc for inc in inc_resp.json()["items"] if inc["src_ip"] == attacker]
        assert len(matching) == 1
        assert matching[0]["is_multi_stage"] is True
        assert matching[0]["stage_count"] >= 3


def test_active_response_containment_dry_run_and_guards(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_file = tmp_path / "containment_test.db"
    monkeypatch.setenv("NIDS_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("NIDS_ACTIVE_RESPONSE_MODE", "dry_run")

    with TestClient(app) as client:
        # Protected loopback IP must be refused
        refused = client.post(
            "/api/response/block",
            json={"ip": "127.0.0.1", "duration_minutes": 15, "reason": "test loopback"},
        )
        assert refused.status_code in (400, 422)

        # Public test IP contained safely in dry_run mode
        target_ip = "203.0.113.120"
        blocked = client.post(
            "/api/response/block",
            json={"ip": target_ip, "duration_minutes": 15, "reason": "Automated test containment"},
        )
        assert blocked.status_code == 200
        b_data = blocked.json()
        assert b_data["ip"] == target_ip
        assert b_data["mode"] == "dry_run"

        listed = client.get("/api/response/blocks")
        assert listed.status_code == 200
        assert any(item["ip"] == target_ip for item in listed.json()["items"])

        unblocked = client.delete(f"/api/response/block/{target_ip}")
        assert unblocked.status_code == 200
        assert unblocked.json()["status"] == "unblocked"

        after = client.get("/api/response/blocks").json()["items"]
        assert all(item["ip"] != target_ip for item in after)


def test_host_risk_profiles_aggregation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from datetime import datetime, timezone

    from backend.storage.database import insert_alerts

    db_file = tmp_path / "hosts_test.db"
    monkeypatch.setenv("NIDS_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")

    now_iso = datetime.now(timezone.utc).isoformat()
    sample_alerts = [
        {
            "id": "host-crit-1",
            "timestamp": now_iso,
            "src_ip": "198.51.100.20",
            "dst_ip": "10.0.1.10",
            "src_port": 40001,
            "dst_port": 80,
            "protocol": "TCP",
            "service": "http",
            "severity": "CRITICAL",
            "attack_family": "DoS",
            "rule_triggered": "SYN_FLOOD",
            "ml_prediction": "DoS",
            "ml_confidence": 0.99,
            "anomaly_score": 0.95,
            "cnn_confidence": 0.98,
            "source_mode": "simulator",
            "summary": "critical syn flood",
            "flow_features": {},
        },
        {
            "id": "host-med-1",
            "timestamp": now_iso,
            "src_ip": "198.51.100.21",
            "dst_ip": "10.0.1.11",
            "src_port": 0,
            "dst_port": 0,
            "protocol": "ICMP",
            "service": "eco_i",
            "severity": "MEDIUM",
            "attack_family": "Probe",
            "rule_triggered": "ICMP_SWEEP",
            "ml_prediction": "Probe",
            "ml_confidence": 0.85,
            "anomaly_score": 0.70,
            "cnn_confidence": 0.80,
            "source_mode": "simulator",
            "summary": "medium icmp sweep",
            "flow_features": {},
        },
        {
            "id": "host-local-1",
            "timestamp": now_iso,
            "src_ip": "192.168.1.50",
            "dst_ip": "10.0.1.12",
            "src_port": 51000,
            "dst_port": 443,
            "protocol": "TCP",
            "service": "https",
            "severity": "LOW",
            "attack_family": "Anomaly",
            "rule_triggered": None,
            "ml_prediction": "Anomaly",
            "ml_confidence": 0.65,
            "anomaly_score": 0.60,
            "cnn_confidence": 0.62,
            "source_mode": "live",
            "summary": "low local anomaly",
            "flow_features": {},
        },
    ]

    import asyncio

    with TestClient(app) as client:
        client.delete("/api/alerts")
        asyncio.run(insert_alerts(sample_alerts))

        resp = client.get("/api/hosts")
        assert resp.status_code == 200
        hosts = {h["ip"]: h for h in resp.json()["items"]}
        assert {"198.51.100.20", "198.51.100.21", "192.168.1.50"}.issubset(hosts.keys())
        assert hosts["198.51.100.20"]["risk_score"] > hosts["198.51.100.21"]["risk_score"]
        assert hosts["192.168.1.50"]["inferred_role"] == "Local Host"
        assert hosts["198.51.100.20"]["inferred_role"] == "External Host"


def test_false_positive_calibration_loop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import asyncio
    from datetime import datetime, timezone

    from backend.ml.schema import DATA_DIR
    from backend.storage.database import insert_alerts

    db_file = tmp_path / "calib_test.db"
    monkeypatch.setenv("NIDS_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")

    now_iso = datetime.now(timezone.utc).isoformat()
    fp_ip = "198.51.100.180"
    seeded = [
        {
            "id": f"fp-calib-{idx}",
            "timestamp": now_iso,
            "src_ip": fp_ip,
            "dst_ip": "10.0.1.10",
            "src_port": 50000 + idx,
            "dst_port": 443,
            "protocol": "TCP",
            "service": "http",
            "severity": "MEDIUM",
            "attack_family": "Probe",
            "rule_triggered": None,
            "ml_prediction": "Probe",
            "ml_confidence": 0.72,
            "anomaly_score": 0.65,
            "cnn_confidence": 0.70,
            "source_mode": "simulator",
            "alert_status": "FALSE_POSITIVE",
            "summary": "benign scanner hit",
            "flow_features": {"protocol_type": "tcp", "service": "http", "flag": "SF", "count": 3.0},
        }
        for idx in range(2)
    ]

    export_path = (DATA_DIR / "uploads" / "fp_calibration.csv").resolve()
    try:
        with TestClient(app) as client:
            client.delete("/api/alerts")
            asyncio.run(insert_alerts(seeded))

            sum_resp = client.get("/api/calibration/summary")
            assert sum_resp.status_code == 200
            summary = sum_resp.json()
            assert summary["false_positive_total"] == 2
            assert any(s["src_ip"] == fp_ip for s in summary["suggested_allowlist"])

            exp_resp = client.post("/api/calibration/export-dataset")
            assert exp_resp.status_code == 200
            exp_data = exp_resp.json()
            assert exp_data["filename"] == "fp_calibration.csv"
            assert exp_data["rows"] == 2
            assert export_path.exists()

            with export_path.open("r", encoding="utf-8", newline="") as fh:
                rows = list(csv.DictReader(fh))
            assert len(rows) == 2
            assert all(row["attack_type"] == "normal" for row in rows)
    finally:
        export_path.unlink(missing_ok=True)


def test_process_socket_attribution_and_graceful_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import asyncio
    from datetime import datetime, timezone
    import socket
    from types import SimpleNamespace

    from backend.capture import process_mapper
    from backend.storage.database import insert_alerts

    process_mapper.reset_process_cache()

    fake_conn = SimpleNamespace(
        pid=4120,
        type=socket.SOCK_STREAM,
        laddr=SimpleNamespace(ip="192.168.1.50", port=54321),
        raddr=SimpleNamespace(ip="203.0.113.10", port=443),
    )

    class FakeProc:
        def __init__(self, pid: int) -> None:
            self.pid = pid

        def name(self) -> str:
            return "python.exe"

        def exe(self) -> str:
            return r"C:\Python\python.exe"

    class FakePsutil:
        @staticmethod
        def net_connections(kind: str = "inet"):
            return [fake_conn]

        Process = FakeProc

    monkeypatch.setattr(process_mapper, "psutil", FakePsutil)
    hit = process_mapper.lookup_process_for_socket(
        "192.168.1.50", 54321, "203.0.113.10", 443, "tcp"
    )
    assert hit is not None
    assert hit["pid"] == 4120
    assert hit["process_name"] == "python.exe"
    assert "python.exe" in hit["exe_path"]

    # Permission-denied fallback must return None without crashing
    process_mapper.reset_process_cache()

    class DeniedPsutil:
        @staticmethod
        def net_connections(kind: str = "inet"):
            raise PermissionError("Access denied")

    monkeypatch.setattr(process_mapper, "psutil", DeniedPsutil)
    assert (
        process_mapper.lookup_process_for_socket(
            "192.168.1.50", 54321, "203.0.113.10", 443, "tcp"
        )
        is None
    )

    # Verify process metadata round-trips through SQLite & GET /api/alerts
    db_file = tmp_path / "proc_test.db"
    monkeypatch.setenv("NIDS_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    with TestClient(app) as client:
        client.delete("/api/alerts")
        asyncio.run(
            insert_alerts(
                [
                    {
                        "id": "proc-alert-1",
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "src_ip": "192.168.1.50",
                        "dst_ip": "203.0.113.10",
                        "src_port": 54321,
                        "dst_port": 443,
                        "protocol": "TCP",
                        "service": "https",
                        "severity": "HIGH",
                        "attack_family": "R2L",
                        "rule_triggered": "C2_BEACONING",
                        "ml_prediction": "R2L",
                        "ml_confidence": 0.9,
                        "anomaly_score": 0.82,
                        "cnn_confidence": 0.88,
                        "source_mode": "live",
                        "process_pid": 4120,
                        "process_name": "python.exe",
                        "process_exe": r"C:\Python\python.exe",
                        "summary": "beacon with process attribution",
                        "flow_features": {},
                    }
                ]
            )
        )
        items = client.get("/api/alerts").json()["items"]
        assert len(items) == 1
        assert items[0]["process_pid"] == 4120
        assert items[0]["process_name"] == "python.exe"


def test_ipv6_parsing_and_dns_dga_tunnel_rule(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from scapy.layers.dns import DNS, DNSQR
    from scapy.layers.inet import UDP
    from scapy.layers.inet6 import IPv6

    from backend.capture.sniffer import scapy_packet_to_event
    from backend.detection.mitre import map_mitre_attack

    # 1. Synthetic IPv6 UDP DNS query parsing
    pkt = (
        IPv6(src="2001:db8::10", dst="2001:4860:4860::8888")
        / UDP(sport=53210, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="x9k2m8q4v7z1p5w3r6t0.evil.example"))
    )
    ev = scapy_packet_to_event(pkt)
    assert ev is not None
    assert ev.src_ip == "2001:db8::10"
    assert ev.dst_ip == "2001:4860:4860::8888"
    assert ev.payload_hints.get("dns_qname") == "x9k2m8q4v7z1p5w3r6t0.evil.example"

    # 2. High-entropy DGA domain triggers DNS_DGA_TUNNEL (T1071.004)
    rules = StatefulRuleEngine()
    hit = rules.evaluate(ev)
    assert hit is not None
    assert hit.rule_triggered == "DNS_DGA_TUNNEL"
    assert map_mitre_attack(hit.rule_triggered, hit.attack_family)["mitre_technique_id"] == "T1071.004"

    # 3. Normal domains and .arpa chatter must NOT trigger
    clean_rules = StatefulRuleEngine()
    for idx, domain in enumerate(("api.github.com", "www.google.com", "1.0.0.127.in-addr.arpa")):
        benign = PacketEvent(
            timestamp=1_700_000_000.0 + idx,
            src_ip="10.0.2.15",
            dst_ip="8.8.8.8",
            src_port=51000 + idx,
            dst_port=53,
            protocol="udp",
            service="domain_u",
            flags="SF",
            length=84,
            payload_hints={"dns_qname": domain},
        )
        assert clean_rules.evaluate(benign) is None

    # 4. API simulate dns_tunnel persists alert
    db_file = tmp_path / "dns_tunnel_test.db"
    monkeypatch.setenv("NIDS_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    with TestClient(app) as client:
        client.delete("/api/alerts")
        sim = client.post("/api/simulate", json={"scenario": "dns_tunnel", "rate": 1.0})
        assert sim.status_code == 200
        assert sim.json()["alerts_generated"] >= 1
        client.post("/api/simulate", json={"scenario": "stop", "rate": 1.0})
        alerts = client.get("/api/alerts").json()["items"]
        assert any(a["rule_triggered"] == "DNS_DGA_TUNNEL" for a in alerts)


def test_evidence_ring_buffer_and_pcap_download(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import asyncio
    from datetime import datetime, timezone

    from scapy.layers.inet import IP, TCP
    from scapy.utils import rdpcap

    from backend.capture.evidence_buffer import evidence_buffer
    from backend.storage.database import insert_alerts

    evidence_buffer.clear()
    target_ip = "203.0.113.50"
    for i in range(80):
        raw_frame = bytes(IP(src=target_ip, dst="10.0.1.10") / TCP(sport=40000 + i, dport=443, flags="S"))
        evidence_buffer.record_packet(target_ip, "10.0.1.10", raw_frame, timestamp=time.time() + i * 0.001)

    # Strict cap keeps only newest 50 packets
    assert evidence_buffer.count_for_ip(target_ip) == 50

    db_file = tmp_path / "evidence_test.db"
    monkeypatch.setenv("NIDS_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    with TestClient(app) as client:
        client.delete("/api/alerts")
        asyncio.run(
            insert_alerts(
                [
                    {
                        "id": "ev-alert-1",
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "src_ip": target_ip,
                        "dst_ip": "10.0.1.10",
                        "src_port": 40050,
                        "dst_port": 443,
                        "protocol": "TCP",
                        "service": "https",
                        "severity": "HIGH",
                        "attack_family": "Probe",
                        "rule_triggered": "PORT_SCAN",
                        "ml_prediction": "Probe",
                        "ml_confidence": 0.9,
                        "anomaly_score": 0.8,
                        "cnn_confidence": 0.85,
                        "source_mode": "live",
                        "summary": "evidence test alert",
                        "flow_features": {},
                    }
                ]
            )
        )
        dl = client.get("/api/alerts/ev-alert-1/evidence.pcap")
        assert dl.status_code == 200
        assert dl.content[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4")
        parsed = rdpcap(io.BytesIO(dl.content))
        assert len(parsed) == 50

        assert client.get("/api/alerts/nonexistent-id/evidence.pcap").status_code == 404
        assert client.get("/api/alerts/..%2Fsecret/evidence.pcap").status_code in (404, 422)


def test_model_drift_monitor_detects_distribution_shift(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from backend.api.runtime import runtime

    baseline = {
        "features": {
            "src_bytes": {"mean": 400.0, "std": 120.0, "edges": [0.0, 200.0, 400.0, 600.0, 1000.0], "props": [0.25, 0.25, 0.25, 0.25]},
            "serror_rate": {"mean": 0.05, "std": 0.1, "edges": [0.0, 0.01, 0.05, 0.2, 1.0], "props": [0.4, 0.3, 0.2, 0.1]},
            "count": {"mean": 6.0, "std": 3.0, "edges": [0.0, 3.0, 6.0, 9.0, 20.0], "props": [0.25, 0.25, 0.25, 0.25]},
        }
    }
    runtime.drift_monitor.clear_samples()
    runtime.drift_monitor.set_baseline(baseline)
    try:
        # 1. Baseline-matching flows spread across baseline bins -> fresh
        src_vals = [100.0, 280.0, 480.0, 750.0]
        err_vals = [0.0, 0.0, 0.0, 0.0, 0.03, 0.03, 0.03, 0.1, 0.1, 0.5]
        cnt_vals = [2.0, 4.0, 7.0, 12.0]
        for i in range(40):
            runtime.drift_monitor.record_flow(
                {
                    "src_bytes": src_vals[i % len(src_vals)],
                    "serror_rate": err_vals[i % len(err_vals)],
                    "count": cnt_vals[i % len(cnt_vals)],
                }
            )
        fresh_rep = runtime.drift_monitor.get_report()
        assert fresh_rep["status"] == "fresh"

        # 2. Heavily shifted flows -> drifting / retrain_recommended
        runtime.drift_monitor.clear_samples()
        for _ in range(25):
            runtime.drift_monitor.record_flow({"src_bytes": 20000.0, "serror_rate": 1.0, "count": 240.0})
        shifted = runtime.drift_monitor.get_report()
        assert shifted["status"] in ("drifting", "retrain_recommended")
        shifted_names = {f["feature"] for f in shifted["top_drifted_features"]}
        assert "src_bytes" in shifted_names

        db_file = tmp_path / "drift_test.db"
        monkeypatch.setenv("NIDS_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
        with TestClient(app) as client:
            resp = client.get("/api/models/drift")
            assert resp.status_code == 200
            assert "status" in resp.json() and "overall_psi" in resp.json()
    finally:
        runtime.drift_monitor.clear_samples()


def test_purple_team_selftest_and_coverage_matrix(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_file = tmp_path / "selftest_test.db"
    monkeypatch.setenv("NIDS_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("NIDS_ALLOW_LIVE_CAPTURE", "false")

    with TestClient(app) as client:
        client.delete("/api/alerts")
        run_resp = client.post("/api/selftest/run")
        assert run_resp.status_code == 200
        body = run_resp.json()
        assert body["total"] >= 7
        assert body["passed"] == body["total"], f"Selftest failures: {body['results']}"
        assert body["score_pct"] == 100.0

        # Self-test must run in isolation without polluting live alert history
        alerts_res = client.get("/api/alerts").json()
        assert alerts_res["total"] == 0
        assert all(a.get("source_mode") != "selftest" for a in alerts_res["items"])

        latest = client.get("/api/selftest/latest")
        assert latest.status_code == 200
        assert latest.json()["score_pct"] == 100.0


def test_audit_log_and_posture_report_xss_safety(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import asyncio
    from datetime import datetime, timezone

    from backend.storage.database import insert_alerts

    db_file = tmp_path / "audit_report_test.db"
    monkeypatch.setenv("NIDS_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("NIDS_ACTIVE_RESPONSE_MODE", "dry_run")

    with TestClient(app) as client:
        client.delete("/api/alerts")
        client.post("/api/allowlist", json={"src_ip": "10.0.0.99", "reason": "Audit test"})
        client.post("/api/response/block", json={"ip": "203.0.113.155", "duration_minutes": 15, "reason": "Audit block"})

        logs = client.get("/api/audit-logs")
        assert logs.status_code == 200
        actions = [entry["action"] for entry in logs.json()["items"]]
        assert "alerts_cleared" in actions
        assert "allowlist_added" in actions
        assert "host_contained" in actions

        # Ensure XSS payload in alert summary is strictly HTML-escaped in posture report
        asyncio.run(
            insert_alerts(
                [
                    {
                        "id": "xss-report-1",
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "src_ip": "198.51.100.22",
                        "dst_ip": "10.0.1.10",
                        "src_port": 12345,
                        "dst_port": 80,
                        "protocol": "TCP",
                        "service": "http",
                        "severity": "HIGH",
                        "attack_family": "R2L",
                        "rule_triggered": "SQLI_SIGNATURE",
                        "ml_prediction": "R2L",
                        "ml_confidence": 0.9,
                        "anomaly_score": 0.8,
                        "cnn_confidence": 0.88,
                        "source_mode": "simulator",
                        "summary": "<script>alert(1)</script> malicious payload",
                        "flow_features": {},
                    }
                ]
            )
        )
        rep = client.get("/api/reports/posture.html")
        assert rep.status_code == 200
        assert "text/html" in rep.headers["content-type"]
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in rep.text
        assert "<script>alert(1)</script>" not in rep.text


def test_plain_english_brief_and_chat_webhook_formats(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from backend.api.config import format_webhook_payload
    from backend.api.runtime import runtime

    sample_alert = {
        "severity": "CRITICAL",
        "rule_triggered": "SQLI_SIGNATURE",
        "mitre_technique_id": "T1190",
        "src_ip": "198.51.100.70",
        "dst_ip": "10.0.1.10",
        "dst_port": 80,
        "summary": "Detected <script>alert(1)</script> SQLi",
    }

    slack = format_webhook_payload(sample_alert, "slack")
    assert "blocks" in slack and "&lt;script&gt;" in slack["text"]

    discord = format_webhook_payload(sample_alert, "discord")
    assert "embeds" in discord and "&lt;script&gt;" in discord["embeds"][0]["description"]

    telegram = format_webhook_payload(sample_alert, "telegram")
    assert "text" in telegram and "&lt;script&gt;" in telegram["text"]

    generic = format_webhook_payload(sample_alert, "generic")
    assert generic["event"] == "nids_alert"

    sent: list[tuple[str, dict]] = []

    async def fake_send(url: str, body: dict) -> None:
        sent.append((url, body))

    db_file = tmp_path / "brief_webhook_test.db"
    monkeypatch.setenv("NIDS_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("NIDS_ALERT_WEBHOOK_URL", "https://hooks.example.org/nids-test")
    monkeypatch.setenv("NIDS_ALERT_WEBHOOK_FORMAT", "slack")
    monkeypatch.setattr(runtime, "send_webhook_payload", fake_send)

    with TestClient(app) as client:
        client.delete("/api/alerts")
        client.post("/api/simulate", json={"scenario": "port_scan", "rate": 1.0})
        client.post("/api/simulate", json={"scenario": "stop", "rate": 1.0})

        inc = client.get("/api/incidents").json()["items"]
        assert len(inc) >= 1
        brief = inc[0].get("plain_english_brief", "")
        assert "203.0.113.77" in brief
        assert "Recommended action:" in brief

        test_hook = client.post("/api/integrations/webhook/test")
        assert test_hook.status_code == 200
        assert test_hook.json()["format"] == "slack"
        assert len(sent) >= 1
        assert "blocks" in sent[-1][1]


def test_sensor_agent_api_key_header_and_config(tmp_path: Path) -> None:
    import json
    from unittest.mock import MagicMock, patch

    from backend.capture.sensor_agent import forward_events, load_sensor_config

    cfg_file = tmp_path / "sensor.json"
    cfg_file.write_text(
        json.dumps(
            {
                "server": "https://nids-example.onrender.com",
                "sensor_id": "laptop-99",
                "api_key": "sk_test_123",
                "interval": 2.0,
            }
        ),
        encoding="utf-8",
    )
    loaded = load_sensor_config(cfg_file)
    assert loaded["sensor_id"] == "laptop-99"
    assert loaded["api_key"] == "sk_test_123"

    captured_headers: dict[str, str] = {}

    class FakeResp:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self) -> bytes:
            return b'{"status":"ingested","events_processed":1,"alerts_generated":0}'

    def fake_urlopen(req, timeout=5.0):
        nonlocal captured_headers
        captured_headers = {k.lower(): v for k, v in req.header_items()}
        return FakeResp()

    pkt = PacketEvent(
        timestamp=1_700_000_000.0,
        src_ip="10.0.2.15",
        dst_ip="10.0.1.10",
        src_port=51234,
        dst_port=443,
        protocol="tcp",
        service="https",
        flags="SF",
        length=120,
        payload_hints={},
    )
    with patch("urllib.request.urlopen", side_effect=fake_urlopen):
        res = forward_events("https://nids-example.onrender.com", "laptop-99", [pkt], api_key="sk_test_123")
    assert res["status"] == "ingested"
    assert captured_headers.get("x-sensor-key") == "sk_test_123"
    assert "authorization" not in captured_headers
