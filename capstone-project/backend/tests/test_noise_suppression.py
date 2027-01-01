"""Unit tests for alert provenance, benign DNS/loopback suppression, and ML-only noise gating."""

from __future__ import annotations

import pytest

from backend.capture.flow_extractor import PacketEvent
from backend.detection.correlator import AlertCorrelator
from backend.detection.rules import RuleHit


class _StubMLEngine:
    def __init__(self, pred: str = "DoS", conf: float = 0.72, cnn: float = 0.70, is_attack: bool = True) -> None:
        self.pred = pred
        self.conf = conf
        self.cnn = cnn
        self.is_attack = is_attack

    def score_flow(self, _features: dict) -> dict:
        return {
            "is_attack": self.is_attack,
            "ml_prediction": self.pred,
            "ml_confidence": self.conf,
            "cnn_confidence": self.cnn,
            "binary_attack_prob": self.conf,
            "anomaly_score": 0.68,
        }

    def score_batch(self, items: list[dict]) -> list[dict]:
        return [self.score_flow(f) for f in items]


def _pkt(src: str, dst: str, sport: int = 50000, dport: int = 443, ts: float = 1000.0) -> PacketEvent:
    return PacketEvent(
        timestamp=ts,
        src_ip=src,
        dst_ip=dst,
        src_port=sport,
        dst_port=dport,
        protocol="tcp",
        service="http",
        flags="SF",
        length=200,
    )


def test_benign_dns_and_low_conf_ml_suppressed_on_live(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NIDS_SUPPRESS_BENIGN_INFRA", "true")
    monkeypatch.setenv("NIDS_ML_ONLY_MIN_CONFIDENCE", "0.88")
    corr = AlertCorrelator(ml_engine=_StubMLEngine(pred="DoS", conf=0.72, cnn=0.70))

    # 8.8.8.8 DNS/ICMP false positive suppressed on live mode
    assert corr._build_alert(_pkt("8.8.8.8", "192.168.1.104", dport=0), {}, None, corr.ml_engine.score_flow({}), "live") is None
    # Local gateway DNS port 53 suppressed on live mode
    assert corr._build_alert(_pkt("192.168.1.104", "192.168.1.1", dport=53), {}, None, corr.ml_engine.score_flow({}), "live") is None
    # Loopback suppressed on live mode
    assert corr._build_alert(_pkt("127.0.0.1", "127.0.0.1", dport=8005), {}, None, corr.ml_engine.score_flow({}), "live") is None
    # Public IP below 0.88 threshold suppressed on live mode
    assert corr._build_alert(_pkt("104.18.26.48", "192.168.1.104", dport=443), {}, None, corr.ml_engine.score_flow({}), "live") is None


def test_rule_confirmed_never_suppressed_and_tagged(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NIDS_SUPPRESS_BENIGN_INFRA", "true")
    monkeypatch.setenv("NIDS_ML_ONLY_MIN_CONFIDENCE", "0.95")
    corr = AlertCorrelator(ml_engine=_StubMLEngine(pred="Normal", conf=0.20, cnn=0.20, is_attack=False))
    hit = RuleHit(
        rule_triggered="SYN_FLOOD",
        severity="CRITICAL",
        attack_family="DoS",
        summary="Test SYN flood hit",
    )

    alert = corr._build_alert(_pkt("127.0.0.1", "127.0.0.1", dport=80), {}, hit, corr.ml_engine.score_flow({}), "live")
    assert alert is not None
    assert alert["detection_source"] == "rule_confirmed"
    assert alert["rule_triggered"] == "SYN_FLOOD"


def test_ml_only_high_conf_tagged_and_uses_longer_cooldown(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NIDS_SUPPRESS_BENIGN_INFRA", "true")
    monkeypatch.setenv("NIDS_ML_ONLY_MIN_CONFIDENCE", "0.88")
    monkeypatch.setenv("NIDS_ML_ONLY_COOLDOWN_SECONDS", "15")
    corr = AlertCorrelator(ml_engine=_StubMLEngine(pred="Probe", conf=0.93, cnn=0.91))

    first = corr._build_alert(_pkt("198.51.100.10", "192.168.1.104", ts=100.0), {}, None, corr.ml_engine.score_flow({}), "live")
    assert first is not None
    assert first["detection_source"] == "ml_suspicion"

    # Suppressed within 15s ML-only cooldown
    second = corr._build_alert(_pkt("198.51.100.10", "192.168.1.104", ts=108.0), {}, None, corr.ml_engine.score_flow({}), "live")
    assert second is None

    # Allowed after 15s
    third = corr._build_alert(_pkt("198.51.100.10", "192.168.1.104", ts=116.0), {}, None, corr.ml_engine.score_flow({}), "live")
    assert third is not None
