"""Tests for webhook config/SSRF guard/masking and executive print-ready posture report."""

from __future__ import annotations

from pathlib import Path

import pytest

from backend.api import webhook_store


def test_webhook_validation_blocks_ssrf(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NIDS_ALLOW_LOCAL_WEBHOOKS", "false")
    with pytest.raises(ValueError):
        webhook_store.validate_webhook_url("http://127.0.0.1:9000/hook")
    with pytest.raises(ValueError):
        webhook_store.validate_webhook_url("http://localhost:8000/hook")
    with pytest.raises(ValueError):
        webhook_store.validate_webhook_url("http://169.254.169.254/latest/meta-data")
    with pytest.raises(ValueError):
        webhook_store.validate_webhook_url("ftp://example.com/hook")

    ok = webhook_store.validate_webhook_url("https://discord.com/api/webhooks/12345/secret_token_9876")
    assert ok.startswith("https://discord.com/")


def test_webhook_masking_and_persistence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_path = tmp_path / "webhook_config.json"
    monkeypatch.setattr(webhook_store, "WEBHOOK_CONFIG_PATH", fake_path)
    monkeypatch.setenv("NIDS_ALLOW_LOCAL_WEBHOOKS", "false")

    saved = webhook_store.save_webhook_config(
        url="https://hooks.slack.com/services/T000/B000/SUPERSECRET1234",
        fmt="slack",
        min_severity="CRITICAL",
        enabled=True,
    )
    assert saved["configured"] is True
    assert saved["enabled"] is True
    assert saved["format"] == "slack"
    assert saved["min_severity"] == "CRITICAL"
    assert "SUPERSECRET" not in saved["masked_url"]
    assert saved["masked_url"].endswith("1234")
    assert fake_path.is_file()
