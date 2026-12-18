"""安全层单测：脱敏器、L0/L1/L2 策略与审计日志."""

from __future__ import annotations

from pathlib import Path

from ops_mcp.security import AuditLogger, PolicyEngine, RiskLevel, redact_data, redact_text
from ops_mcp.settings import OpsMcpSettings


def test_redact_data_masks_secrets_and_keeps_safe_fields():
    raw = {
        "cookie_id": "acc_001",
        "enabled": True,
        "COOKIES": {"value": "cookie2=abcdef123456; _m_h5_tk=xyz987_12345", "last_update_time": "2026-12-18"},
        "api_key": "sk-proj-1234567890abcdef",
        "smtp_password": "my-secret-password",
        "heartbeat_interval": 15,
    }
    redacted = redact_data(raw)
    assert redacted["cookie_id"] == "acc_001"
    assert redacted["enabled"] is True
    assert redacted["heartbeat_interval"] == 15
    assert "abcdef123456" not in str(redacted["COOKIES"]["value"])
    assert "1234567890abcdef" not in str(redacted["api_key"])
    assert "my-secret-password" not in str(redacted["smtp_password"])


def test_redact_text_masks_inline_tokens_and_cookies():
    line = (
        "ERROR request failed Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc "
        "cookie2=secretval123 _m_h5_tk=tk999999 key=sk-abcdefghijklmno123"
    )
    cleaned = redact_text(line)
    assert "eyJhbGciOiJIUzI1NiJ9" not in cleaned
    assert "secretval123" not in cleaned
    assert "tk999999" not in cleaned
    assert "sk-abcdefghijklmno123" not in cleaned


def test_policy_engine_l0_l1_l2_and_confirm_token(tmp_path: Path):
    settings = OpsMcpSettings(
        project_root=tmp_path,
        allow_write=False,
        allow_destructive=False,
    )
    engine = PolicyEngine(settings)

    # L0 始终允许
    assert engine.check(RiskLevel.L0_READ, "ops_health_overview").allowed is True
    # L1 在只读模式下拒绝正式写入，但允许 dry_run
    assert engine.check(RiskLevel.L1_WRITE, "config_update_global", dry_run=False).allowed is False
    assert engine.check(RiskLevel.L1_WRITE, "config_update_global", dry_run=True).allowed is True
    # L2 在未开启开关时拒绝
    assert engine.check(RiskLevel.L2_DESTRUCTIVE, "maintenance_apply_update").allowed is False

    # 开启 L2 后需两阶段确认
    settings_l2 = OpsMcpSettings(project_root=tmp_path, allow_write=True, allow_destructive=True)
    engine_l2 = PolicyEngine(settings_l2)

    preview = engine_l2.check(RiskLevel.L2_DESTRUCTIVE, "maintenance_apply_update", {"action": "apply"}, dry_run=True)
    assert preview.allowed is False
    assert preview.requires_confirmation is True
    assert preview.confirm_token is not None

    # 参数变更时拒绝
    mismatch = engine_l2.check(
        RiskLevel.L2_DESTRUCTIVE,
        "maintenance_apply_update",
        {"action": "cleanup_backups"},
        dry_run=False,
        confirm_token=preview.confirm_token,
    )
    assert mismatch.allowed is False

    # 匹配参数放行，且令牌一次性消费
    ok = engine_l2.check(
        RiskLevel.L2_DESTRUCTIVE,
        "maintenance_apply_update",
        {"action": "apply"},
        dry_run=False,
        confirm_token=preview.confirm_token,
    )
    assert ok.allowed is True

    replay = engine_l2.check(
        RiskLevel.L2_DESTRUCTIVE,
        "maintenance_apply_update",
        {"action": "apply"},
        dry_run=False,
        confirm_token=preview.confirm_token,
    )
    assert replay.allowed is False


def test_audit_logger_redacts_and_reads_recent(tmp_path: Path):
    audit = AuditLogger(tmp_path / "logs" / "audit.jsonl")
    audit.record(
        tool="config_manage_ai_reply",
        risk_level="L1",
        args={"cookie_id": "c1", "api_key": "sk-secret1234567890"},
        status="ok",
        duration_ms=12.34,
        summary="updated",
    )
    records = audit.read_recent(limit=10)
    assert len(records) == 1
    assert records[0]["tool"] == "config_manage_ai_reply"
    assert "sk-secret1234567890" not in str(records[0]["args"])
