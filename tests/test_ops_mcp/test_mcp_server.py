"""MCP 服务端装配与端到端工具调用测试."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from pathlib import Path
from typing import Any

import httpx
import yaml

from ops_mcp.adapters import BackendClient
from ops_mcp.context import OpsContext
from ops_mcp.server import create_server
from ops_mcp.settings import OpsMcpSettings


def _bootstrap_workspace(tmp_path: Path) -> OpsMcpSettings:
    cfg = {
        "HEARTBEAT_INTERVAL": 15,
        "HEARTBEAT_TIMEOUT": 30,
        "COOKIES": {"value": "cookie2=verysecretvalue", "last_update_time": ""},
        "RISK_CONTROL": {"night_mode_enabled": False, "night_start_hour": 1, "night_end_hour": 6},
    }
    (tmp_path / "global_config.yml").write_text(yaml.safe_dump(cfg, allow_unicode=True), encoding="utf-8")
    (tmp_path / ".env").write_text("ADMIN_PASSWORD=admin123\nJWT_SECRET_KEY=default-secret-key\n", encoding="utf-8")

    db_path = tmp_path / "data" / "xianyu_data.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.execute("CREATE TABLE system_settings (key TEXT PRIMARY KEY, value TEXT)")
    conn.commit()
    conn.close()

    logs_dir = tmp_path / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    (logs_dir / "app.log").write_text(
        "2026-12-18 09:00:00 | ERROR | test - failed Authorization: Bearer secret_jwt_123\n",
        encoding="utf-8",
    )

    return OpsMcpSettings(
        project_root=tmp_path,
        base_url="http://mock.local",
        admin_token="mock-admin-token",
        db_path=db_path,
        allow_write=True,
        allow_destructive=True,
    )


def _mock_backend_transport() -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/health":
            return httpx.Response(200, json={"status": "healthy", "services": {"database": "ok", "cookie_manager": "ok"}})
        if path == "/admin/stats":
            return httpx.Response(200, json={"users": {"total": 3}, "cookies": {"total": 5}})
        if path == "/system-settings":
            return httpx.Response(200, json={"registration_enabled": "true", "smtp_password": ""})
        if path == "/admin/cookies":
            return httpx.Response(200, json=[{"id": "c1", "cookie": "cookie2=leakme123", "enabled": True}])
        if path == "/cookies/c1/runtime-status":
            return httpx.Response(200, json={"running": False})
        if path == "/qr-login/cooldown-status/c1":
            return httpx.Response(200, json={"in_cooldown": True, "remaining_seconds": 120})
        if path == "/cookie/c1/proxy":
            return httpx.Response(200, json={"proxy_url": ""})
        if path == "/cookies/c1/ai-manual-pause":
            return httpx.Response(200, json={"paused": False})
        if path == "/api/update/restart":
            return httpx.Response(200, json={"msg": "restarting"})
        return httpx.Response(404, json={"detail": f"not mocked: {path}"})

    return httpx.MockTransport(handler)


def _extract_tool_json(call_result: Any) -> dict[str, Any]:
    # FastMCP.call_tool 可能返回 (content_list, structured_dict) 或 content_list
    if isinstance(call_result, tuple) and len(call_result) == 2 and isinstance(call_result[1], dict):
        return call_result[1]
    contents = call_result[0] if isinstance(call_result, tuple) else call_result
    for item in contents:
        text = getattr(item, "text", None)
        if text:
            return json.loads(text)
    raise AssertionError(f"无法解析工具返回: {call_result!r}")


def test_server_registers_all_primitives(tmp_path: Path):
    settings = _bootstrap_workspace(tmp_path)
    ctx = OpsContext.create(settings=settings, backend=BackendClient(settings, transport=_mock_backend_transport()))
    mcp, _ = create_server(ctx=ctx)

    tools = asyncio.run(mcp.list_tools())
    resources = asyncio.run(mcp.list_resources())
    prompts = asyncio.run(mcp.list_prompts())

    assert len(tools) == 21
    assert len(resources) == 5
    assert len(prompts) == 4


def test_end_to_end_ops_workflows(tmp_path: Path):
    settings = _bootstrap_workspace(tmp_path)
    ctx = OpsContext.create(settings=settings, backend=BackendClient(settings, transport=_mock_backend_transport()))
    mcp, _ = create_server(ctx=ctx)

    async def _run_scenario() -> None:
        # 1. 健康体检（宿主机磁盘使用率可能触发 degraded 告警，故校验后端健康与可达性）
        health = _extract_tool_json(await mcp.call_tool("ops_health_overview", {}))
        assert health["status"] in {"healthy", "degraded"}
        assert health["data"]["backend_reachable"] is True
        assert health["data"]["health"]["status"] == "healthy"

        # 2. 安全审计应检出默认密码和默认 JWT
        sec = _extract_tool_json(await mcp.call_tool("ops_security_audit", {}))
        assert sec["status"] == "warning"
        finding_items = {f["item"] for f in sec["data"]["findings"]}
        assert "ADMIN_PASSWORD" in finding_items
        assert "JWT_SECRET_KEY" in finding_items

        # 3. 账号列表脱敏
        accounts = _extract_tool_json(await mcp.call_tool("account_list_status", {}))
        assert "leakme123" not in json.dumps(accounts)

        # 4. 单账号诊断识别冷却期与未运行
        diag = _extract_tool_json(await mcp.call_tool("account_diagnose", {"cookie_id": "c1"}))
        assert diag["status"] == "warning"
        assert len(diag["warnings"]) >= 2

        # 5. 本地日志检索自动脱敏
        logs = _extract_tool_json(await mcp.call_tool("ops_query_logs", {"source": "local", "level": "ERROR"}))
        assert logs["data"]["count"] == 1
        assert "secret_jwt_123" not in json.dumps(logs)

        # 6. L2 重启两阶段确认
        preview = _extract_tool_json(
            await mcp.call_tool("maintenance_service_control", {"action": "restart", "via": "api", "dry_run": True})
        )
        assert preview["status"] == "confirmation_required"
        token = preview["confirm_token"]
        assert token

        confirmed = _extract_tool_json(
            await mcp.call_tool(
                "maintenance_service_control",
                {"action": "restart", "via": "api", "dry_run": False, "confirm_token": token},
            )
        )
        assert confirmed["status"] == "ok"

        # 7. 审计历史记录了以上全部调用
        audit = _extract_tool_json(await mcp.call_tool("ops_audit_history", {"limit": 20}))
        assert audit["data"]["count"] >= 6

    asyncio.run(_run_scenario())
