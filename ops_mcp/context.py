"""运维 MCP 运行上下文与统一结构化返回封装."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

from ops_mcp.adapters import BackendClient, ConfigStore, DockerOps, SqliteOps
from ops_mcp.security import AuditLogger, PolicyEngine, RiskLevel, redact_data
from ops_mcp.settings import OpsMcpSettings


@dataclass
class OpsContext:
    settings: OpsMcpSettings
    policy: PolicyEngine
    audit: AuditLogger
    backend: BackendClient
    config_store: ConfigStore
    sqlite_ops: SqliteOps
    docker_ops: DockerOps

    @classmethod
    def create(
        cls,
        settings: OpsMcpSettings | None = None,
        backend: BackendClient | None = None,
    ) -> "OpsContext":
        cfg = settings or OpsMcpSettings.from_env()
        assert cfg.audit_log_path is not None
        return cls(
            settings=cfg,
            policy=PolicyEngine(cfg),
            audit=AuditLogger(cfg.audit_log_path),
            backend=backend or BackendClient(cfg),
            config_store=ConfigStore(cfg),
            sqlite_ops=SqliteOps(cfg),
            docker_ops=DockerOps(cfg),
        )


def make_response(
    *,
    status: str,
    summary: str,
    data: Any = None,
    warnings: list[str] | None = None,
    next_actions: list[str] | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """构建面向 Agent 的统一结构化输出（默认经过全量脱敏）."""
    body: dict[str, Any] = {
        "status": status,
        "summary": summary,
        "data": redact_data(data) if data is not None else {},
        "warnings": [redact_data(w) for w in (warnings or [])],
        "next_actions": next_actions or [],
    }
    if extra:
        body.update(redact_data(extra))
    return body


async def execute_tool(
    ctx: OpsContext,
    *,
    tool_name: str,
    risk_level: RiskLevel,
    args: dict[str, Any],
    handler: Callable[[], Awaitable[dict[str, Any]]],
    dry_run: bool = False,
    confirm_token: str | None = None,
) -> dict[str, Any]:
    """统一执行管道：权限检查 -> 执行 -> 自动脱敏 -> 审计留痕."""
    start = time.perf_counter()
    decision = ctx.policy.check(
        risk_level,
        tool_name,
        args,
        dry_run=dry_run,
        confirm_token=confirm_token,
    )

    if not decision.allowed:
        duration_ms = (time.perf_counter() - start) * 1000
        status = "confirmation_required" if decision.requires_confirmation else "denied"
        resp = make_response(
            status=status,
            summary=decision.reason,
            data={"risk_level": risk_level.value},
            extra={"confirm_token": decision.confirm_token} if decision.confirm_token else None,
            next_actions=(
                [f"向用户确认影响后，传入 confirm_token='{decision.confirm_token}' 且 dry_run=false 重新调用 {tool_name}"]
                if decision.confirm_token
                else ["检查环境变量 OPS_MCP_ALLOW_WRITE / OPS_MCP_ALLOW_DESTRUCTIVE 配置"]
            ),
        )
        ctx.audit.record(
            tool=tool_name,
            risk_level=risk_level.value,
            args=args,
            status=status,
            duration_ms=duration_ms,
            dry_run=dry_run,
            summary=decision.reason,
        )
        return resp

    try:
        result = await handler()
        duration_ms = (time.perf_counter() - start) * 1000
        ctx.audit.record(
            tool=tool_name,
            risk_level=risk_level.value,
            args=args,
            status=str(result.get("status", "ok")),
            duration_ms=duration_ms,
            dry_run=dry_run,
            summary=str(result.get("summary", "")),
        )
        return result
    except Exception as exc:
        duration_ms = (time.perf_counter() - start) * 1000
        ctx.audit.record(
            tool=tool_name,
            risk_level=risk_level.value,
            args=args,
            status="error",
            duration_ms=duration_ms,
            dry_run=dry_run,
            summary=f"{tool_name} 执行失败",
            error=str(exc),
        )
        return make_response(
            status="error",
            summary=f"{tool_name} 执行失败: {exc}",
            warnings=[str(exc)],
            next_actions=["查看 ops_query_logs 或 ops_health_overview 排查根因"],
        )
