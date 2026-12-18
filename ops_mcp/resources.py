"""只读 MCP Resources：为 Agent 提供低噪音、已脱敏的实时运维上下文快照."""

from __future__ import annotations

import json

from mcp.server.fastmcp import FastMCP

from ops_mcp.adapters import CONFIG_SCHEMA_DOCS, ENV_WHITELIST
from ops_mcp.adapters.backend_client import BackendApiError
from ops_mcp.context import OpsContext
from ops_mcp.security import redact_data


def register_resources(mcp: FastMCP, ctx: OpsContext) -> None:
    @mcp.resource("ops://health/summary", mime_type="application/json")
    async def health_summary_resource() -> str:
        """当前系统健康、后端可达性与本地 SQLite 状态摘要."""
        health: object
        try:
            health = await ctx.backend.get("/health", auth_required=False)
        except BackendApiError as exc:
            health = {"reachable": False, "error": str(exc)}

        payload = {
            "base_url": ctx.settings.base_url,
            "backend_health": health,
            "database": ctx.sqlite_ops.inspect(include_integrity_check=False),
            "docker_available": ctx.docker_ops.available,
        }
        return json.dumps(redact_data(payload), ensure_ascii=False, indent=2)

    @mcp.resource("ops://config/effective", mime_type="application/json")
    async def effective_config_resource() -> str:
        """三层合并且已脱敏的当前有效配置视图."""
        system_settings: object
        try:
            system_settings = await ctx.backend.get("/system-settings")
        except BackendApiError as exc:
            system_settings = {"unavailable": str(exc)}

        payload = {
            "layer_env": ctx.config_store.get_effective_env_view(),
            "layer_global_config": ctx.config_store.filter_global_by_domain("all"),
            "layer_system_settings": system_settings,
        }
        return json.dumps(redact_data(payload), ensure_ascii=False, indent=2)

    @mcp.resource("ops://config/schema", mime_type="application/json")
    def config_schema_resource() -> str:
        """global_config.yml 与白名单环境变量的字段约束、类型与生效方式说明."""
        payload = {
            "global_config_schema": CONFIG_SCHEMA_DOCS,
            "env_whitelist": ENV_WHITELIST,
            "notes": [
                "layer_env 与 layer_global_config 修改后需重启服务生效",
                "layer_system_settings 修改后即时生效",
                "修改 global_config.yml 必须先使用 config_update_global(dry_run=True) 预览 diff",
            ],
        }
        return json.dumps(payload, ensure_ascii=False, indent=2)

    @mcp.resource("ops://docs/runbook", mime_type="text/markdown")
    def runbook_resource() -> str:
        """项目核心运维手册摘要（从仓库 docs/ 汇总）."""
        sections: list[str] = ["# 闲鱼管理系统运维 Runbook\n"]
        for rel in ("docs/configuration.md", "docs/release.md", "docs/faq.md"):
            path = ctx.settings.project_root / rel
            if path.exists():
                content = path.read_text(encoding="utf-8", errors="replace")
                sections.append(f"## 来源: {rel}\n\n{content[:4000]}\n")
        return "\n---\n".join(sections)

    @mcp.resource("ops://audit/recent", mime_type="application/json")
    def recent_audit_resource() -> str:
        """最近 50 条 MCP 运维操作审计记录."""
        records = ctx.audit.read_recent(limit=50)
        return json.dumps({"count": len(records), "records": records}, ensure_ascii=False, indent=2)
