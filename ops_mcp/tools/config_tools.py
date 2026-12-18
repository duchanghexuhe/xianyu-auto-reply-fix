"""模块 B：三层配置治理、Schema 校验、差异化修改与 AI 回复配置管理（5 个工具）."""

from __future__ import annotations

from typing import Any

from mcp.server.fastmcp import FastMCP

from ops_mcp.adapters.backend_client import BackendApiError
from ops_mcp.context import OpsContext, execute_tool, make_response
from ops_mcp.security import RiskLevel


def register_config_tools(mcp: FastMCP, ctx: OpsContext) -> None:
    @mcp.tool()
    async def config_get_effective(domain: str = "all") -> dict[str, Any]:
        """按域查看三层有效配置（.env 环境变量 + global_config.yml + 运行时 system_settings），全部自动脱敏.

        domain 可选值: all, risk_control, slider, websocket, auto_reply, logging, item_detail
        """

        async def _run() -> dict[str, Any]:
            warnings: list[str] = []
            global_cfg = ctx.config_store.filter_global_by_domain(domain)
            env_view = ctx.config_store.get_effective_env_view()

            system_settings: Any = None
            try:
                system_settings = await ctx.backend.get("/system-settings")
            except BackendApiError as exc:
                warnings.append(f"无法读取运行时 /system-settings（仅返回本地配置层）: {exc}")

            return make_response(
                status="ok" if not warnings else "partial",
                summary=f"已获取配置域 '{domain}' 的三层脱敏视图",
                data={
                    "domain": domain,
                    "layer_env": env_view,
                    "layer_global_config": global_cfg,
                    "layer_system_settings": system_settings,
                },
                warnings=warnings,
                next_actions=["修改 global_config.yml 请使用 config_update_global(dry_run=true) 先预览 diff"],
            )

        return await execute_tool(
            ctx,
            tool_name="config_get_effective",
            risk_level=RiskLevel.L0_READ,
            args={"domain": domain},
            handler=_run,
        )

    @mcp.tool()
    async def config_validate() -> dict[str, Any]:
        """校验 global_config.yml 与 .env 的语法、取值约束、跨字段一致性及 Docker 挂载注意事项."""

        async def _run() -> dict[str, Any]:
            report = ctx.config_store.validate_all()
            status = "ok" if report["valid"] else "invalid"
            return make_response(
                status=status,
                summary="配置校验通过" if report["valid"] else f"配置校验发现 {len(report['errors'])} 项错误",
                data=report,
                warnings=report.get("warnings", []),
                next_actions=(
                    ["根据 errors 修复对应字段后重新执行 config_validate"]
                    if not report["valid"]
                    else []
                ),
            )

        return await execute_tool(ctx, tool_name="config_validate", risk_level=RiskLevel.L0_READ, args={}, handler=_run)

    @mcp.tool()
    async def config_update_global(
        updates: dict[str, Any],
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """按点号路径更新 global_config.yml（如 {'RISK_CONTROL.night_mode_enabled': true}）.

        默认 dry_run=true 返回校验结果与 Unified Diff；dry_run=false 时自动先在 backups/config/ 留存快照再原子写入。
        """

        async def _run() -> dict[str, Any]:
            res = ctx.config_store.update_global_config(updates, dry_run=dry_run)
            if dry_run:
                summary = f"[预览] 将修改 {len(updates)} 项 global_config.yml 配置（尚未写入）"
                next_actions = ["确认 diff 无误后，设置 dry_run=false 执行写入"]
            elif res["applied"]:
                summary = f"已更新 {len(updates)} 项 global_config.yml 配置并保存快照"
                next_actions = ["global_config.yml 需重启服务生效，可通过 maintenance_service_control 重启"]
            else:
                summary = "目标值与当前配置一致，未产生变更"
                next_actions = []

            return make_response(
                status="preview" if dry_run else "ok",
                summary=summary,
                data=res,
                next_actions=next_actions,
            )

        return await execute_tool(
            ctx,
            tool_name="config_update_global",
            risk_level=RiskLevel.L1_WRITE,
            args={"updates": updates, "dry_run": dry_run},
            handler=_run,
            dry_run=dry_run,
        )

    @mcp.tool()
    async def config_update_system_setting(
        key: str,
        value: str,
        description: str | None = None,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """更新运行时数据库中的白名单 system_settings（即时生效，无需重启）.

        常见键: registration_enabled, login_captcha_enabled, show_default_login_info,
        message_debounce_delay, risk_control_night_mode_enabled, risk_control_night_start_hour,
        risk_control_night_end_hour, theme_color
        """

        async def _run() -> dict[str, Any]:
            current = await ctx.backend.get("/system-settings")
            old_val = current.get(key) if isinstance(current, dict) else None

            if dry_run:
                return make_response(
                    status="preview",
                    summary=f"[预览] 将更新系统设置 {key}: {old_val!r} -> {value!r}（即时生效）",
                    data={"key": key, "old_value": old_val, "new_value": value, "restart_required": False},
                    next_actions=["确认后设置 dry_run=false 执行更新"],
                )

            payload: dict[str, Any] = {"value": value}
            if description is not None:
                payload["description"] = description
            resp = await ctx.backend.put(f"/system-settings/{key}", json_body=payload)
            return make_response(
                status="ok",
                summary=f"系统设置 {key} 已更新并即时生效",
                data={"key": key, "old_value": old_val, "new_value": value, "backend_response": resp},
            )

        return await execute_tool(
            ctx,
            tool_name="config_update_system_setting",
            risk_level=RiskLevel.L1_WRITE,
            args={"key": key, "value": value, "description": description, "dry_run": dry_run},
            handler=_run,
            dry_run=dry_run,
        )

    @mcp.tool()
    async def config_manage_ai_reply(
        cookie_id: str,
        action: str = "get",
        settings_patch: dict[str, Any] | None = None,
        test_message: str = "你好，请问这个宝贝还在吗？",
    ) -> dict[str, Any]:
        """管理指定账号的 AI 回复配置（action: get / update / test），API Key 自动脱敏."""

        async def _run() -> dict[str, Any]:
            act = action.strip().lower()
            if act == "get":
                cfg = await ctx.backend.get(f"/ai-reply-settings/{cookie_id}")
                return make_response(
                    status="ok",
                    summary=f"已获取账号 {cookie_id} 的 AI 回复配置（敏感字段已脱敏）",
                    data=cfg,
                )

            if act == "test":
                res = await ctx.backend.post(
                    f"/ai-reply-test/{cookie_id}",
                    json_body={"message": test_message},
                )
                return make_response(
                    status="ok",
                    summary=f"已完成账号 {cookie_id} 的 AI 回复连通性测试",
                    data=res,
                )

            if act == "update":
                if not settings_patch:
                    return make_response(
                        status="error",
                        summary="action='update' 时必须提供 settings_patch",
                    )
                current = await ctx.backend.get(f"/ai-reply-settings/{cookie_id}")
                merged = dict(current) if isinstance(current, dict) else {}
                merged.update(settings_patch)
                res = await ctx.backend.put(f"/ai-reply-settings/{cookie_id}", json_body=merged)
                return make_response(
                    status="ok",
                    summary=f"已更新账号 {cookie_id} 的 AI 回复配置",
                    data=res,
                    next_actions=[f"可执行 config_manage_ai_reply(cookie_id='{cookie_id}', action='test') 验证连通性"],
                )

            return make_response(status="error", summary=f"不支持的 action: {action}，请使用 get / update / test")

        risk = RiskLevel.L0_READ if action.strip().lower() == "get" else RiskLevel.L1_WRITE
        return await execute_tool(
            ctx,
            tool_name="config_manage_ai_reply",
            risk_level=risk,
            args={"cookie_id": cookie_id, "action": action, "settings_patch": settings_patch},
            handler=_run,
        )
