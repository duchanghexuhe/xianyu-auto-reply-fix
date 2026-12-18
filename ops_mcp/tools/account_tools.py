"""模块 C：账号运行态诊断、启停/保活/冷却控制与定时任务管理（4 个工具）."""

from __future__ import annotations

from typing import Any

from mcp.server.fastmcp import FastMCP

from ops_mcp.adapters.backend_client import BackendApiError
from ops_mcp.context import OpsContext, execute_tool, make_response
from ops_mcp.security import RiskLevel


def register_account_tools(mcp: FastMCP, ctx: OpsContext) -> None:
    @mcp.tool()
    async def account_list_status() -> dict[str, Any]:
        """列出所有纳管闲鱼账号（Cookie 已脱敏）的启用状态与基础信息."""

        async def _run() -> dict[str, Any]:
            accounts = await ctx.backend.get("/admin/cookies")
            items = accounts if isinstance(accounts, list) else accounts.get("cookies", accounts)
            count = len(items) if isinstance(items, list) else 0
            return make_response(
                status="ok",
                summary=f"共查询到 {count} 个账号（敏感 Cookie 已脱敏）",
                data={"count": count, "accounts": items},
            )

        return await execute_tool(ctx, tool_name="account_list_status", risk_level=RiskLevel.L0_READ, args={}, handler=_run)

    @mcp.tool()
    async def account_diagnose(cookie_id: str) -> dict[str, Any]:
        """针对单个闲鱼账号聚合运行态、代理配置、扫码冷却与 AI 暂停状态，输出诊断建议."""

        async def _run() -> dict[str, Any]:
            warnings: list[str] = []
            next_actions: list[str] = []
            diag: dict[str, Any] = {"cookie_id": cookie_id}

            for key, path in (
                ("runtime_status", f"/cookies/{cookie_id}/runtime-status"),
                ("cooldown_status", f"/qr-login/cooldown-status/{cookie_id}"),
                ("proxy", f"/cookie/{cookie_id}/proxy"),
                ("ai_manual_pause", f"/cookies/{cookie_id}/ai-manual-pause"),
            ):
                try:
                    diag[key] = await ctx.backend.get(path)
                except BackendApiError as exc:
                    warnings.append(f"查询 {path} 失败: {exc}")
                    diag[key] = None

            cooldown = diag.get("cooldown_status") or {}
            if isinstance(cooldown, dict) and cooldown.get("in_cooldown"):
                warnings.append("账号当前处于扫码/验证冷却期")
                next_actions.append(f"如确认风控已恢复，可调用 account_operate(cookie_id='{cookie_id}', action='reset_cooldown')")

            runtime = diag.get("runtime_status") or {}
            if isinstance(runtime, dict) and runtime.get("running") is False:
                warnings.append("账号任务当前未在运行中")
                next_actions.append(f"可调用 account_operate(cookie_id='{cookie_id}', action='start') 或检查 ops_query_logs(cookie_id='{cookie_id}')")

            return make_response(
                status="warning" if warnings else "ok",
                summary=f"已完成账号 {cookie_id} 的运行态诊断",
                data=diag,
                warnings=warnings,
                next_actions=next_actions,
            )

        return await execute_tool(
            ctx,
            tool_name="account_diagnose",
            risk_level=RiskLevel.L0_READ,
            args={"cookie_id": cookie_id},
            handler=_run,
        )

    @mcp.tool()
    async def account_operate(
        cookie_id: str,
        action: str,
    ) -> dict[str, Any]:
        """对指定账号执行受控运维操作.

        action 可选值: start, stop, keepalive, reset_cooldown, pause_ai, resume_ai
        """

        async def _run() -> dict[str, Any]:
            act = action.strip().lower()
            if act == "start":
                res = await ctx.backend.put(f"/cookies/{cookie_id}/status", json_body={"enabled": True})
            elif act == "stop":
                res = await ctx.backend.put(f"/cookies/{cookie_id}/status", json_body={"enabled": False})
            elif act == "keepalive":
                res = await ctx.backend.post(f"/cookies/{cookie_id}/session-keepalive")
            elif act == "reset_cooldown":
                res = await ctx.backend.post(f"/qr-login/reset-cooldown/{cookie_id}")
            elif act == "pause_ai":
                res = await ctx.backend.put(f"/cookies/{cookie_id}/ai-manual-pause", json_body={"paused": True})
            elif act == "resume_ai":
                res = await ctx.backend.put(f"/cookies/{cookie_id}/ai-manual-pause", json_body={"paused": False})
            else:
                return make_response(
                    status="error",
                    summary=f"不支持的 action: {action}，允许值: start, stop, keepalive, reset_cooldown, pause_ai, resume_ai",
                )

            return make_response(
                status="ok",
                summary=f"已对账号 {cookie_id} 执行 {act}",
                data=res,
            )

        return await execute_tool(
            ctx,
            tool_name="account_operate",
            risk_level=RiskLevel.L1_WRITE,
            args={"cookie_id": cookie_id, "action": action},
            handler=_run,
        )

    @mcp.tool()
    async def task_manage(
        action: str,
        task_id: int | None = None,
    ) -> dict[str, Any]:
        """管理定时任务或手动触发一次维护作业.

        action 可选值:
        - toggle_scheduled（需提供 task_id）
        - run_auto_comment_once
        - run_auto_red_flower_once
        """

        async def _run() -> dict[str, Any]:
            act = action.strip().lower()
            if act == "toggle_scheduled":
                if task_id is None:
                    return make_response(status="error", summary="toggle_scheduled 必须提供 task_id")
                res = await ctx.backend.put(f"/scheduled-tasks/{task_id}/toggle")
                return make_response(status="ok", summary=f"已切换定时任务 {task_id} 的启停状态", data=res)

            if act == "run_auto_comment_once":
                res = await ctx.backend.post("/api/auto-comment/run-once")
                return make_response(status="ok", summary="已手动触发一次自动评价任务", data=res)

            if act == "run_auto_red_flower_once":
                res = await ctx.backend.post("/api/auto-red-flower/run-once")
                return make_response(status="ok", summary="已手动触发一次自动小红花任务", data=res)

            return make_response(
                status="error",
                summary=f"不支持的 action: {action}，允许值: toggle_scheduled, run_auto_comment_once, run_auto_red_flower_once",
            )

        return await execute_tool(
            ctx,
            tool_name="task_manage",
            risk_level=RiskLevel.L1_WRITE,
            args={"action": action, "task_id": task_id},
            handler=_run,
        )
