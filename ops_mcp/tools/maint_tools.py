"""模块 D & E：备份、SQLite 巡检、热更新/发版预检、受控服务重启、安全应急与审计查询（7 个工具）."""

from __future__ import annotations

import subprocess
import sys
from typing import Any

from mcp.server.fastmcp import FastMCP

from ops_mcp.adapters.backend_client import BackendApiError
from ops_mcp.context import OpsContext, execute_tool, make_response
from ops_mcp.security import RiskLevel


def register_maint_tools(mcp: FastMCP, ctx: OpsContext) -> None:
    @mcp.tool()
    async def maintenance_db_inspect(include_integrity_check: bool = True) -> dict[str, Any]:
        """以严格只读模式（mode=ro）巡检 SQLite 数据库体积、WAL 状态、表行数与完整性."""

        async def _run() -> dict[str, Any]:
            info = ctx.sqlite_ops.inspect(include_integrity_check=include_integrity_check)
            warnings = info.get("warnings", [])
            status = "ok" if info.get("exists") and not warnings else ("warning" if info.get("exists") else "missing")
            return make_response(
                status=status,
                summary=f"数据库巡检完成: exists={info.get('exists')}, size={info.get('size_mb', 0)}MB, integrity={info.get('integrity', 'n/a')}",
                data=info,
                warnings=warnings,
            )

        return await execute_tool(
            ctx,
            tool_name="maintenance_db_inspect",
            risk_level=RiskLevel.L0_READ,
            args={"include_integrity_check": include_integrity_check},
            handler=_run,
        )

    @mcp.tool()
    async def maintenance_backup(action: str = "list", tag: str = "manual") -> dict[str, Any]:
        """查看历史备份或立即创建 SQLite 一致性在线热备（action: list / create）."""

        async def _run() -> dict[str, Any]:
            act = action.strip().lower()
            if act == "list":
                local_backups = ctx.sqlite_ops.list_local_backups()
                api_backups: Any = None
                warnings: list[str] = []
                try:
                    api_backups = await ctx.backend.get("/admin/backup/list")
                except BackendApiError as exc:
                    warnings.append(f"获取后端备份列表失败（已返回本地 backups/ 列表）: {exc}")
                return make_response(
                    status="ok" if not warnings else "partial",
                    summary=f"本地发现 {len(local_backups)} 个数据库备份文件",
                    data={"local_backups": local_backups, "backend_backups": api_backups},
                    warnings=warnings,
                )

            if act == "create":
                created = ctx.sqlite_ops.create_backup(tag=tag)
                return make_response(
                    status="ok",
                    summary=f"已创建一致性热备: {created['backup_path']} ({created['size_bytes']} bytes)",
                    data=created,
                )

            return make_response(status="error", summary=f"不支持的 action: {action}，请使用 list 或 create")

        risk = RiskLevel.L0_READ if action.strip().lower() == "list" else RiskLevel.L1_WRITE
        return await execute_tool(
            ctx,
            tool_name="maintenance_backup",
            risk_level=risk,
            args={"action": action, "tag": tag},
            handler=_run,
        )

    @mcp.tool()
    async def maintenance_update_check(run_release_precheck: bool = False) -> dict[str, Any]:
        """检查远程热更新与本地文件变更；可选运行仓库发版预检脚本 release_precheck.py."""

        async def _run() -> dict[str, Any]:
            warnings: list[str] = []
            data: dict[str, Any] = {}

            try:
                data["remote_update"] = await ctx.backend.get("/api/update/check")
            except BackendApiError as exc:
                warnings.append(f"调用 /api/update/check 失败: {exc}")

            try:
                data["file_changes"] = await ctx.backend.get("/api/update/file-changes")
            except BackendApiError as exc:
                warnings.append(f"调用 /api/update/file-changes 失败: {exc}")

            if run_release_precheck:
                script = ctx.settings.project_root / "release_precheck.py"
                if script.exists():
                    proc = subprocess.run(
                        [sys.executable, str(script)],
                        cwd=str(ctx.settings.project_root),
                        capture_output=True,
                        text=True,
                        timeout=30,
                        check=False,
                    )
                    data["release_precheck"] = {
                        "passed": proc.returncode == 0,
                        "returncode": proc.returncode,
                        "output": (proc.stdout + "\n" + proc.stderr).strip()[-4000:],
                    }
                    if proc.returncode != 0:
                        warnings.append("release_precheck.py 检测到阻塞项，请查看输出")
                else:
                    warnings.append(f"未找到发版预检脚本: {script}")

            return make_response(
                status="ok" if not warnings else "partial",
                summary="热更新与发版状态检查完成",
                data=data,
                warnings=warnings,
            )

        return await execute_tool(
            ctx,
            tool_name="maintenance_update_check",
            risk_level=RiskLevel.L0_READ,
            args={"run_release_precheck": run_release_precheck},
            handler=_run,
        )

    @mcp.tool()
    async def maintenance_apply_update(
        action: str = "apply",
        dry_run: bool = True,
        confirm_token: str | None = None,
    ) -> dict[str, Any]:
        """执行高危热更新或清理更新备份（L2 权限，需开启 OPS_MCP_ALLOW_DESTRUCTIVE=true 并两阶段确认）.

        action 可选值: apply, progress, cleanup_backups
        """

        act = action.strip().lower()
        if act == "progress":
            async def _progress() -> dict[str, Any]:
                res = await ctx.backend.get("/api/update/progress")
                return make_response(status="ok", summary="已获取热更新进度", data=res)

            return await execute_tool(
                ctx,
                tool_name="maintenance_apply_update",
                risk_level=RiskLevel.L0_READ,
                args={"action": act},
                handler=_progress,
            )

        async def _run() -> dict[str, Any]:
            if act == "apply":
                backup_info: Any = None
                if ctx.sqlite_ops.db_path.exists():
                    backup_info = ctx.sqlite_ops.create_backup(tag="pre_update")
                res = await ctx.backend.post("/api/update/apply")
                return make_response(
                    status="ok",
                    summary="已触发热更新（已自动完成前置数据库备份）",
                    data={"pre_update_backup": backup_info, "apply_response": res},
                    next_actions=["调用 maintenance_apply_update(action='progress') 跟踪进度"],
                )

            if act == "cleanup_backups":
                res = await ctx.backend.post("/api/update/cleanup-backups")
                return make_response(status="ok", summary="已清理过期热更新备份", data=res)

            return make_response(status="error", summary=f"不支持的 action: {action}，允许值: apply, progress, cleanup_backups")

        return await execute_tool(
            ctx,
            tool_name="maintenance_apply_update",
            risk_level=RiskLevel.L2_DESTRUCTIVE,
            args={"action": act},
            handler=_run,
            dry_run=dry_run,
            confirm_token=confirm_token,
        )

    @mcp.tool()
    async def maintenance_service_control(
        action: str = "status",
        via: str = "auto",
        dry_run: bool = True,
        confirm_token: str | None = None,
    ) -> dict[str, Any]:
        """受控服务/容器状态查询与重启（restart 属于 L2 高危操作，需开启开关并两阶段确认）.

        action: status / restart
        via: auto / api / docker
        """
        act = action.strip().lower()
        if act == "status":
            async def _status() -> dict[str, Any]:
                data: dict[str, Any] = {"docker_available": ctx.docker_ops.available}
                if ctx.docker_ops.available:
                    data["docker_ps"] = ctx.docker_ops.status()
                try:
                    data["api_health"] = await ctx.backend.get("/health", auth_required=False)
                except BackendApiError as exc:
                    data["api_health"] = {"reachable": False, "error": str(exc)}
                return make_response(status="ok", summary="服务运行状态查询完成", data=data)

            return await execute_tool(
                ctx,
                tool_name="maintenance_service_control",
                risk_level=RiskLevel.L0_READ,
                args={"action": act, "via": via},
                handler=_status,
            )

        async def _restart() -> dict[str, Any]:
            if act != "restart":
                return make_response(status="error", summary=f"不支持的 action: {action}，允许值: status, restart")

            use_docker = via == "docker" or (via == "auto" and ctx.docker_ops.available)
            if use_docker:
                res = ctx.docker_ops.restart()
                return make_response(
                    status="ok" if res.get("ok") else "error",
                    summary="已通过白名单 Docker Compose 重启目标服务" if res.get("ok") else "Docker 重启失败",
                    data=res,
                    next_actions=["等待 5~10 秒后执行 ops_health_overview 确认服务恢复"],
                )

            res = await ctx.backend.post("/api/update/restart")
            return make_response(
                status="ok",
                summary="已通过后端接口触发服务重启",
                data=res,
                next_actions=["等待 5~10 秒后执行 ops_health_overview 确认服务恢复"],
            )

        return await execute_tool(
            ctx,
            tool_name="maintenance_service_control",
            risk_level=RiskLevel.L2_DESTRUCTIVE,
            args={"action": act, "via": via},
            handler=_restart,
            dry_run=dry_run,
            confirm_token=confirm_token,
        )

    @mcp.tool()
    async def security_manage_access(
        action: str,
        target: str,
        reason: str,
    ) -> dict[str, Any]:
        """安全应急控制：解封 IP、解锁用户或拉黑恶意 IP（强制填写 reason 记入审计日志）.

        action: unblock_ip / unlock_user / blacklist_ip
        """

        async def _run() -> dict[str, Any]:
            if not reason.strip():
                return make_response(status="error", summary="必须提供非空的 reason 说明操作原因")

            act = action.strip().lower()
            if act == "unblock_ip":
                res = await ctx.backend.post(f"/admin/security/unblock-ip/{target}")
            elif act == "unlock_user":
                res = await ctx.backend.post(f"/admin/security/unlock-user/{target}")
            elif act == "blacklist_ip":
                res = await ctx.backend.post(f"/admin/security/blacklist-ip/{target}")
            else:
                return make_response(
                    status="error",
                    summary=f"不支持的 action: {action}，允许值: unblock_ip, unlock_user, blacklist_ip",
                )

            return make_response(
                status="ok",
                summary=f"已执行安全操作 {act} -> {target}（原因: {reason}）",
                data=res,
            )

        return await execute_tool(
            ctx,
            tool_name="security_manage_access",
            risk_level=RiskLevel.L1_WRITE,
            args={"action": action, "target": target, "reason": reason},
            handler=_run,
        )

    @mcp.tool()
    async def ops_audit_history(limit: int = 30, tool_filter: str | None = None) -> dict[str, Any]:
        """查询 Agent 通过本运维 MCP 执行过的历史操作审计记录（JSONL，已脱敏）."""

        async def _run() -> dict[str, Any]:
            clamped = max(1, min(int(limit), 200))
            records = ctx.audit.read_recent(limit=clamped, tool_filter=tool_filter)
            return make_response(
                status="ok",
                summary=f"返回最近 {len(records)} 条运维审计记录",
                data={"audit_log_path": str(ctx.audit.log_path), "count": len(records), "records": records},
            )

        return await execute_tool(
            ctx,
            tool_name="ops_audit_history",
            risk_level=RiskLevel.L0_READ,
            args={"limit": limit, "tool_filter": tool_filter},
            handler=_run,
        )
