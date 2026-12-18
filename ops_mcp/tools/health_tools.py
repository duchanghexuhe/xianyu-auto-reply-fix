"""模块 A：系统健康、日志检索、风控统计、安全基线审计与任务状态（5 个 L0 工具）."""

from __future__ import annotations

import shutil
from collections import Counter
from pathlib import Path
from typing import Any

import psutil
from mcp.server.fastmcp import FastMCP

from ops_mcp.adapters.backend_client import BackendApiError
from ops_mcp.context import OpsContext, execute_tool, make_response
from ops_mcp.security import RiskLevel, redact_text


def _read_local_logs(
    logs_dir: Path,
    *,
    level: str | None = None,
    keyword: str | None = None,
    limit: int = 80,
) -> list[str]:
    if not logs_dir.exists():
        return []
    log_files = sorted(
        (p for p in logs_dir.glob("*.log") if p.is_file()),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    if not log_files:
        return []

    matched: list[str] = []
    level_upper = level.upper() if level else None
    kw_lower = keyword.lower() if keyword else None

    for path in log_files[:3]:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        for line in reversed(lines):
            if level_upper and level_upper not in line.upper():
                continue
            if kw_lower and kw_lower not in line.lower():
                continue
            matched.append(redact_text(line))
            if len(matched) >= limit:
                return list(reversed(matched))
    return list(reversed(matched))


def register_health_tools(mcp: FastMCP, ctx: OpsContext) -> None:
    @mcp.tool()
    async def ops_health_overview() -> dict[str, Any]:
        """一站式系统体检：聚合 /health、/admin/stats、本地磁盘与 SQLite 状态；后端离线时自动降级返回本地诊断."""

        async def _run() -> dict[str, Any]:
            warnings: list[str] = []
            next_actions: list[str] = []
            backend_reachable = True
            health_data: Any = None
            stats_data: Any = None

            try:
                health_data = await ctx.backend.get("/health", auth_required=False)
            except BackendApiError as exc:
                backend_reachable = False
                warnings.append(f"后端 /health 不可达: {exc}")
                next_actions.append("使用 ops_query_logs(source='local') 检查最近错误日志或检查服务进程")

            if backend_reachable:
                try:
                    stats_data = await ctx.backend.get("/admin/stats")
                except BackendApiError as exc:
                    warnings.append(f"获取 /admin/stats 失败: {exc}")

            disk = shutil.disk_usage(ctx.settings.project_root)
            disk_used_pct = round(disk.used / disk.total * 100, 2) if disk.total else 0.0
            mem = psutil.virtual_memory()
            db_summary = ctx.sqlite_ops.inspect(include_integrity_check=False)
            if db_summary.get("warnings"):
                warnings.extend(db_summary["warnings"])
            if disk_used_pct >= 90.0:
                warnings.append(f"磁盘使用率较高: {disk_used_pct}%")
                next_actions.append("清理过期日志或旧备份文件")

            overall = "healthy" if backend_reachable and not warnings else ("degraded" if backend_reachable else "unreachable")
            return make_response(
                status=overall,
                summary=f"系统状态: {overall}，后端可达={backend_reachable}，磁盘使用率={disk_used_pct}%",
                data={
                    "backend_reachable": backend_reachable,
                    "health": health_data,
                    "admin_stats": stats_data,
                    "host": {
                        "disk_used_percent": disk_used_pct,
                        "disk_free_gb": round(disk.free / (1024**3), 2),
                        "memory_percent": mem.percent,
                    },
                    "database": {
                        "exists": db_summary.get("exists"),
                        "size_mb": db_summary.get("size_mb"),
                        "wal_size_bytes": db_summary.get("wal_size_bytes"),
                        "table_count": db_summary.get("table_count"),
                    },
                },
                warnings=warnings,
                next_actions=next_actions,
            )

        return await execute_tool(ctx, tool_name="ops_health_overview", risk_level=RiskLevel.L0_READ, args={}, handler=_run)

    @mcp.tool()
    async def ops_query_logs(
        level: str | None = None,
        keyword: str | None = None,
        cookie_id: str | None = None,
        limit: int = 80,
        source: str = "auto",
    ) -> dict[str, Any]:
        """检索并脱敏应用日志（支持按级别/关键字/cookie_id 过滤，后端离线时可自动降级读本地 logs/ 文件）."""

        async def _run() -> dict[str, Any]:
            clamped = max(1, min(int(limit), 300))
            warnings: list[str] = []
            lines: list[Any] = []
            used_source = source

            effective_kw = keyword or cookie_id
            if source in {"auto", "api"}:
                try:
                    params: dict[str, Any] = {"lines": clamped}
                    if level:
                        params["level"] = level.upper()
                    if effective_kw:
                        params["keyword"] = effective_kw
                    api_res = await ctx.backend.get("/admin/logs", params=params)
                    used_source = "api"
                    if isinstance(api_res, dict):
                        lines = api_res.get("logs") or api_res.get("data") or []
                    elif isinstance(api_res, list):
                        lines = api_res
                    else:
                        lines = str(api_res).splitlines()
                except BackendApiError as exc:
                    if source == "api":
                        raise
                    warnings.append(f"API 日志接口不可用，已降级读取本地日志目录: {exc}")
                    used_source = "local"

            if used_source == "local":
                assert ctx.settings.logs_dir is not None
                lines = _read_local_logs(
                    ctx.settings.logs_dir,
                    level=level,
                    keyword=effective_kw,
                    limit=clamped,
                )

            # 简单错误聚合，方便 Agent 快速定位高频故障
            error_counter: Counter[str] = Counter()
            for item in lines:
                text = item if isinstance(item, str) else str(item)
                if "ERROR" in text.upper() or "EXCEPTION" in text.upper():
                    key = text[-120:] if len(text) > 120 else text
                    error_counter[key] += 1

            return make_response(
                status="ok",
                summary=f"从 {used_source} 获取到 {len(lines)} 条日志（已脱敏）",
                data={
                    "source": used_source,
                    "count": len(lines),
                    "top_errors": [{"pattern": k, "count": v} for k, v in error_counter.most_common(5)],
                    "logs": lines,
                },
                warnings=warnings,
            )

        return await execute_tool(
            ctx,
            tool_name="ops_query_logs",
            risk_level=RiskLevel.L0_READ,
            args={"level": level, "keyword": keyword, "cookie_id": cookie_id, "limit": limit, "source": source},
            handler=_run,
        )

    @mcp.tool()
    async def ops_risk_control_report(limit: int = 50) -> dict[str, Any]:
        """汇总风控日志与滑块验证统计，帮助 Agent 评估近期封控压力与参数调优方向."""

        async def _run() -> dict[str, Any]:
            warnings: list[str] = []
            slider_stats: Any = None
            risk_logs: Any = None

            try:
                slider_stats = await ctx.backend.get("/admin/slider-verification-stats")
            except BackendApiError as exc:
                warnings.append(f"获取滑块验证统计失败: {exc}")

            try:
                risk_logs = await ctx.backend.get("/admin/risk-control-logs", params={"limit": max(1, min(limit, 200))})
            except BackendApiError as exc:
                warnings.append(f"获取风控日志失败: {exc}")

            next_actions: list[str] = []
            if warnings:
                next_actions.append("确认后端服务在线且管理员凭据有效")
            else:
                next_actions.append("如滑块失败率偏高，可用 config_get_effective(domain='risk_control') 检查夜间模式与退避配置")

            return make_response(
                status="ok" if not warnings else "partial",
                summary="风控与滑块验证态势报告已生成",
                data={
                    "slider_verification_stats": slider_stats,
                    "risk_control_logs": risk_logs,
                },
                warnings=warnings,
                next_actions=next_actions,
            )

        return await execute_tool(
            ctx,
            tool_name="ops_risk_control_report",
            risk_level=RiskLevel.L0_READ,
            args={"limit": limit},
            handler=_run,
        )

    @mcp.tool()
    async def ops_security_audit() -> dict[str, Any]:
        """安全基线巡检：检查默认密码/JWT 密钥、VNC 端口暴露、登录失败统计与配置合规性."""

        async def _run() -> dict[str, Any]:
            findings: list[dict[str, str]] = []
            env_file = ctx.config_store.load_env_file()

            # 1. 检查默认高危凭据
            admin_pwd = env_file.get("ADMIN_PASSWORD", "")
            if not admin_pwd or admin_pwd in {"admin123", "replace-with-a-strong-password"}:
                findings.append({
                    "severity": "high",
                    "item": "ADMIN_PASSWORD",
                    "detail": ".env 未设置强管理员密码或仍为默认占位值",
                })

            jwt_secret = env_file.get("JWT_SECRET_KEY", "")
            if not jwt_secret or jwt_secret in {"default-secret-key", "replace-with-a-long-random-string"}:
                findings.append({
                    "severity": "high",
                    "item": "JWT_SECRET_KEY",
                    "detail": ".env 未设置独立随机 JWT_SECRET_KEY 或仍为默认值",
                })

            # 2. 检查 docker-compose VNC 端口直接映射
            compose_path = ctx.settings.project_root / ctx.settings.docker_compose_file
            if compose_path.exists():
                text = compose_path.read_text(encoding="utf-8", errors="replace")
                if '"5900:5900"' in text or '"6080:6080"' in text:
                    findings.append({
                        "severity": "medium",
                        "item": "docker_vnc_ports",
                        "detail": "docker-compose.yml 暴露了 5900/6080 (VNC/noVNC) 端口，公网部署请限制绑定 127.0.0.1 或防火墙隔离",
                    })

            # 3. 尝试拉取后端登录安全统计
            login_stats: Any = None
            warnings: list[str] = []
            try:
                login_stats = await ctx.backend.get("/admin/security/login-stats")
            except BackendApiError as exc:
                warnings.append(f"后端安全统计暂不可达（仅完成静态检查）: {exc}")

            high_cnt = sum(1 for f in findings if f["severity"] == "high")
            status = "warning" if findings else "ok"
            return make_response(
                status=status,
                summary=f"安全审计完成：发现 {len(findings)} 项基线风险（高危 {high_cnt} 项）",
                data={
                    "findings": findings,
                    "login_stats": login_stats,
                },
                warnings=warnings,
                next_actions=(
                    ["优先在 .env 中替换默认 ADMIN_PASSWORD 与 JWT_SECRET_KEY 并重启服务"]
                    if high_cnt
                    else []
                ),
            )

        return await execute_tool(ctx, tool_name="ops_security_audit", risk_level=RiskLevel.L0_READ, args={}, handler=_run)

    @mcp.tool()
    async def ops_task_status(limit: int = 30) -> dict[str, Any]:
        """汇总定时任务列表及近期任务/自动评价/小红花执行日志."""

        async def _run() -> dict[str, Any]:
            warnings: list[str] = []
            data: dict[str, Any] = {}
            clamped = max(1, min(int(limit), 100))

            for key, path, params in (
                ("scheduled_tasks", "/scheduled-tasks", None),
                ("task_logs", "/api/task-logs", {"limit": clamped}),
                ("auto_comment_logs", "/api/auto-comment/logs", {"limit": clamped}),
                ("auto_red_flower_logs", "/api/auto-red-flower/logs", {"limit": clamped}),
            ):
                try:
                    data[key] = await ctx.backend.get(path, params=params)
                except BackendApiError as exc:
                    warnings.append(f"获取 {path} 失败: {exc}")
                    data[key] = None

            return make_response(
                status="ok" if not warnings else "partial",
                summary="定时任务与自动化作业状态已汇总",
                data=data,
                warnings=warnings,
            )

        return await execute_tool(
            ctx,
            tool_name="ops_task_status",
            risk_level=RiskLevel.L0_READ,
            args={"limit": limit},
            handler=_run,
        )
