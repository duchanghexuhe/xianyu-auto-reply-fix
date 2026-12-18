"""面向 Agent 的标准化运维 SOP Prompts."""

from __future__ import annotations

from mcp.server.fastmcp import FastMCP


def register_prompts(mcp: FastMCP) -> None:
    @mcp.prompt()
    def daily_ops_patrol() -> str:
        """日常全量运维巡检 SOP."""
        return (
            "请作为闲鱼管理系统的运维工程师，严格按以下顺序执行日常巡检，最后输出红/黄/绿分级结论与优先处理项：\n"
            "1. 调用 `ops_health_overview` 检查服务可达性、CPU/内存/磁盘与数据库基础状态。\n"
            "2. 调用 `ops_risk_control_report` 检查近期滑块验证通过率与风控告警。\n"
            "3. 调用 `ops_security_audit` 检查默认凭据、端口暴露与异常登录统计。\n"
            "4. 调用 `maintenance_db_inspect` 检查 SQLite 完整性与 WAL 体积。\n"
            "5. 若发现异常日志或离线账号，再按需调用 `ops_query_logs` 或 `account_list_status` 深挖。\n"
            "注意：本次巡检仅执行 L0 只读工具，不要直接修改任何配置或重启服务。"
        )

    @mcp.prompt()
    def diagnose_account_issue(cookie_id: str) -> str:
        """单个闲鱼账号异常根因排查 SOP."""
        return (
            f"请针对闲鱼账号 `{cookie_id}` 执行根因排查：\n"
            f"1. 调用 `account_diagnose(cookie_id='{cookie_id}')` 获取运行态、冷却期、代理与 AI 暂停状态。\n"
            f"2. 调用 `ops_query_logs(cookie_id='{cookie_id}', limit=80)` 检索该账号近期报错。\n"
            "3. 如疑似风控或滑块失败，调用 `ops_risk_control_report` 交叉确认。\n"
            "4. 给出明确根因结论，并列出最小化修复步骤（如需执行 `account_operate`，先向用户说明影响并确认）。"
        )

    @mcp.prompt()
    def safe_config_change(change_goal: str) -> str:
        """安全配置变更 SOP（先查 Schema -> 预览 Diff -> 确认写入 -> 校验）."""
        return (
            f"目标配置变更：{change_goal}\n\n"
            "请严格遵守以下安全变更流程：\n"
            "1. 读取资源 `ops://config/schema` 与工具 `config_get_effective`，确认目标配置属于哪一层（.env / global_config.yml / system_settings）及合法取值范围。\n"
            "2. 对 `global_config.yml` 或 `system_settings` 的修改，先以 `dry_run=True` 执行，向用户展示完整的 diff / 前后值对比以及是否需要重启。\n"
            "3. 获得用户确认后，再以 `dry_run=False` 正式写入，随后执行 `config_validate` 复核。\n"
            "4. 如需重启生效，提示用户并按 L2 两阶段确认流程调用 `maintenance_service_control`。"
        )

    @mcp.prompt()
    def pre_release_and_upgrade() -> str:
        """发版预检与热更新前检查 SOP."""
        return (
            "请执行发版/热更新前检查：\n"
            "1. 调用 `maintenance_update_check(run_release_precheck=True)` 检查远程更新、本地文件变更与发版阻塞项。\n"
            "2. 调用 `config_validate` 与 `maintenance_db_inspect` 确保配置与数据库健康。\n"
            "3. 若准备执行线上更新，先调用 `maintenance_backup(action='create', tag='pre_release')` 创建热备。\n"
            "4. 汇总检查结果与风险提示，等待用户明确确认后再决定是否执行 L2 更新操作。"
        )
