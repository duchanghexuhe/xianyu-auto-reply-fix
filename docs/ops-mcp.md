# 闲鱼管理系统专属运维 MCP（`xianyu-ops-mcp`）使用指南

> 面向 AI Agent 的项目专属运维控制面，提供三层配置治理、健康与日志诊断、账号运维、SQLite 巡检/热备、热更新与发版预检以及全量审计能力。

## 快速安装与启动

### 1. 安装依赖

```bash
pip install -r requirements-ops-mcp.txt
```

### 2. 配置环境变量

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `OPS_MCP_BASE_URL` | `http://127.0.0.1:8090` | 后端 `reply_server.py` 地址（Docker 部署通常为 `http://127.0.0.1:9000`） |
| `OPS_MCP_ADMIN_USERNAME` | `admin` | 管理员用户名 |
| `OPS_MCP_ADMIN_PASSWORD` | 空 | 管理员密码（用于自动换取 JWT；若启用了登录验证码请改用 `OPS_MCP_ADMIN_TOKEN`） |
| `OPS_MCP_ADMIN_TOKEN` | 空 | 直接指定管理员 Bearer Token（优先级高于用户名密码） |
| `OPS_MCP_PROJECT_ROOT` | 仓库根目录 | 项目根目录（用于定位 `global_config.yml`、`.env`、`data/`、`logs/`、`backups/`） |
| `OPS_MCP_ALLOW_WRITE` | `true` | 是否允许 L1 写操作（设为 `false` 进入严格只读模式） |
| `OPS_MCP_ALLOW_DESTRUCTIVE` | `false` | 是否允许 L2 高危操作（热更新、服务重启），开启后仍需两阶段 `confirm_token` 确认 |
| `OPS_MCP_DOCKER_ENABLED` | `false` | 是否允许通过白名单 `docker compose` 重启/查看目标服务 |
| `OPS_MCP_DOCKER_COMPOSE_FILE` | `docker-compose.yml` | Docker Compose 文件名 |
| `OPS_MCP_DOCKER_SERVICE` | `xianyu-app` | 允许操作的目标服务名 |

### 3. 启动方式

**stdio 模式（推荐，本地 Agent 客户端直连，无端口暴露）：**

```bash
python -m ops_mcp
```

**Streamable HTTP 模式（仅建议绑定 `127.0.0.1` 或配合反向代理鉴权）：**

```bash
python -m ops_mcp --transport streamable-http --host 127.0.0.1 --port 8765
```

### 4. MCP 客户端配置示例

```json
{
  "mcpServers": {
    "xianyu-ops": {
      "command": "python",
      "args": ["-m", "ops_mcp"],
      "cwd": "/path/to/xianyu-auto-reply-fix",
      "env": {
        "OPS_MCP_BASE_URL": "http://127.0.0.1:9000",
        "OPS_MCP_ADMIN_USERNAME": "admin",
        "OPS_MCP_ADMIN_PASSWORD": "your-strong-password",
        "OPS_MCP_ALLOW_WRITE": "true",
        "OPS_MCP_ALLOW_DESTRUCTIVE": "false"
      }
    }
  }
}
```

## 能力总览

- **21 个高内聚 Tools**：
  - 健康与观测：`ops_health_overview`、`ops_query_logs`、`ops_risk_control_report`、`ops_security_audit`、`ops_task_status`
  - 配置治理：`config_get_effective`、`config_validate`、`config_update_global`、`config_update_system_setting`、`config_manage_ai_reply`
  - 账号与任务：`account_list_status`、`account_diagnose`、`account_operate`、`task_manage`
  - 维护与应急：`maintenance_db_inspect`、`maintenance_backup`、`maintenance_update_check`、`maintenance_apply_update`、`maintenance_service_control`、`security_manage_access`、`ops_audit_history`
- **5 个只读 Resources**：`ops://health/summary`、`ops://config/effective`、`ops://config/schema`、`ops://docs/runbook`、`ops://audit/recent`
- **4 个 SOP Prompts**：`daily_ops_patrol`、`diagnose_account_issue`、`safe_config_change`、`pre_release_and_upgrade`

## 安全与审计

- 所有 Tool 与 Resource 返回均经过统一脱敏层（自动掩码 Cookie、API Key、Password、JWT 等凭据）。
- 修改 `global_config.yml` 支持 `dry_run=true` 差异预览，正式写入前自动在 `backups/config/` 保存时间戳快照并原子替换。
- 所有 L2 高危操作默认关闭；开启后仍强制要求先 `dry_run=true` 获取一次性 `confirm_token`，向用户确认后再执行。
- 全部调用记录均写入 `logs/ops_mcp_audit.jsonl`（参数已脱敏）。
