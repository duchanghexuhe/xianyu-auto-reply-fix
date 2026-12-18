"""三层配置中的本地文件管理：global_config.yml 与 .env 读写、校验、快照与 Diff."""

from __future__ import annotations

import copy
import difflib
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from ops_mcp.security.redactor import redact_data
from ops_mcp.settings import OpsMcpSettings


class ConfigValidationError(ValueError):
    """配置校验失败."""


# 允许通过运维 MCP 安全读取/校验的关键环境变量说明
ENV_WHITELIST: dict[str, dict[str, Any]] = {
    "API_HOST": {"layer": "env", "sensitive": False, "restart_required": True, "desc": "FastAPI 监听地址"},
    "API_PORT": {"layer": "env", "sensitive": False, "restart_required": True, "desc": "FastAPI 监听端口"},
    "DB_PATH": {"layer": "env", "sensitive": False, "restart_required": True, "desc": "SQLite 数据库文件路径"},
    "LOG_LEVEL": {"layer": "env", "sensitive": False, "restart_required": True, "desc": "应用日志级别"},
    "SQL_LOG_ENABLED": {"layer": "env", "sensitive": False, "restart_required": True, "desc": "是否启用 SQL 日志"},
    "SQL_LOG_LEVEL": {"layer": "env", "sensitive": False, "restart_required": True, "desc": "SQL 日志级别"},
    "USE_XVFB": {"layer": "env", "sensitive": False, "restart_required": True, "desc": "Docker 虚拟显示开关"},
    "ENABLE_HEADFUL": {"layer": "env", "sensitive": False, "restart_required": True, "desc": "有头浏览器模式"},
    "ENABLE_VNC": {"layer": "env", "sensitive": False, "restart_required": True, "desc": "VNC 远程查看开关"},
    "XY_ENABLE_AUTO_SLIDER": {"layer": "env", "sensitive": False, "restart_required": True, "desc": "自动滑块开关（0 为人工接管）"},
    "XY_MANUAL_SLIDER_TIMEOUT": {"layer": "env", "sensitive": False, "restart_required": True, "desc": "人工滑块超时秒数（最小 30，默认 180）"},
    "XY_SLIDER_RISK_WINDOW": {"layer": "env", "sensitive": False, "restart_required": True, "desc": "滑块风险统计/冷却窗口秒数（默认 1800）"},
    "XY_SLIDER_RISK_FAILURE_THRESHOLD": {"layer": "env", "sensitive": False, "restart_required": True, "desc": "滑块窗口内失败暂停阈值（默认 6）"},
    "XY_OUTBOUND_IP_PROBE_URL": {"layer": "env", "sensitive": False, "restart_required": True, "desc": "出口 IP 探测 URL（设空关闭对比）"},
    "PUBLISH_ITEM_QUANTITY": {"layer": "env", "sensitive": False, "restart_required": True, "desc": "单品默认发布库存（1~9999，默认 800）"},
    "PUBLISH_PREPEND_TITLE": {"layer": "env", "sensitive": False, "restart_required": True, "desc": "发布描述首行拼接标题开关"},
    "ADMIN_USERNAME": {"layer": "env", "sensitive": False, "restart_required": True, "desc": "初始管理员用户名"},
    "ADMIN_PASSWORD": {"layer": "env", "sensitive": True, "restart_required": True, "desc": "初始管理员密码（高敏感）"},
    "JWT_SECRET_KEY": {"layer": "env", "sensitive": True, "restart_required": True, "desc": "JWT 签名密钥（高敏感）"},
    "SECRET_ENCRYPTION_KEY": {"layer": "env", "sensitive": True, "restart_required": True, "desc": "数据库敏感字段加密密钥（高敏感）"},
}

# global_config.yml 常见配置域与字段约束说明（供 Agent 与校验器共用）
CONFIG_SCHEMA_DOCS: dict[str, dict[str, Any]] = {
    "HEARTBEAT_INTERVAL": {"type": "int", "min": 5, "max": 300, "restart_required": True, "desc": "WebSocket 心跳周期（秒）"},
    "HEARTBEAT_TIMEOUT": {"type": "int", "min": 5, "max": 300, "restart_required": True, "desc": "WebSocket 心跳超时（秒）"},
    "TOKEN_REFRESH_INTERVAL": {"type": "int", "min": 300, "max": 172800, "restart_required": True, "desc": "AccessToken 刷新间隔（秒）"},
    "TOKEN_RETRY_INTERVAL": {"type": "int", "min": 60, "max": 86400, "restart_required": True, "desc": "Token 刷新失败重试间隔（秒）"},
    "SESSION_KEEPALIVE_INTERVAL": {"type": "int", "min": 60, "max": 7200, "restart_required": True, "desc": "轻量会话保活间隔（秒）"},
    "SESSION_KEEPALIVE_RETRY_INTERVAL": {"type": "int", "min": 30, "max": 3600, "restart_required": True, "desc": "保活失败重试间隔（秒）"},
    "MESSAGE_EXPIRE_TIME": {"type": "int", "min": 10000, "max": 3600000, "restart_required": True, "desc": "消息过期时间（毫秒）"},
    "SLIDER_VERIFICATION.max_concurrent": {"type": "int", "min": 1, "max": 10, "restart_required": True, "desc": "滑块最大并发数"},
    "SLIDER_VERIFICATION.wait_timeout": {"type": "int", "min": 10, "max": 600, "restart_required": True, "desc": "滑块排队等待超时（秒）"},
    "RISK_CONTROL.night_mode_enabled": {"type": "bool", "restart_required": True, "desc": "夜间低频降噪模式"},
    "RISK_CONTROL.night_start_hour": {"type": "int", "min": 0, "max": 23, "restart_required": True, "desc": "夜间模式开始小时"},
    "RISK_CONTROL.night_end_hour": {"type": "int", "min": 0, "max": 23, "restart_required": True, "desc": "夜间模式结束小时"},
    "RISK_CONTROL.consecutive_failure_protection_threshold": {"type": "int", "min": 1, "max": 50, "restart_required": True, "desc": "连续失败保护阈值"},
    "RISK_CONTROL.backoff_escalation_factor": {"type": "float", "min": 1.0, "max": 5.0, "restart_required": True, "desc": "退避指数倍率"},
    "RISK_CONTROL.backoff_max_cap_seconds": {"type": "int", "min": 60, "max": 86400, "restart_required": True, "desc": "最大退避上限（秒）"},
    "AUTO_REPLY.enabled": {"type": "bool", "restart_required": True, "desc": "全局自动回复开关"},
    "AUTO_REPLY.default_message": {"type": "str", "restart_required": True, "desc": "默认自动回复话术"},
    "AUTO_REPLY.max_retry": {"type": "int", "min": 0, "max": 10, "restart_required": True, "desc": "自动回复最大重试次数"},
    "MANUAL_MODE.enabled": {"type": "bool", "restart_required": True, "desc": "人工接管模式默认开关"},
    "MANUAL_MODE.timeout": {"type": "int", "min": 60, "max": 86400, "restart_required": True, "desc": "人工接管自动恢复超时（秒）"},
    "LOG_CONFIG.level": {"type": "enum", "choices": ["TRACE", "DEBUG", "INFO", "SUCCESS", "WARNING", "ERROR", "CRITICAL"], "restart_required": True, "desc": "日志级别"},
    "ITEM_DETAIL.auto_fetch.enabled": {"type": "bool", "restart_required": True, "desc": "自动拉取商品详情开关"},
    "ITEM_DETAIL.auto_fetch.max_concurrent": {"type": "int", "min": 1, "max": 20, "restart_required": True, "desc": "拉取商品详情最大并发"},
}

# 禁止通过 config_update_global 直接修改的敏感节点
_FORBIDDEN_GLOBAL_PATHS = ("COOKIES", "COOKIES.value")

# 业务域到顶层键的映射
DOMAIN_KEY_MAP: dict[str, list[str]] = {
    "risk_control": ["RISK_CONTROL"],
    "slider": ["SLIDER_VERIFICATION"],
    "websocket": [
        "WEBSOCKET_URL",
        "HEARTBEAT_INTERVAL",
        "HEARTBEAT_TIMEOUT",
        "TOKEN_REFRESH_INTERVAL",
        "TOKEN_RETRY_INTERVAL",
        "SESSION_KEEPALIVE_INTERVAL",
        "SESSION_KEEPALIVE_RETRY_INTERVAL",
        "MESSAGE_EXPIRE_TIME",
    ],
    "auto_reply": ["AUTO_REPLY", "MANUAL_MODE"],
    "logging": ["LOG_CONFIG"],
    "item_detail": ["ITEM_DETAIL", "YIFAN_API"],
}


def _get_by_dot_path(data: dict[str, Any], dot_path: str) -> Any:
    current: Any = data
    for part in dot_path.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def _set_by_dot_path(data: dict[str, Any], dot_path: str, value: Any) -> None:
    parts = dot_path.split(".")
    current = data
    for part in parts[:-1]:
        if part not in current or not isinstance(current[part], dict):
            current[part] = {}
        current = current[part]
    current[parts[-1]] = value


def _validate_single_rule(path: str, value: Any, rule: dict[str, Any]) -> str | None:
    expected = rule.get("type")
    if expected == "bool":
        if not isinstance(value, bool):
            return f"{path} 必须为布尔值 (bool)，当前为 {type(value).__name__}"
    elif expected == "int":
        if isinstance(value, bool) or not isinstance(value, int):
            return f"{path} 必须为整数 (int)，当前为 {type(value).__name__}"
        if "min" in rule and value < rule["min"]:
            return f"{path} 不能小于 {rule['min']}（当前 {value}）"
        if "max" in rule and value > rule["max"]:
            return f"{path} 不能大于 {rule['max']}（当前 {value}）"
    elif expected == "float":
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return f"{path} 必须为数值，当前为 {type(value).__name__}"
        if "min" in rule and value < rule["min"]:
            return f"{path} 不能小于 {rule['min']}（当前 {value}）"
        if "max" in rule and value > rule["max"]:
            return f"{path} 不能大于 {rule['max']}（当前 {value}）"
    elif expected == "enum":
        if str(value).upper() not in rule["choices"]:
            return f"{path} 取值必须属于 {rule['choices']}，当前为 {value!r}"
    elif expected == "str":
        if not isinstance(value, str):
            return f"{path} 必须为字符串"
    return None


class ConfigStore:
    """管理 global_config.yml 与 .env 的读取、校验、差异对比和安全写入."""

    def __init__(self, settings: OpsMcpSettings) -> None:
        self._settings = settings

    @property
    def config_path(self) -> Path:
        assert self._settings.config_file is not None
        return self._settings.config_file

    @property
    def env_path(self) -> Path:
        assert self._settings.env_file is not None
        return self._settings.env_file

    def load_global_config(self) -> dict[str, Any]:
        if not self.config_path.exists():
            raise FileNotFoundError(f"配置文件不存在: {self.config_path}")
        raw = yaml.safe_load(self.config_path.read_text(encoding="utf-8"))
        if raw is None:
            return {}
        if not isinstance(raw, dict):
            raise ConfigValidationError("global_config.yml 顶层结构必须为映射对象 (dict)")
        return raw

    def load_env_file(self) -> dict[str, str]:
        """解析 .env 文件内容（不污染当前进程环境）."""
        result: dict[str, str] = {}
        if not self.env_path.exists():
            return result
        for raw_line in self.env_path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key:
                result[key] = val
        return result

    def get_effective_env_view(self) -> dict[str, Any]:
        """合并 .env 与进程环境变量，并对敏感键强制脱敏."""
        file_env = self.load_env_file()
        view: dict[str, Any] = {}
        for key, meta in ENV_WHITELIST.items():
            if key in os.environ:
                source = "process_env"
                val = os.environ[key]
            elif key in file_env:
                source = ".env"
                val = file_env[key]
            else:
                source = "unset"
                val = None

            if meta["sensitive"]:
                view[key] = {
                    "configured": bool(val),
                    "source": source,
                    "sensitive": True,
                    "restart_required": True,
                }
            else:
                view[key] = {
                    "value": val,
                    "source": source,
                    "sensitive": False,
                    "restart_required": True,
                }
        return view

    def validate_all(self) -> dict[str, Any]:
        """校验 global_config.yml 与 .env 的语法、约束及安全基线."""
        errors: list[str] = []
        warnings: list[str] = []

        try:
            cfg = self.load_global_config()
        except Exception as exc:
            return {
                "valid": False,
                "errors": [f"加载 global_config.yml 失败: {exc}"],
                "warnings": warnings,
            }

        for dot_path, rule in CONFIG_SCHEMA_DOCS.items():
            val = _get_by_dot_path(cfg, dot_path)
            if val is not None:
                err = _validate_single_rule(dot_path, val, rule)
                if err:
                    errors.append(err)

        # 逻辑一致性检查
        hb_interval = cfg.get("HEARTBEAT_INTERVAL")
        hb_timeout = cfg.get("HEARTBEAT_TIMEOUT")
        if isinstance(hb_interval, int) and isinstance(hb_timeout, int) and hb_timeout < 5:
            warnings.append(f"HEARTBEAT_TIMEOUT={hb_timeout} 过低，弱网环境可能导致频繁误判断连")

        risk = cfg.get("RISK_CONTROL") or {}
        if isinstance(risk, dict):
            dmin = risk.get("post_slider_retry_delay_min")
            dmax = risk.get("post_slider_retry_delay_max")
            if isinstance(dmin, (int, float)) and isinstance(dmax, (int, float)) and dmin > dmax:
                errors.append("RISK_CONTROL.post_slider_retry_delay_min 不能大于 post_slider_retry_delay_max")

        # 环境变量检查
        file_env = self.load_env_file()
        merged_env = {**file_env, **os.environ}

        pub_qty = merged_env.get("PUBLISH_ITEM_QUANTITY")
        if pub_qty is not None and pub_qty != "":
            try:
                q = int(pub_qty)
                if q < 1 or q > 9999:
                    warnings.append(f"PUBLISH_ITEM_QUANTITY={q} 超出建议范围 1~9999，运行时将被裁剪或回落")
            except ValueError:
                errors.append(f"PUBLISH_ITEM_QUANTITY={pub_qty!r} 不是合法整数")

        manual_timeout = merged_env.get("XY_MANUAL_SLIDER_TIMEOUT")
        if manual_timeout is not None and manual_timeout != "":
            try:
                t = int(manual_timeout)
                if t < 30:
                    warnings.append(f"XY_MANUAL_SLIDER_TIMEOUT={t} 小于最小值 30，运行时将按 30 秒生效")
            except ValueError:
                errors.append(f"XY_MANUAL_SLIDER_TIMEOUT={manual_timeout!r} 不是合法整数")

        # Docker :ro 挂载提示
        compose_path = self._settings.project_root / self._settings.docker_compose_file
        if compose_path.exists():
            compose_text = compose_path.read_text(encoding="utf-8", errors="replace")
            if "./global_config.yml:/app/global_config.yml:ro" in compose_text:
                warnings.append(
                    "检测到 docker-compose.yml 存在 global_config.yml 的 :ro 只读挂载；在宿主机修改后需重启容器生效"
                )

        return {
            "valid": len(errors) == 0,
            "errors": errors,
            "warnings": warnings,
            "checked_config_file": str(self.config_path),
            "env_file_exists": self.env_path.exists(),
        }

    def update_global_config(
        self,
        updates: dict[str, Any],
        *,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """按点号路径更新 global_config.yml，支持 dry_run diff、规则校验与自动快照."""
        if not updates:
            raise ConfigValidationError("updates 不能为空")

        for path in updates:
            norm = path.strip()
            if not norm or any(norm == f or norm.startswith(f + ".") for f in _FORBIDDEN_GLOBAL_PATHS):
                raise ConfigValidationError(f"禁止通过配置工具修改敏感路径: {path}")

        old_cfg = self.load_global_config()
        new_cfg = copy.deepcopy(old_cfg)

        validation_errors: list[str] = []
        changes: list[dict[str, Any]] = []
        for dot_path, new_val in updates.items():
            if dot_path in CONFIG_SCHEMA_DOCS:
                err = _validate_single_rule(dot_path, new_val, CONFIG_SCHEMA_DOCS[dot_path])
                if err:
                    validation_errors.append(err)
            old_val = _get_by_dot_path(old_cfg, dot_path)
            _set_by_dot_path(new_cfg, dot_path, new_val)
            changes.append({"path": dot_path, "old": old_val, "new": new_val})

        if validation_errors:
            raise ConfigValidationError("; ".join(validation_errors))

        old_yaml = yaml.safe_dump(old_cfg, allow_unicode=True, sort_keys=False)
        new_yaml = yaml.safe_dump(new_cfg, allow_unicode=True, sort_keys=False)
        diff_lines = list(
            difflib.unified_diff(
                old_yaml.splitlines(),
                new_yaml.splitlines(),
                fromfile="global_config.yml (before)",
                tofile="global_config.yml (after)",
                lineterm="",
            )
        )

        result: dict[str, Any] = {
            "dry_run": dry_run,
            "applied": False,
            "restart_required": True,
            "changes": redact_data(changes),
            "diff": "\n".join(diff_lines) if diff_lines else "(无差异)",
            "snapshot_path": None,
        }

        if dry_run or not diff_lines:
            return result

        # 先保存快照
        assert self._settings.backups_dir is not None
        snapshot_dir = self._settings.backups_dir / "config"
        snapshot_dir.mkdir(parents=True, exist_ok=True)
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        snapshot_path = snapshot_dir / f"global_config.{ts}.yml"
        snapshot_path.write_text(self.config_path.read_text(encoding="utf-8"), encoding="utf-8")

        # 原子写入目标文件
        fd, tmp_name = tempfile.mkstemp(prefix="global_config_", suffix=".yml", dir=str(self.config_path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(new_yaml)
            os.replace(tmp_name, self.config_path)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

        result["applied"] = True
        result["snapshot_path"] = str(snapshot_path)
        return result

    def filter_global_by_domain(self, domain: str) -> dict[str, Any]:
        cfg = self.load_global_config()
        if domain == "all":
            return redact_data(cfg)
        keys = DOMAIN_KEY_MAP.get(domain)
        if not keys:
            return {}
        return redact_data({k: cfg[k] for k in keys if k in cfg})
