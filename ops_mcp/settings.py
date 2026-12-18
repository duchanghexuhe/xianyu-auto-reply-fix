"""运维 MCP 运行配置管理."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _default_project_root() -> Path:
    return Path(__file__).resolve().parent.parent


@dataclass(slots=True)
class OpsMcpSettings:
    """xianyu-ops-mcp 运行时配置，全部可通过环境变量覆盖."""

    project_root: Path = field(default_factory=_default_project_root)
    base_url: str = "http://127.0.0.1:8090"
    admin_username: str = "admin"
    admin_password: str = ""
    admin_token: str = ""
    request_timeout: float = 15.0

    # 路径配置（默认基于 project_root）
    config_file: Path | None = None
    env_file: Path | None = None
    db_path: Path | None = None
    logs_dir: Path | None = None
    backups_dir: Path | None = None
    audit_log_path: Path | None = None

    # 安全策略开关
    allow_write: bool = True
    allow_destructive: bool = False
    confirm_token_ttl_seconds: int = 300

    # 可选 Docker Compose 受控管理
    docker_enabled: bool = False
    docker_compose_file: str = "docker-compose.yml"
    docker_service_name: str = "xianyu-app"

    def __post_init__(self) -> None:
        self.project_root = Path(self.project_root).resolve()
        if self.config_file is None:
            self.config_file = self.project_root / "global_config.yml"
        else:
            self.config_file = Path(self.config_file)

        if self.env_file is None:
            self.env_file = self.project_root / ".env"
        else:
            self.env_file = Path(self.env_file)

        if self.db_path is None:
            env_db = os.getenv("OPS_MCP_DB_PATH") or os.getenv("DB_PATH")
            if env_db:
                self.db_path = Path(env_db)
            else:
                self.db_path = self.project_root / "data" / "xianyu_data.db"
        else:
            self.db_path = Path(self.db_path)

        if self.logs_dir is None:
            self.logs_dir = self.project_root / "logs"
        else:
            self.logs_dir = Path(self.logs_dir)

        if self.backups_dir is None:
            self.backups_dir = self.project_root / "backups"
        else:
            self.backups_dir = Path(self.backups_dir)

        if self.audit_log_path is None:
            self.audit_log_path = self.logs_dir / "ops_mcp_audit.jsonl"
        else:
            self.audit_log_path = Path(self.audit_log_path)

    @classmethod
    def from_env(cls, project_root: Path | None = None) -> "OpsMcpSettings":
        root = Path(
            project_root
            or os.getenv("OPS_MCP_PROJECT_ROOT")
            or _default_project_root()
        ).resolve()

        return cls(
            project_root=root,
            base_url=os.getenv("OPS_MCP_BASE_URL", "http://127.0.0.1:8090").rstrip("/"),
            admin_username=os.getenv("OPS_MCP_ADMIN_USERNAME", os.getenv("ADMIN_USERNAME", "admin")),
            admin_password=os.getenv("OPS_MCP_ADMIN_PASSWORD", os.getenv("ADMIN_PASSWORD", "")),
            admin_token=os.getenv("OPS_MCP_ADMIN_TOKEN", ""),
            request_timeout=float(os.getenv("OPS_MCP_REQUEST_TIMEOUT", "15")),
            config_file=Path(os.getenv("OPS_MCP_CONFIG_FILE")) if os.getenv("OPS_MCP_CONFIG_FILE") else None,
            env_file=Path(os.getenv("OPS_MCP_ENV_FILE")) if os.getenv("OPS_MCP_ENV_FILE") else None,
            db_path=Path(os.getenv("OPS_MCP_DB_PATH")) if os.getenv("OPS_MCP_DB_PATH") else None,
            logs_dir=Path(os.getenv("OPS_MCP_LOGS_DIR")) if os.getenv("OPS_MCP_LOGS_DIR") else None,
            backups_dir=Path(os.getenv("OPS_MCP_BACKUPS_DIR")) if os.getenv("OPS_MCP_BACKUPS_DIR") else None,
            audit_log_path=Path(os.getenv("OPS_MCP_AUDIT_LOG")) if os.getenv("OPS_MCP_AUDIT_LOG") else None,
            allow_write=_parse_bool(os.getenv("OPS_MCP_ALLOW_WRITE"), default=True),
            allow_destructive=_parse_bool(os.getenv("OPS_MCP_ALLOW_DESTRUCTIVE"), default=False),
            confirm_token_ttl_seconds=int(os.getenv("OPS_MCP_CONFIRM_TTL", "300")),
            docker_enabled=_parse_bool(os.getenv("OPS_MCP_DOCKER_ENABLED"), default=False),
            docker_compose_file=os.getenv("OPS_MCP_DOCKER_COMPOSE_FILE", "docker-compose.yml"),
            docker_service_name=os.getenv("OPS_MCP_DOCKER_SERVICE", "xianyu-app"),
        )
