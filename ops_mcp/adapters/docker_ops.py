"""受控白名单 Docker Compose 适配器（严禁任意命令注入）."""

from __future__ import annotations

import shutil
import subprocess
from typing import Any

from ops_mcp.settings import OpsMcpSettings

_ALLOWED_ACTIONS = {"ps", "restart", "logs"}


class DockerOps:
    """仅允许针对项目绑定的单个 docker-compose 服务执行白名单只读/重启操作."""

    def __init__(self, settings: OpsMcpSettings) -> None:
        self._settings = settings

    @property
    def available(self) -> bool:
        return bool(self._settings.docker_enabled and shutil.which("docker"))

    def _run_compose(self, subargs: list[str], timeout: int = 30) -> dict[str, Any]:
        compose_file = self._settings.project_root / self._settings.docker_compose_file
        if not compose_file.exists():
            return {
                "ok": False,
                "error": f"未找到 Docker Compose 文件: {compose_file}",
            }

        cmd = [
            "docker",
            "compose",
            "-f",
            str(compose_file),
            *subargs,
        ]
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(self._settings.project_root),
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            return {
                "ok": proc.returncode == 0,
                "returncode": proc.returncode,
                "stdout": proc.stdout[-4000:],
                "stderr": proc.stderr[-2000:],
            }
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def status(self) -> dict[str, Any]:
        if not self.available:
            return {"ok": False, "available": False, "reason": "Docker 控制未启用或宿主机未安装 docker"}
        return self._run_compose(["ps", self._settings.docker_service_name])

    def restart(self) -> dict[str, Any]:
        if not self.available:
            return {"ok": False, "available": False, "reason": "Docker 控制未启用或宿主机未安装 docker"}
        return self._run_compose(["restart", self._settings.docker_service_name], timeout=60)

    def tail_logs(self, lines: int = 100) -> dict[str, Any]:
        if not self.available:
            return {"ok": False, "available": False, "reason": "Docker 控制未启用或宿主机未安装 docker"}
        clamped = max(10, min(int(lines), 500))
        return self._run_compose(["logs", "--no-color", "--tail", str(clamped), self._settings.docker_service_name])
