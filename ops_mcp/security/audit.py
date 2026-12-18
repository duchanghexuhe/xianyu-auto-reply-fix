"""JSONL 运维操作审计日志记录器."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ops_mcp.security.redactor import redact_data


class AuditLogger:
    """记录每次 Agent 运维工具调用（已脱敏）到 JSONL 文件."""

    def __init__(self, log_path: Path) -> None:
        self._log_path = Path(log_path)
        self._lock = threading.Lock()

    @property
    def log_path(self) -> Path:
        return self._log_path

    def record(
        self,
        *,
        tool: str,
        risk_level: str,
        args: dict[str, Any],
        status: str,
        duration_ms: float,
        dry_run: bool = False,
        summary: str = "",
        error: str | None = None,
    ) -> dict[str, Any]:
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tool": tool,
            "risk_level": risk_level,
            "dry_run": dry_run,
            "args": redact_data(args),
            "status": status,
            "duration_ms": round(duration_ms, 2),
            "summary": summary,
        }
        if error:
            entry["error"] = redact_data(error)

        with self._lock:
            self._log_path.parent.mkdir(parents=True, exist_ok=True)
            with self._log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        return entry

    def read_recent(self, limit: int = 50, tool_filter: str | None = None) -> list[dict[str, Any]]:
        if not self._log_path.exists():
            return []
        records: list[dict[str, Any]] = []
        with self._lock:
            lines = self._log_path.read_text(encoding="utf-8", errors="replace").splitlines()
        for line in reversed(lines):
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            if tool_filter and item.get("tool") != tool_filter:
                continue
            records.append(item)
            if len(records) >= limit:
                break
        return records
