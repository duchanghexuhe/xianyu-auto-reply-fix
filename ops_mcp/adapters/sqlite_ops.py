"""SQLite 只读巡检与在线一致性热备份适配器."""

from __future__ import annotations

import hashlib
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ops_mcp.settings import OpsMcpSettings


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class SqliteOps:
    """面向运维的 SQLite 只读诊断与热备工具."""

    def __init__(self, settings: OpsMcpSettings) -> None:
        self._settings = settings

    @property
    def db_path(self) -> Path:
        assert self._settings.db_path is not None
        return self._settings.db_path

    def inspect(self, include_integrity_check: bool = True) -> dict[str, Any]:
        if not self.db_path.exists():
            return {
                "exists": False,
                "db_path": str(self.db_path),
                "warnings": [f"数据库文件不存在: {self.db_path}"],
            }

        wal_path = Path(f"{self.db_path}-wal")
        shm_path = Path(f"{self.db_path}-shm")
        db_size = self.db_path.stat().st_size
        wal_size = wal_path.stat().st_size if wal_path.exists() else 0

        uri = f"file:{self.db_path.as_posix()}?mode=ro"
        warnings: list[str] = []
        tables: dict[str, int] = {}
        integrity: str = "skipped"
        journal_mode: str = "unknown"

        conn = sqlite3.connect(uri, uri=True, timeout=5.0)
        try:
            cur = conn.cursor()
            journal_mode = str(cur.execute("PRAGMA journal_mode").fetchone()[0])
            if include_integrity_check:
                rows = cur.execute("PRAGMA quick_check").fetchall()
                integrity = "ok" if rows == [("ok",)] else "; ".join(str(r[0]) for r in rows)
                if integrity != "ok":
                    warnings.append(f"SQLite 完整性检查异常: {integrity}")

            table_rows = cur.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
            for (tname,) in table_rows:
                # 表名来自 sqlite_master，用双引号安全转义
                safe_name = tname.replace('"', '""')
                cnt = cur.execute(f'SELECT COUNT(*) FROM "{safe_name}"').fetchone()[0]
                tables[tname] = int(cnt)
        finally:
            conn.close()

        if wal_size > 100 * 1024 * 1024:
            warnings.append(f"WAL 文件体积较大 ({wal_size // (1024 * 1024)} MB)，建议检查长事务或执行 checkpoint")

        return {
            "exists": True,
            "db_path": str(self.db_path),
            "size_bytes": db_size,
            "size_mb": round(db_size / (1024 * 1024), 2),
            "wal_size_bytes": wal_size,
            "shm_exists": shm_path.exists(),
            "journal_mode": journal_mode,
            "integrity": integrity,
            "table_count": len(tables),
            "tables": tables,
            "warnings": warnings,
        }

    def create_backup(self, tag: str = "manual") -> dict[str, Any]:
        """使用 SQLite Online Backup API 创建一致性热备."""
        if not self.db_path.exists():
            raise FileNotFoundError(f"数据库文件不存在，无法备份: {self.db_path}")

        assert self._settings.backups_dir is not None
        self._settings.backups_dir.mkdir(parents=True, exist_ok=True)
        safe_tag = "".join(c for c in tag if c.isalnum() or c in {"-", "_"})[:32] or "manual"
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        dest = self._settings.backups_dir / f"xianyu_data.{safe_tag}.{ts}.db"

        src_conn = sqlite3.connect(f"file:{self.db_path.as_posix()}?mode=ro", uri=True, timeout=10.0)
        dst_conn = sqlite3.connect(str(dest))
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
            src_conn.close()

        return {
            "backup_path": str(dest),
            "size_bytes": dest.stat().st_size,
            "sha256": _sha256_file(dest),
            "created_at": datetime.now(timezone.utc).isoformat(),
        }

    def list_local_backups(self, limit: int = 20) -> list[dict[str, Any]]:
        assert self._settings.backups_dir is not None
        if not self._settings.backups_dir.exists():
            return []
        files = sorted(
            (p for p in self._settings.backups_dir.glob("*.db") if p.is_file()),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )[:limit]
        return [
            {
                "name": p.name,
                "path": str(p),
                "size_bytes": p.stat().st_size,
                "modified_at": datetime.fromtimestamp(p.stat().st_mtime, tz=timezone.utc).isoformat(),
            }
            for p in files
        ]
