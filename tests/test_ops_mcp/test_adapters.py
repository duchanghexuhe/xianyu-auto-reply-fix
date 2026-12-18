"""适配器层单测：ConfigStore、SqliteOps 与 BackendClient."""

from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path

import httpx
import pytest
import yaml

from ops_mcp.adapters import BackendClient, ConfigStore, ConfigValidationError, SqliteOps
from ops_mcp.settings import OpsMcpSettings


def _make_sample_config(path: Path) -> None:
    sample = {
        "HEARTBEAT_INTERVAL": 15,
        "HEARTBEAT_TIMEOUT": 30,
        "COOKIES": {"value": "cookie2=topsecret", "last_update_time": ""},
        "RISK_CONTROL": {
            "night_mode_enabled": False,
            "night_start_hour": 1,
            "night_end_hour": 6,
            "post_slider_retry_delay_min": 5.0,
            "post_slider_retry_delay_max": 10.0,
        },
        "LOG_CONFIG": {"level": "INFO"},
    }
    path.write_text(yaml.safe_dump(sample, allow_unicode=True, sort_keys=False), encoding="utf-8")


def test_config_store_validate_diff_and_atomic_update(tmp_path: Path):
    cfg_file = tmp_path / "global_config.yml"
    _make_sample_config(cfg_file)
    (tmp_path / ".env").write_text("ADMIN_PASSWORD=supersecret\nPUBLISH_ITEM_QUANTITY=100\n", encoding="utf-8")

    settings = OpsMcpSettings(project_root=tmp_path)
    store = ConfigStore(settings)

    # 1. 校验通过
    report = store.validate_all()
    assert report["valid"] is True

    # 2. .env 脱敏视图不暴露密码明文
    env_view = store.get_effective_env_view()
    assert env_view["ADMIN_PASSWORD"]["configured"] is True
    assert "supersecret" not in str(env_view["ADMIN_PASSWORD"])
    assert env_view["PUBLISH_ITEM_QUANTITY"]["value"] == "100"

    # 3. 禁止修改敏感路径
    with pytest.raises(ConfigValidationError):
        store.update_global_config({"COOKIES.value": "hijack"}, dry_run=True)

    # 4. 非法类型被拦截
    with pytest.raises(ConfigValidationError):
        store.update_global_config({"HEARTBEAT_INTERVAL": "not-an-int"}, dry_run=True)

    # 5. dry_run 返回 diff 且不落盘
    preview = store.update_global_config({"RISK_CONTROL.night_mode_enabled": True}, dry_run=True)
    assert preview["dry_run"] is True
    assert preview["applied"] is False
    assert "night_mode_enabled: true" in preview["diff"]
    assert store.load_global_config()["RISK_CONTROL"]["night_mode_enabled"] is False

    # 6. 正式写入生成快照并更新配置
    applied = store.update_global_config({"RISK_CONTROL.night_mode_enabled": True}, dry_run=False)
    assert applied["applied"] is True
    assert applied["snapshot_path"] is not None
    assert Path(applied["snapshot_path"]).exists()
    assert store.load_global_config()["RISK_CONTROL"]["night_mode_enabled"] is True


def test_sqlite_ops_inspect_and_online_backup(tmp_path: Path):
    db_file = tmp_path / "data" / "xianyu_data.db"
    db_file.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_file))
    conn.execute("CREATE TABLE cookies (id TEXT PRIMARY KEY, enabled INTEGER)")
    conn.execute("INSERT INTO cookies VALUES ('c1', 1), ('c2', 0)")
    conn.commit()
    conn.close()

    settings = OpsMcpSettings(project_root=tmp_path, db_path=db_file)
    sq = SqliteOps(settings)

    info = sq.inspect(include_integrity_check=True)
    assert info["exists"] is True
    assert info["integrity"] == "ok"
    assert info["tables"]["cookies"] == 2

    backup = sq.create_backup(tag="unit")
    backup_path = Path(backup["backup_path"])
    assert backup_path.exists()
    assert len(backup["sha256"]) == 64

    listed = sq.list_local_backups()
    assert len(listed) == 1
    assert listed[0]["name"] == backup_path.name


def test_backend_client_auto_login_and_401_refresh(tmp_path: Path):
    login_calls = 0
    stats_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal login_calls, stats_calls
        if request.url.path == "/login":
            login_calls += 1
            return httpx.Response(200, json={"success": True, "token": f"tok_{login_calls}", "message": "ok"})
        if request.url.path == "/admin/stats":
            stats_calls += 1
            if stats_calls == 1:
                # 首次模拟旧 token 过期触发自动重登
                return httpx.Response(401, json={"detail": "expired"})
            assert request.headers.get("Authorization") == "Bearer tok_2"
            return httpx.Response(200, json={"users": {"total": 2}})
        return httpx.Response(404)

    settings = OpsMcpSettings(
        project_root=tmp_path,
        base_url="http://mock.local",
        admin_username="admin",
        admin_password="secret",
    )
    client = BackendClient(settings, transport=httpx.MockTransport(handler))
    res = asyncio.run(client.get("/admin/stats"))
    assert res == {"users": {"total": 2}}
    assert login_calls == 2
    assert stats_calls == 2
