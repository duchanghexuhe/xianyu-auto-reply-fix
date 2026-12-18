#!/usr/bin/env python3
"""
Per-account Playwright storage_state persistence helper.

Stores browser multi-domain cookies + localStorage under data/browser_states/<cookie_id>.json
so that long-lived Havana login cookies (e.g. havana_lgc2_77, havana_lgc_exp, _hvn_lgc_)
and passport.goofish.com session state survive across cookie refreshes and container restarts.
"""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from typing import Any, Dict, Iterable, Optional, Tuple
from loguru import logger


DEFAULT_STATE_DIR = Path("data") / "browser_states"

# Domain priority when flattening multi-domain Playwright cookies into a single Cookie header
# for goofish.com / h5api.m.goofish.com HTTP requests.
_DOMAIN_PRIORITY = (
    ".goofish.com",
    "www.goofish.com",
    "goofish.com",
    "h5api.m.goofish.com",
    "passport.goofish.com",
    ".taobao.com",
    "taobao.com",
)


def _safe_account_filename(cookie_id: str) -> str:
    raw = str(cookie_id or "").strip()
    if not raw:
        raise ValueError("cookie_id 不能为空")
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", raw)
    if not safe or safe in (".", ".."):
        raise ValueError(f"非法 cookie_id: {cookie_id}")
    return f"{safe}.json"


def get_storage_state_dir(base_dir: Optional[Path] = None) -> Path:
    env_dir = os.getenv("XIANYU_BROWSER_STATE_DIR", "").strip()
    if base_dir is not None:
        return Path(base_dir)
    if env_dir:
        return Path(env_dir)
    return DEFAULT_STATE_DIR


def get_storage_state_path(cookie_id: str, base_dir: Optional[Path] = None) -> Path:
    return get_storage_state_dir(base_dir) / _safe_account_filename(cookie_id)


def has_storage_state(cookie_id: str, base_dir: Optional[Path] = None) -> bool:
    try:
        path = get_storage_state_path(cookie_id, base_dir)
        return path.is_file() and path.stat().st_size > 2
    except Exception:
        return False


def save_storage_state_dict(
    cookie_id: str,
    state: Dict[str, Any],
    base_dir: Optional[Path] = None,
) -> Optional[Path]:
    """Atomically persist a Playwright storage_state dict for cookie_id."""
    if not isinstance(state, dict):
        return None
    cookies = state.get("cookies")
    if not isinstance(cookies, list) or not cookies:
        return None

    target_path = get_storage_state_path(cookie_id, base_dir)
    target_path.parent.mkdir(parents=True, exist_ok=True)

    payload = {
        "cookies": cookies,
        "origins": state.get("origins") if isinstance(state.get("origins"), list) else [],
        "_meta": {
            "cookie_id": str(cookie_id),
            "updated_at": int(time.time()),
            "cookie_count": len(cookies),
            "has_havana_lgc2_77": any(
                isinstance(c, dict) and c.get("name") == "havana_lgc2_77" and bool(c.get("value"))
                for c in cookies
            ),
        },
    }

    tmp_path = target_path.with_suffix(f".json.tmp.{os.getpid()}.{int(time.time() * 1000)}")
    try:
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
        try:
            os.chmod(tmp_path, 0o600)
        except Exception:
            pass
        os.replace(tmp_path, target_path)
        logger.info(
            f"【{cookie_id}】已持久化浏览器 storage_state: {target_path} "
            f"(cookies={len(cookies)}, havana_lgc2_77={payload['_meta']['has_havana_lgc2_77']})"
        )
        return target_path
    except Exception as e:
        logger.warning(f"【{cookie_id}】保存浏览器 storage_state 失败: {e}")
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except Exception:
            pass
        return None


def load_storage_state_dict(
    cookie_id: str,
    base_dir: Optional[Path] = None,
) -> Optional[Dict[str, Any]]:
    """Load Playwright-compatible storage_state dict (only 'cookies' and 'origins')."""
    try:
        path = get_storage_state_path(cookie_id, base_dir)
        if not path.is_file():
            return None
        with open(path, "r", encoding="utf-8") as f:
            raw = json.load(f)
        if not isinstance(raw, dict):
            return None
        cookies = raw.get("cookies")
        if not isinstance(cookies, list) or not cookies:
            return None
        origins = raw.get("origins") if isinstance(raw.get("origins"), list) else []
        return {
            "cookies": cookies,
            "origins": origins,
        }
    except Exception as e:
        logger.warning(f"【{cookie_id}】读取浏览器 storage_state 失败: {e}")
        return None


def delete_storage_state(cookie_id: str, base_dir: Optional[Path] = None) -> bool:
    try:
        path = get_storage_state_path(cookie_id, base_dir)
        if path.exists():
            path.unlink()
            return True
    except Exception as e:
        logger.warning(f"【{cookie_id}】删除浏览器 storage_state 失败: {e}")
    return False


def _domain_rank(domain: str) -> int:
    normalized = str(domain or "").strip().lower()
    for idx, preferred in enumerate(_DOMAIN_PRIORITY):
        if normalized == preferred:
            return idx
    if normalized.endswith(".goofish.com"):
        return len(_DOMAIN_PRIORITY)
    if normalized.endswith(".taobao.com"):
        return len(_DOMAIN_PRIORITY) + 1
    return len(_DOMAIN_PRIORITY) + 2


def extract_flat_cookie_dict(
    cookies_or_state: Any,
    now_ts: Optional[float] = None,
) -> Dict[str, str]:
    """
    Flatten Playwright cookies list (or storage_state dict) into {name: value},
    filtering out already-expired cookies and preferring .goofish.com on name collisions.
    """
    if isinstance(cookies_or_state, dict):
        raw_cookies = cookies_or_state.get("cookies") or []
    else:
        raw_cookies = cookies_or_state or []

    now = time.time() if now_ts is None else float(now_ts)
    best_by_name: Dict[str, Tuple[int, str]] = {}

    for cookie in raw_cookies:
        if not isinstance(cookie, dict):
            continue
        name = str(cookie.get("name") or "").strip()
        value = cookie.get("value")
        if not name or value is None:
            continue
        value_str = str(value)
        if not value_str:
            continue

        expires = cookie.get("expires")
        if isinstance(expires, (int, float)) and expires > 0 and expires < now:
            continue

        rank = _domain_rank(cookie.get("domain", ""))
        existing = best_by_name.get(name)
        if existing is None or rank < existing[0]:
            best_by_name[name] = (rank, value_str)

    return {name: val for name, (_, val) in best_by_name.items()}


def inspect_storage_state_summary(state: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Return a non-sensitive summary of a storage_state for logging/diagnostics."""
    if not isinstance(state, dict):
        return {"exists": False, "cookie_count": 0, "has_havana_lgc2_77": False, "domains": []}
    cookies = state.get("cookies") if isinstance(state.get("cookies"), list) else []
    flat = extract_flat_cookie_dict(state)
    domains = sorted({str(c.get("domain") or "") for c in cookies if isinstance(c, dict) and c.get("domain")})
    havana_exp_raw = flat.get("havana_lgc_exp")
    return {
        "exists": True,
        "cookie_count": len(cookies),
        "flat_cookie_count": len(flat),
        "has_unb": bool(flat.get("unb")),
        "has_cookie2": bool(flat.get("cookie2")),
        "has_sgcookie": bool(flat.get("sgcookie")),
        "has_havana_lgc2_77": bool(flat.get("havana_lgc2_77")),
        "has_m_h5_tk": bool(flat.get("_m_h5_tk")),
        "havana_lgc_exp": havana_exp_raw,
        "domains": domains,
    }
