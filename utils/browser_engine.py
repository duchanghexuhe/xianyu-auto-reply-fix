#!/usr/bin/env python3
"""
Unified anti-detection browser engine helper.

- Prefers Patchright (Playwright fork that eliminates CDP Runtime.enable leaks) when installed,
  falling back seamlessly to standard Playwright.
- Supports per-account persistent Chromium profiles (`launch_persistent_context`) stored under
  `data/browser_profiles/<cookie_id>/` (inside `/app/data` so it persists across Docker recreates).
- Automatically uses headful mode (`headless=False`) when Xvfb / DISPLAY is available
  (`ENABLE_HEADFUL=true` and `DISPLAY` set), reducing baxia/punish slider hard-rejects.
"""

from __future__ import annotations

import asyncio
import os
import re
import shutil
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from loguru import logger

from utils.browser_state_store import load_storage_state_dict


DEFAULT_PROFILE_DIR = Path("data") / "browser_profiles"
_PROFILE_LOCKS: Dict[str, asyncio.Lock] = {}


def get_async_playwright_factory() -> Tuple[Any, str]:
    """Return (async_playwright, engine_name), preferring patchright over playwright."""
    prefer = os.getenv("XIANYU_BROWSER_ENGINE", "patchright").strip().lower()
    if prefer != "playwright":
        try:
            from patchright.async_api import async_playwright as pr_async_playwright
            return pr_async_playwright, "patchright"
        except Exception:
            pass
    from playwright.async_api import async_playwright as pw_async_playwright
    return pw_async_playwright, "playwright"


def should_use_headful(default: bool = False) -> bool:
    """Use headful Chromium when Xvfb / DISPLAY is configured and not explicitly forced headless."""
    if os.getenv("XIANYU_FORCE_HEADLESS", "").strip().lower() in ("1", "true", "yes"):
        return False
    enable_headful = os.getenv("ENABLE_HEADFUL", "").strip().lower() in ("1", "true", "yes")
    has_display = bool(os.getenv("DISPLAY", "").strip())
    if enable_headful and has_display:
        return True
    return default


def _safe_profile_name(cookie_id: str) -> str:
    raw = str(cookie_id or "").strip()
    if not raw:
        raise ValueError("cookie_id 不能为空")
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", raw)
    if not safe or safe in (".", ".."):
        raise ValueError(f"非法 cookie_id: {cookie_id}")
    return safe


def get_profile_root_dir(base_dir: Optional[Path] = None) -> Path:
    if base_dir is not None:
        return Path(base_dir)
    env_dir = os.getenv("XIANYU_BROWSER_PROFILE_DIR", "").strip()
    if env_dir:
        return Path(env_dir)
    return DEFAULT_PROFILE_DIR


def get_profile_dir(cookie_id: str, base_dir: Optional[Path] = None) -> Path:
    return get_profile_root_dir(base_dir) / _safe_profile_name(cookie_id)


def has_persistent_profile(cookie_id: str, base_dir: Optional[Path] = None) -> bool:
    try:
        p = get_profile_dir(cookie_id, base_dir)
        return p.is_dir() and any(p.iterdir())
    except Exception:
        return False


def get_profile_lock(cookie_id: str) -> asyncio.Lock:
    key = _safe_profile_name(cookie_id)
    lock = _PROFILE_LOCKS.get(key)
    if lock is None:
        lock = asyncio.Lock()
        _PROFILE_LOCKS[key] = lock
    return lock


def cleanup_stale_profile_locks(profile_dir: Path) -> None:
    """Remove Chromium singleton lock files left behind by crashed processes."""
    for lock_name in ("SingletonLock", "SingletonSocket", "SingletonCookie", "DevToolsActivePort"):
        target = profile_dir / lock_name
        try:
            if target.exists() or target.is_symlink():
                target.unlink()
        except Exception:
            pass


def promote_temp_profile(temp_dir: Path, target_cookie_id: str, base_dir: Optional[Path] = None) -> Optional[Path]:
    """
    Move a temporary QR-login Chromium profile directory into the account's permanent
    `data/browser_profiles/<target_cookie_id>` directory after browser shutdown.
    """
    try:
        if not temp_dir or not temp_dir.is_dir():
            return None
        target_dir = get_profile_dir(target_cookie_id, base_dir)
        target_dir.parent.mkdir(parents=True, exist_ok=True)
        cleanup_stale_profile_locks(temp_dir)

        backup_dir = target_dir.with_name(f"{target_dir.name}.old")
        if backup_dir.exists():
            shutil.rmtree(backup_dir, ignore_errors=True)
        if target_dir.exists():
            try:
                target_dir.rename(backup_dir)
            except Exception:
                shutil.rmtree(target_dir, ignore_errors=True)

        shutil.move(str(temp_dir), str(target_dir))
        if backup_dir.exists():
            shutil.rmtree(backup_dir, ignore_errors=True)
        logger.info(f"【{target_cookie_id}】已将扫码登录持久化浏览器 Profile 迁移至: {target_dir}")
        return target_dir
    except Exception as e:
        logger.warning(f"【{target_cookie_id}】迁移扫码持久化 Profile 失败: {e}")
        return None


def build_persistent_browser_args(extra_args: Optional[List[str]] = None) -> List[str]:
    args = [
        "--no-sandbox",
        "--disable-setuid-sandbox",
        "--disable-dev-shm-usage",
        "--disable-gpu",
        "--disable-blink-features=AutomationControlled",
        "--lang=zh-CN",
        "--no-first-run",
        "--no-default-browser-check",
    ]
    if extra_args:
        for arg in extra_args:
            if arg not in args:
                args.append(arg)
    return args


async def launch_account_persistent_context(
    playwright_instance: Any,
    cookie_id: str,
    *,
    engine_name: str = "playwright",
    headless: Optional[bool] = None,
    proxy: Optional[Dict[str, Any]] = None,
    viewport: Optional[Dict[str, int]] = None,
    user_agent: Optional[str] = None,
    extra_args: Optional[List[str]] = None,
    base_dir: Optional[Path] = None,
    seed_from_storage_state: bool = True,
) -> Any:
    """
    Launch a per-account persistent Chromium BrowserContext under `data/browser_profiles/<cookie_id>`.
    If the profile is brand new and a saved storage_state.json exists, seeds cookies automatically.
    """
    profile_dir = get_profile_dir(cookie_id, base_dir)
    is_new_profile = not (profile_dir.is_dir() and (profile_dir / "Default").is_dir())
    profile_dir.mkdir(parents=True, exist_ok=True)
    cleanup_stale_profile_locks(profile_dir)

    use_headless = (not should_use_headful()) if headless is None else bool(headless)
    launch_kwargs: Dict[str, Any] = {
        "user_data_dir": str(profile_dir),
        "headless": use_headless,
        "args": build_persistent_browser_args(extra_args),
        "viewport": viewport or {"width": 1280, "height": 800},
        "locale": "zh-CN",
        "extra_http_headers": {
            "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
        },
    }
    if user_agent:
        launch_kwargs["user_agent"] = user_agent
    if proxy:
        launch_kwargs["proxy"] = proxy

    logger.info(
        f"【{cookie_id}】启动持久化浏览器上下文: engine={engine_name}, "
        f"headless={use_headless}, profile={profile_dir}, is_new={is_new_profile}"
    )
    context = await playwright_instance.chromium.launch_persistent_context(**launch_kwargs)

    # Patchright natively patches webdriver/CDP leaks; only inject init_script on vanilla Playwright.
    if engine_name != "patchright":
        try:
            await context.add_init_script(
                "Object.defineProperty(navigator, 'webdriver', { get: () => undefined });"
            )
        except Exception:
            pass

    # If profile is brand new, seed from existing storage_state.json so we inherit prior multi-domain cookies.
    if is_new_profile and seed_from_storage_state:
        saved_state = load_storage_state_dict(cookie_id)
        if saved_state and saved_state.get("cookies"):
            try:
                await context.add_cookies(saved_state["cookies"])
                logger.info(
                    f"【{cookie_id}】新建持久化 Profile 已从 storage_state 预置 {len(saved_state['cookies'])} 个多域Cookie"
                )
            except Exception as seed_e:
                logger.warning(f"【{cookie_id}】从 storage_state 预置Cookie到持久化 Profile 失败: {seed_e}")

    return context
