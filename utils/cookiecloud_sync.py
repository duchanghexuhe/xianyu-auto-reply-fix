#!/usr/bin/env python3
"""
CookieCloud fallback client (Tier 2 session recovery).

Compatible with the official CookieCloud browser extension (Edge / Chrome) and
self-hosted or public CookieCloud servers. Uses pure Python + `cryptography`
to decrypt CryptoJS OpenSSL-salted AES-256-CBC payloads with zero extra dependencies.

Configuration via environment variables:
  COOKIECLOUD_URL      - Base URL of CookieCloud server (e.g. https://cookiecloud.example.com)
  COOKIECLOUD_UUID     - User key / UUID from CookieCloud extension
  COOKIECLOUD_PASSWORD - End-to-end encryption password from CookieCloud extension
  COOKIECLOUD_ENABLED  - Optional ("true"/"false"); defaults to enabled when URL+UUID+PASSWORD are set
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from typing import Any, Dict, List, Optional, Tuple
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from loguru import logger

from utils.browser_state_store import extract_flat_cookie_dict


GOOFISH_DOMAIN_MARKERS = (
    "goofish.com",
    "passport.goofish.com",
)


def get_cookiecloud_config() -> Dict[str, Any]:
    url = os.getenv("COOKIECLOUD_URL", "").strip().rstrip("/")
    uuid_val = os.getenv("COOKIECLOUD_UUID", "").strip()
    password = os.getenv("COOKIECLOUD_PASSWORD", "").strip()
    enabled_raw = os.getenv("COOKIECLOUD_ENABLED", "").strip().lower()

    if enabled_raw in ("0", "false", "no", "off"):
        enabled = False
    else:
        enabled = bool(url and uuid_val and password)

    return {
        "enabled": enabled,
        "url": url,
        "uuid": uuid_val,
        "password": password,
    }


def is_cookiecloud_configured() -> bool:
    return bool(get_cookiecloud_config().get("enabled"))


def _evp_bytes_to_key(passphrase: bytes, salt: bytes, key_len: int = 32, iv_len: int = 16) -> Tuple[bytes, bytes]:
    """OpenSSL EVP_BytesToKey (MD5) used by CryptoJS.AES.encrypt(plaintext, passphrase)."""
    derived = b""
    block = b""
    while len(derived) < key_len + iv_len:
        block = hashlib.md5(block + passphrase + salt).digest()
        derived += block
    return derived[:key_len], derived[key_len : key_len + iv_len]


def decrypt_cookiecloud_payload(encrypted_b64: str, uuid_val: str, password: str) -> Dict[str, Any]:
    """Decrypt a CookieCloud `encrypted` base64 string into its JSON dict."""
    raw = base64.b64decode(encrypted_b64)
    if len(raw) < 16 or raw[:8] != b"Salted__":
        raise ValueError("CookieCloud 密文格式异常（缺少 OpenSSL Salted__ 头）")

    salt = raw[8:16]
    ciphertext = raw[16:]

    # CookieCloud derives the CryptoJS passphrase as md5(f"{uuid}-{password}")[:16]
    passphrase = hashlib.md5(f"{uuid_val}-{password}".encode("utf-8")).hexdigest()[:16].encode("utf-8")
    key, iv = _evp_bytes_to_key(passphrase, salt, key_len=32, iv_len=16)

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded_plain = decryptor.update(ciphertext) + decryptor.finalize()

    unpadder = padding.PKCS7(128).unpadder()
    plain = unpadder.update(padded_plain) + unpadder.finalize()
    data = json.loads(plain.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("CookieCloud 解密结果不是 JSON 对象")
    return data


def _to_playwright_cookie(raw_cookie: Dict[str, Any], fallback_domain: str = ".goofish.com") -> Optional[Dict[str, Any]]:
    name = str(raw_cookie.get("name") or "").strip()
    value = raw_cookie.get("value")
    if not name or value is None:
        return None
    domain = str(raw_cookie.get("domain") or fallback_domain).strip()
    path = str(raw_cookie.get("path") or "/").strip() or "/"
    exp = raw_cookie.get("expirationDate", raw_cookie.get("expires", -1))
    if not isinstance(exp, (int, float)):
        exp = -1
    return {
        "name": name,
        "value": str(value),
        "domain": domain,
        "path": path,
        "expires": float(exp),
        "httpOnly": bool(raw_cookie.get("httpOnly", False)),
        "secure": bool(raw_cookie.get("secure", False)),
    }


def extract_goofish_cookies_from_cookiecloud(decrypted: Dict[str, Any]) -> Tuple[Dict[str, str], List[Dict[str, Any]]]:
    """
    Extract goofish.com / passport.goofish.com cookies from a decrypted CookieCloud payload.
    Returns (flat_cookie_dict, playwright_cookie_list).
    """
    cookie_data = decrypted.get("cookie_data")
    if not isinstance(cookie_data, dict):
        return {}, []

    pw_cookies: List[Dict[str, Any]] = []
    for domain_key, items in cookie_data.items():
        if not isinstance(items, list):
            continue
        domain_lower = str(domain_key or "").lower()
        for item in items:
            if not isinstance(item, dict):
                continue
            item_domain = str(item.get("domain") or domain_key or "").lower()
            if not any(marker in item_domain or marker in domain_lower for marker in GOOFISH_DOMAIN_MARKERS):
                continue
            pw_cookie = _to_playwright_cookie(item, fallback_domain=str(domain_key or ".goofish.com"))
            if pw_cookie:
                pw_cookies.append(pw_cookie)

    flat = extract_flat_cookie_dict(pw_cookies)
    return flat, pw_cookies


async def fetch_cookiecloud_cookies(
    target_unb: Optional[str] = None,
    *,
    timeout: float = 15.0,
) -> Optional[Dict[str, Any]]:
    """
    Fetch and decrypt goofish cookies from CookieCloud.
    If target_unb is provided, verifies that the synced cookies belong to that account.
    Returns {'flat_cookies': dict, 'playwright_cookies': list, 'unb': str, 'update_time': Any} or None.
    """
    cfg = get_cookiecloud_config()
    if not cfg["enabled"]:
        return None

    import httpx

    endpoint = f"{cfg['url']}/get/{cfg['uuid']}"
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
            resp = await client.get(endpoint)
            resp.raise_for_status()
            body = resp.json()
    except Exception as e:
        logger.warning(f"CookieCloud 拉取失败 ({endpoint}): {e}")
        return None

    encrypted = body.get("encrypted") if isinstance(body, dict) else None
    if not encrypted:
        logger.warning("CookieCloud 响应中缺少 encrypted 字段")
        return None

    try:
        decrypted = decrypt_cookiecloud_payload(encrypted, cfg["uuid"], cfg["password"])
    except Exception as e:
        logger.warning(f"CookieCloud 解密失败（请检查 UUID 与密码是否正确）: {e}")
        return None

    flat_cookies, pw_cookies = extract_goofish_cookies_from_cookiecloud(decrypted)
    if not flat_cookies.get("unb") or not flat_cookies.get("cookie2"):
        logger.warning(
            f"CookieCloud 中未找到完整的闲鱼 Cookie (unb={bool(flat_cookies.get('unb'))}, "
            f"cookie2={bool(flat_cookies.get('cookie2'))})"
        )
        return None

    synced_unb = str(flat_cookies["unb"]).strip()
    if target_unb and str(target_unb).strip() and synced_unb != str(target_unb).strip():
        logger.warning(
            f"CookieCloud 同步账号不匹配: 期望 unb={target_unb}, 实际 unb={synced_unb}，跳过覆盖"
        )
        return None

    return {
        "flat_cookies": flat_cookies,
        "playwright_cookies": pw_cookies,
        "unb": synced_unb,
        "update_time": decrypted.get("update_time"),
    }
