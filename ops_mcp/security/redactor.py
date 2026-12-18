"""统一敏感信息脱敏器，防止 Cookie / 密钥 / 密码泄露到 Agent 上下文."""

from __future__ import annotations

import re
from typing import Any

REDACTED_PLACEHOLDER = "***REDACTED***"

# 键名命中这些关键词时强制脱敏（排除状态/计数/时间等明显非敏感键）
_SENSITIVE_KEY_TOKENS = (
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "access_key",
    "private_key",
    "authorization",
    "bearer",
    "jwt",
    "cookie_value",
    "cookies_str",
    "cookie_str",
    "raw_cookie",
    "smtp_password",
    "encryption_key",
)

_EXACT_SENSITIVE_KEYS = {
    "cookie",
    "cookies",
    "token",
    "access_token",
    "refresh_token",
    "value",  # 仅在 COOKIES 节点下需要特殊处理，普通场景由父上下文判断
}

_SAFE_KEY_SUFFIXES = (
    "_id",
    "_count",
    "_total",
    "_enabled",
    "_status",
    "_configured",
    "_time",
    "_at",
    "_timeout",
    "_interval",
    "_window",
    "_threshold",
    "_url",
    "_host",
    "_port",
    "_name",
    "_type",
)

# 文本日志与字符串中的高危凭据正则
_TEXT_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # Bearer / Authorization header
    (
        re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[^\s\"',;]+"),
        rf"\1{REDACTED_PLACEHOLDER}",
    ),
    (
        re.compile(r"(?i)(bearer\s+)[A-Za-z0-9\-._~+/]+=*"),
        rf"\1{REDACTED_PLACEHOLDER}",
    ),
    # 闲鱼/淘宝常见 Cookie 字段
    (
        re.compile(r"(?i)\b(cookie2|_m_h5_tk|_m_h5_tk_enc|unb|sgcookie|t|cna|x5sec)=([^;\s\"']+)"),
        rf"\1={REDACTED_PLACEHOLDER}",
    ),
    # OpenAI / Anthropic / DashScope 等常见 API Key
    (
        re.compile(r"\b(sk-[A-Za-z0-9_\-]{12,}|AIza[0-9A-Za-z\-_]{20,})\b"),
        REDACTED_PLACEHOLDER,
    ),
    # 通用 key=value 敏感赋值
    (
        re.compile(
            r"(?i)\b(password|passwd|api_key|secret_key|jwt_secret_key|secret_encryption_key|smtp_password)\s*[:=]\s*([^\s\"',;}]+)"
        ),
        rf"\1={REDACTED_PLACEHOLDER}",
    ),
]


def _is_sensitive_key(key: str, parent_key: str = "") -> bool:
    lower = key.strip().lower()
    parent_lower = parent_key.strip().lower()

    if lower.endswith(_SAFE_KEY_SUFFIXES):
        return False

    if lower == "value" and "cookie" in parent_lower:
        return True

    if lower in _EXACT_SENSITIVE_KEYS and lower != "value":
        return True

    return any(tok in lower for tok in _SENSITIVE_KEY_TOKENS)


def mask_secret_value(value: Any) -> Any:
    """将敏感值替换为带状态提示的脱敏占位符."""
    if value is None or value == "":
        return ""
    if isinstance(value, bool):
        return value
    text = str(value)
    if len(text) <= 8:
        return REDACTED_PLACEHOLDER
    return f"{text[:2]}***{text[-2:]} (len={len(text)})"


def redact_text(text: str) -> str:
    """对日志片段或普通文本执行凭据正则脱敏."""
    if not text:
        return text
    result = text
    for pattern, repl in _TEXT_PATTERNS:
        result = pattern.sub(repl, result)
    return result


def redact_data(data: Any, parent_key: str = "") -> Any:
    """递归对 dict/list/str 结构执行统一脱敏."""
    if isinstance(data, dict):
        redacted: dict[str, Any] = {}
        for k, v in data.items():
            key_str = str(k)
            if _is_sensitive_key(key_str, parent_key=parent_key):
                if isinstance(v, (dict, list)):
                    # 如 COOKIES 节点可能是 dict/list，继续递归对内部 value 脱敏
                    redacted[key_str] = redact_data(v, parent_key=key_str)
                else:
                    redacted[key_str] = mask_secret_value(v)
            else:
                redacted[key_str] = redact_data(v, parent_key=key_str)
        return redacted

    if isinstance(data, list):
        return [redact_data(item, parent_key=parent_key) for item in data]

    if isinstance(data, tuple):
        return [redact_data(item, parent_key=parent_key) for item in data]

    if isinstance(data, str):
        return redact_text(data)

    return data
