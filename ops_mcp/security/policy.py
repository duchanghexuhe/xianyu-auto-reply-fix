"""分级权限策略（L0/L1/L2）与高危操作两阶段确认令牌."""

from __future__ import annotations

import hashlib
import json
import secrets
import time
from dataclasses import dataclass
from enum import Enum
from typing import Any

from ops_mcp.settings import OpsMcpSettings


class RiskLevel(str, Enum):
    L0_READ = "L0"
    L1_WRITE = "L1"
    L2_DESTRUCTIVE = "L2"


@dataclass(slots=True)
class PolicyDecision:
    allowed: bool
    reason: str = ""
    confirm_token: str | None = None
    requires_confirmation: bool = False


@dataclass(slots=True)
class _PendingToken:
    token: str
    action_key: str
    payload_hash: str
    expires_at: float


class PolicyEngine:
    """控制 L0/L1/L2 操作放行与 L2 两阶段确认."""

    def __init__(self, settings: OpsMcpSettings) -> None:
        self._settings = settings
        self._pending: dict[str, _PendingToken] = {}

    @staticmethod
    def _hash_payload(action_key: str, payload: dict[str, Any]) -> str:
        raw = json.dumps({"action": action_key, "payload": payload}, sort_keys=True, ensure_ascii=False, default=str)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def _cleanup_expired(self) -> None:
        now = time.time()
        expired = [tok for tok, item in self._pending.items() if item.expires_at <= now]
        for tok in expired:
            self._pending.pop(tok, None)

    def issue_confirm_token(self, action_key: str, payload: dict[str, Any]) -> str:
        """签发一次性确认令牌（默认 5 分钟有效）."""
        self._cleanup_expired()
        token = f"confirm_{secrets.token_urlsafe(12)}"
        self._pending[token] = _PendingToken(
            token=token,
            action_key=action_key,
            payload_hash=self._hash_payload(action_key, payload),
            expires_at=time.time() + self._settings.confirm_token_ttl_seconds,
        )
        return token

    def consume_confirm_token(self, token: str, action_key: str, payload: dict[str, Any]) -> tuple[bool, str]:
        """校验并消费一次性确认令牌."""
        self._cleanup_expired()
        item = self._pending.get(token)
        if item is None:
            return False, "confirm_token 无效或已过期，请重新以 dry_run=true 获取确认令牌"
        if item.action_key != action_key:
            return False, "confirm_token 与当前操作不匹配"
        if item.payload_hash != self._hash_payload(action_key, payload):
            return False, "confirm_token 对应的参数已变更，请重新以 dry_run=true 预览确认"
        self._pending.pop(token, None)
        return True, ""

    def check(
        self,
        risk_level: RiskLevel,
        action_key: str,
        payload: dict[str, Any] | None = None,
        *,
        dry_run: bool = False,
        confirm_token: str | None = None,
    ) -> PolicyDecision:
        payload = payload or {}

        if risk_level == RiskLevel.L0_READ:
            return PolicyDecision(allowed=True)

        if risk_level == RiskLevel.L1_WRITE:
            if not self._settings.allow_write and not dry_run:
                return PolicyDecision(
                    allowed=False,
                    reason="当前运维 MCP 处于只读模式（OPS_MCP_ALLOW_WRITE=false），拒绝执行写操作",
                )
            return PolicyDecision(allowed=True)

        # L2 高危操作
        if not self._settings.allow_destructive:
            return PolicyDecision(
                allowed=False,
                reason="高危操作默认禁用，如需启用请设置环境变量 OPS_MCP_ALLOW_DESTRUCTIVE=true",
            )

        if dry_run or not confirm_token:
            token = self.issue_confirm_token(action_key, payload)
            return PolicyDecision(
                allowed=False,
                requires_confirmation=True,
                confirm_token=token,
                reason="该操作属于高危变更（L2），请向用户确认影响范围后，携带此 confirm_token 且设置 dry_run=false 再次调用",
            )

        ok, err = self.consume_confirm_token(confirm_token, action_key, payload)
        if not ok:
            return PolicyDecision(allowed=False, reason=err)
        return PolicyDecision(allowed=True)
