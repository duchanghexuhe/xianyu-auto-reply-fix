import asyncio
import base64
import gzip
import io
import json
import time
import uuid
from typing import Any, Dict, Optional
from urllib.parse import urlencode, urlparse, parse_qsl, urlunparse

import aiohttp
from loguru import logger

FEISHU_ACCOUNTS_BASE = "https://accounts.feishu.cn"
FEISHU_REGISTRATION_PATH = "/oauth/v1/app/registration"
FEISHU_OPEN_API_BASE = "https://open.feishu.cn/open-apis"

REQUEST_TIMEOUT_SECONDS = 15
DEFAULT_INTERVAL_SECONDS = 5
DEFAULT_EXPIRES_SECONDS = 600
MAX_SESSIONS = 10
SESSION_RETENTION_SECONDS = 300

APP_SOURCE = "xianyu-auto-reply"
APP_DISPLAY_NAME = "{user}的闲鱼助手"
REQUIRED_SCOPES = [
    "im:message:send_as_bot",
    "im:message",
    "im:resource",
    "application:application:self_manage",
]


def _encode_addons(payload: Dict[str, Any]) -> str:
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    compressed = gzip.compress(raw)
    return base64.urlsafe_b64encode(compressed).decode("ascii").rstrip("=")


def _build_qr_url(verification_uri_complete: str) -> str:
    parsed = urlparse(verification_uri_complete)
    query = dict(parse_qsl(parsed.query, keep_blank_values=True))
    query.update(
        {
            "from": "sdk",
            "tp": "sdk",
            "source": APP_SOURCE,
            "name": APP_DISPLAY_NAME,
            "addons": _encode_addons({"scopes": {"tenant": list(REQUIRED_SCOPES)}}),
            "createOnly": "true",
        }
    )
    return urlunparse(parsed._replace(query=urlencode(query)))


def _render_qr_base64(qr_url: str) -> str:
    import qrcode

    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=2,
    )
    qr.add_data(qr_url)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii")


def _extract_error(data: Dict[str, Any]) -> str:
    err = str(data.get("error") or "").strip()
    desc = str(
        data.get("error_description")
        or data.get("msg")
        or data.get("message")
        or ""
    ).strip()
    parts = [p for p in (err, desc) if p]
    return "：".join(parts)


async def _post_registration(params: Dict[str, str]) -> Dict[str, Any]:
    url = f"{FEISHU_ACCOUNTS_BASE}{FEISHU_REGISTRATION_PATH}"
    timeout = aiohttp.ClientTimeout(total=REQUEST_TIMEOUT_SECONDS)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        async with session.post(
            url,
            data=params,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        ) as resp:
            text = await resp.text()
            try:
                data = json.loads(text)
                if isinstance(data, dict):
                    return data
            except json.JSONDecodeError:
                pass
            raise RuntimeError(f"飞书扫码接口返回非预期内容（HTTP {resp.status}）：{text[:120]}")


async def _send_welcome_message(app_id: str, app_secret: str, open_id: str) -> None:
    if not (app_id and app_secret and open_id):
        return
    try:
        timeout = aiohttp.ClientTimeout(total=10)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.post(
                f"{FEISHU_OPEN_API_BASE}/auth/v3/tenant_access_token/internal",
                json={"app_id": app_id, "app_secret": app_secret},
            ) as token_resp:
                token_json = await token_resp.json(content_type=None)
                if int(token_json.get("code") or 0) != 0:
                    return
                token = str(token_json.get("tenant_access_token") or "").strip()
                if not token:
                    return

            await session.post(
                f"{FEISHU_OPEN_API_BASE}/im/v1/messages?receive_id_type=open_id",
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                },
                json={
                    "receive_id": open_id,
                    "msg_type": "text",
                    "content": json.dumps(
                        {
                            "text": "✅ 闲鱼助手飞书应用机器人已绑定成功！后续需要扫码验证时，会直接在这里发送二维码图片。"
                        },
                        ensure_ascii=False,
                    ),
                },
            )
    except Exception as e:
        logger.debug(f"发送飞书机器人绑定欢迎消息失败（可忽略）: {e}")


class FeishuAppRegistrationManager:
    """飞书扫码一键创建个人应用机器人会话管理。"""

    def __init__(self) -> None:
        self._sessions: Dict[str, Dict[str, Any]] = {}
        self._lock = asyncio.Lock()

    def _prune(self, now: float) -> None:
        to_delete = []
        for sid, sess in self._sessions.items():
            status = sess["state"].get("status")
            if status != "waiting" and now - sess["finished_at"] > SESSION_RETENTION_SECONDS:
                to_delete.append(sid)
            elif status == "waiting" and now >= sess["expires_at"] + SESSION_RETENTION_SECONDS:
                to_delete.append(sid)
        for sid in to_delete:
            self._sessions.pop(sid, None)

    async def start(self) -> Dict[str, Any]:
        init_res = await _post_registration({"action": "init"})
        methods = init_res.get("supported_auth_methods")
        if not isinstance(methods, list) or "client_secret" not in methods:
            raise RuntimeError("飞书暂不支持扫码创建应用，请改用手动填写 App ID 和 App Secret")

        begin_res = await _post_registration(
            {
                "action": "begin",
                "archetype": "PersonalAgent",
                "auth_method": "client_secret",
                "request_user_info": "open_id",
            }
        )
        device_code = str(begin_res.get("device_code") or "").strip()
        verify_uri = str(begin_res.get("verification_uri_complete") or "").strip()
        if not device_code or not verify_uri:
            raise RuntimeError(f"飞书未返回扫码链接：{_extract_error(begin_res) or '缺少 device_code'}")

        interval_seconds = int(begin_res.get("interval") or DEFAULT_INTERVAL_SECONDS)
        if interval_seconds <= 0:
            interval_seconds = DEFAULT_INTERVAL_SECONDS

        expires_in = int(begin_res.get("expires_in") or begin_res.get("expire_in") or DEFAULT_EXPIRES_SECONDS)
        if expires_in <= 0:
            expires_in = DEFAULT_EXPIRES_SECONDS

        qr_url = _build_qr_url(verify_uri)
        qr_image_base64 = _render_qr_base64(qr_url)

        now = time.time()
        expires_at = now + min(expires_in, DEFAULT_EXPIRES_SECONDS)
        reg_id = uuid.uuid4().hex

        async with self._lock:
            self._prune(now)
            while len(self._sessions) >= MAX_SESSIONS:
                oldest_key = next(iter(self._sessions))
                self._sessions.pop(oldest_key, None)
            self._sessions[reg_id] = {
                "device_code": device_code,
                "interval_seconds": interval_seconds,
                "expires_at": expires_at,
                "next_poll_at": now + interval_seconds,
                "finished_at": 0.0,
                "state": {
                    "status": "waiting",
                    "expires_at": int(expires_at),
                },
            }

        logger.info(f"已生成飞书扫码创建应用机器人二维码: reg_id={reg_id}")
        return {
            "id": reg_id,
            "qr_url": qr_url,
            "qr_image_base64": qr_image_base64,
            "expires_at": int(expires_at),
            "interval_seconds": interval_seconds,
        }

    async def check(self, reg_id: str, force: bool = False) -> Dict[str, Any]:
        now = time.time()
        async with self._lock:
            self._prune(now)
            sess = self._sessions.get(reg_id)
            if not sess:
                return {"status": "expired", "message": "二维码已失效，请重新生成"}
            if sess["state"].get("status") != "waiting":
                return dict(sess["state"])
            is_expired = now >= sess["expires_at"]
            if not is_expired and not force and now < sess["next_poll_at"]:
                return dict(sess["state"])
            device_code = sess["device_code"]

        try:
            poll_res = await _post_registration({"action": "poll", "device_code": device_code})
        except Exception as e:
            logger.warning(f"轮询飞书扫码创建状态异常: {e}")
            async with self._lock:
                sess = self._sessions.get(reg_id)
                if sess:
                    sess["next_poll_at"] = time.time() + sess["interval_seconds"]
                    return dict(sess["state"])
            return {"status": "waiting"}

        user_info = poll_res.get("user_info") if isinstance(poll_res.get("user_info"), dict) else {}
        tenant_brand = str(user_info.get("tenant_brand") or "").strip().lower()
        app_id = str(poll_res.get("client_id") or "").strip()
        app_secret = str(poll_res.get("client_secret") or "").strip()
        open_id = str(user_info.get("open_id") or "").strip()
        err = str(poll_res.get("error") or "").strip()

        if tenant_brand == "lark":
            new_state = {
                "status": "unsupported_tenant",
                "message": "扫码的是 Lark 国际版账号，当前仅支持飞书国内版（feishu.cn），请换飞书账号扫码",
            }
        elif app_id and app_secret:
            new_state = {
                "status": "success",
                "app_id": app_id,
                "app_secret": app_secret,
                "open_id": open_id,
                "receive_id": open_id,
                "receive_id_type": "open_id",
                "message": "飞书应用机器人创建成功！已自动填入 App ID、App Secret 与接收人 Open ID。",
            }
            asyncio.create_task(_send_welcome_message(app_id, app_secret, open_id))
            logger.info(f"飞书扫码创建应用机器人成功: app_id={app_id}, open_id={open_id[:8]}...")
        elif not err or err == "authorization_pending":
            if is_expired:
                new_state = {"status": "expired", "message": "二维码已过期，请重新生成"}
            else:
                async with self._lock:
                    sess = self._sessions.get(reg_id)
                    if sess:
                        sess["next_poll_at"] = time.time() + sess["interval_seconds"]
                        return dict(sess["state"])
                return {"status": "waiting"}
        elif err == "slow_down":
            async with self._lock:
                sess = self._sessions.get(reg_id)
                if sess:
                    sess["interval_seconds"] += 5
                    sess["next_poll_at"] = time.time() + sess["interval_seconds"]
                    return dict(sess["state"])
            return {"status": "waiting"}
        elif err == "access_denied":
            new_state = {"status": "denied", "message": "你在飞书里取消了创建，可以重新生成二维码再扫"}
        elif err == "expired_token":
            new_state = {"status": "expired", "message": "二维码已过期，请重新生成"}
        else:
            new_state = {
                "status": "error",
                "message": f"飞书返回错误：{_extract_error(poll_res) or '未知错误'}，请重新生成二维码再试",
            }

        async with self._lock:
            sess = self._sessions.get(reg_id)
            if sess:
                sess["state"] = new_state
                sess["finished_at"] = time.time()
        return dict(new_state)

    async def cancel(self, reg_id: str) -> Dict[str, Any]:
        async with self._lock:
            sess = self._sessions.pop(reg_id, None)
        if not sess:
            return {"status": "cancelled", "message": "已取消扫码创建"}
        return {"status": "cancelled", "message": "已取消扫码创建"}


feishu_app_registration_manager = FeishuAppRegistrationManager()
