"""闲鱼管理系统 FastAPI 后端异步客户端（自动 JWT 鉴权与续期）."""

from __future__ import annotations

from typing import Any

import httpx

from ops_mcp.settings import OpsMcpSettings


class BackendApiError(RuntimeError):
    """后端 API 调用失败异常."""

    def __init__(self, message: str, status_code: int | None = None, detail: Any = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.detail = detail


class BackendClient:
    """封装对 reply_server.py 管理员接口的调用."""

    def __init__(
        self,
        settings: OpsMcpSettings,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._settings = settings
        self._transport = transport
        self._token: str | None = settings.admin_token or None

    def _build_client(self) -> httpx.AsyncClient:
        kwargs: dict[str, Any] = {
            "base_url": self._settings.base_url,
            "timeout": self._settings.request_timeout,
        }
        if self._transport is not None:
            kwargs["transport"] = self._transport
        return httpx.AsyncClient(**kwargs)

    async def _authenticate(self, client: httpx.AsyncClient) -> str:
        if self._settings.admin_token:
            self._token = self._settings.admin_token
            return self._token

        if not self._settings.admin_password:
            raise BackendApiError(
                "未配置 OPS_MCP_ADMIN_TOKEN 或 OPS_MCP_ADMIN_PASSWORD，无法登录后端管理接口",
                status_code=401,
            )

        resp = await client.post(
            "/login",
            json={
                "username": self._settings.admin_username,
                "password": self._settings.admin_password,
            },
        )
        if resp.status_code >= 400:
            raise BackendApiError(
                f"后端管理员登录失败 (HTTP {resp.status_code})",
                status_code=resp.status_code,
                detail=resp.text[:500],
            )
        payload = resp.json()
        if not payload.get("success") or not payload.get("token"):
            raise BackendApiError(
                f"后端管理员登录被拒绝: {payload.get('message', '未知原因')}",
                status_code=401,
                detail=payload,
            )
        self._token = str(payload["token"])
        return self._token

    async def request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        auth_required: bool = True,
    ) -> Any:
        try:
            async with self._build_client() as client:
                headers: dict[str, str] = {}
                if auth_required:
                    token = self._token or await self._authenticate(client)
                    headers["Authorization"] = f"Bearer {token}"

                resp = await client.request(
                    method,
                    path,
                    params=params,
                    json=json_body,
                    headers=headers,
                )

                # Token 失效时自动重新登录并重试一次（仅限使用账号密码登录时）
                if resp.status_code == 401 and auth_required and not self._settings.admin_token:
                    self._token = None
                    token = await self._authenticate(client)
                    headers["Authorization"] = f"Bearer {token}"
                    resp = await client.request(
                        method,
                        path,
                        params=params,
                        json=json_body,
                        headers=headers,
                    )

                if resp.status_code >= 400:
                    detail: Any
                    try:
                        detail = resp.json()
                    except Exception:
                        detail = resp.text[:500]
                    raise BackendApiError(
                        f"调用 {method} {path} 失败 (HTTP {resp.status_code})",
                        status_code=resp.status_code,
                        detail=detail,
                    )

                content_type = resp.headers.get("content-type", "")
                if "application/json" in content_type:
                    return resp.json()
                return resp.text
        except BackendApiError:
            raise
        except httpx.HTTPError as exc:
            raise BackendApiError(
                f"无法连接后端服务 {self._settings.base_url}: {exc}",
                status_code=None,
            ) from exc

    async def get(
        self,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        auth_required: bool = True,
    ) -> Any:
        return await self.request("GET", path, params=params, auth_required=auth_required)

    async def post(
        self,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        auth_required: bool = True,
    ) -> Any:
        return await self.request("POST", path, params=params, json_body=json_body, auth_required=auth_required)

    async def put(
        self,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        auth_required: bool = True,
    ) -> Any:
        return await self.request("PUT", path, params=params, json_body=json_body, auth_required=auth_required)
