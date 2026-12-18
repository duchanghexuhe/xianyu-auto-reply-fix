"""xianyu-ops-mcp 服务端入口（基于 FastMCP，支持 stdio / streamable-http）."""

from __future__ import annotations

import argparse
from typing import Literal

from mcp.server.fastmcp import FastMCP

from ops_mcp.context import OpsContext
from ops_mcp.prompts import register_prompts
from ops_mcp.resources import register_resources
from ops_mcp.settings import OpsMcpSettings
from ops_mcp.tools import register_all_tools

SERVER_INSTRUCTIONS = (
    "你是闲鱼管理系统（xianyu-auto-reply-fix）的专属运维 MCP。"
    "优先使用 L0 只读工具诊断现状；修改配置前先 dry_run=true 预览 diff；"
    "执行 L2 高危操作前必须先向用户说明影响范围并凭 confirm_token 二次确认。"
)


def create_server(
    settings: OpsMcpSettings | None = None,
    *,
    ctx: OpsContext | None = None,
    host: str = "127.0.0.1",
    port: int = 8765,
) -> tuple[FastMCP, OpsContext]:
    """创建并装配完整的 xianyu-ops-mcp FastMCP 实例（便于测试与嵌入）."""
    runtime_ctx = ctx or OpsContext.create(settings=settings)
    mcp = FastMCP(
        name="xianyu-ops-mcp",
        instructions=SERVER_INSTRUCTIONS,
        host=host,
        port=port,
    )
    register_all_tools(mcp, runtime_ctx)
    register_resources(mcp, runtime_ctx)
    register_prompts(mcp)
    return mcp, runtime_ctx


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="闲鱼管理系统专属运维 MCP 服务")
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http", "sse"],
        default="stdio",
        help="MCP 传输协议（默认 stdio）",
    )
    parser.add_argument("--host", default="127.0.0.1", help="HTTP 模式监听地址（默认 127.0.0.1）")
    parser.add_argument("--port", type=int, default=8765, help="HTTP 模式监听端口（默认 8765）")
    args = parser.parse_args(argv)

    mcp, _ = create_server(host=args.host, port=args.port)
    transport: Literal["stdio", "sse", "streamable-http"] = args.transport
    mcp.run(transport=transport)


if __name__ == "__main__":
    main()
