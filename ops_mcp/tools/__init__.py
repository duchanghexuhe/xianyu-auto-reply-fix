"""运维 MCP 工具注册入口."""

from mcp.server.fastmcp import FastMCP

from ops_mcp.context import OpsContext
from .account_tools import register_account_tools
from .config_tools import register_config_tools
from .health_tools import register_health_tools
from .maint_tools import register_maint_tools


def register_all_tools(mcp: FastMCP, ctx: OpsContext) -> None:
    register_health_tools(mcp, ctx)
    register_config_tools(mcp, ctx)
    register_account_tools(mcp, ctx)
    register_maint_tools(mcp, ctx)
