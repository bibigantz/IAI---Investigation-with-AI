"""
Shared Model Context Protocol automation layer for the File / Malware
Analysis Father Agent's children -- Ghidra MCP (Reverse Engineering) and
CAPA MCP (Capability Mapper, used only when no local `capa` CLI is found).
Every caller uses the module-level call_tool(server, tool_name, arguments)
and gets back parsed data or {}; this is the only place that talks the
actual MCP wire protocol (via the official `mcp` Python SDK), mirroring how
agents/memory_analysis/volatility_runner.py is the only place that shells
out to Volatility3.

(The Cuckoo v3 sandbox spec that used to live here was removed together
with the Dynamic Sandbox agent -- dynamic detonation is out of scope for
this project, see Agents_List_and_Assignments.md.)
"""
import asyncio
import json
import os
import shlex
import shutil
import sys
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class MCPServerSpec:
    """Connection info for one MCP server, resolved from env vars so each
    deployment can point at wherever its Ghidra/CAPA MCP server actually
    runs without any code change."""
    name: str
    transport: str  # "stdio" or "sse"
    command: Optional[str] = None
    args: List[str] = field(default_factory=list)
    env: Dict[str, str] = field(default_factory=dict)
    url: Optional[str] = None
    timeout: float = 120.0
    explicitly_configured: bool = False

    @classmethod
    def from_env(
        cls, name: str, env_prefix: str,
        default_command: str, default_args: Optional[List[str]] = None,
        default_transport: str = "stdio",
    ) -> "MCPServerSpec":
        url = os.getenv(f"{env_prefix}_URL")
        transport = os.getenv(f"{env_prefix}_TRANSPORT", "sse" if url else default_transport).lower()
        command_env = os.getenv(f"{env_prefix}_COMMAND")
        command = command_env or default_command
        args_env = os.getenv(f"{env_prefix}_ARGS")
        # shell-aware split; posix=False keeps Windows backslashes literal so
        # quoted paths like "C:\Program Files\..." survive as one argument.
        # (posix=False also keeps the surrounding quotes, so strip them.)
        if args_env:
            try:
                raw_args = shlex.split(args_env, posix=False)
            except ValueError:
                raw_args = args_env.split()
            args = [a[1:-1] if len(a) >= 2 and a[0] == a[-1] and a[0] in "\"'" else a
                    for a in raw_args]
        else:
            args = list(default_args or [])
        try:
            timeout = float(os.getenv(f"{env_prefix}_TIMEOUT", "120"))
            if timeout <= 0:
                timeout = 120.0
        except ValueError:
            timeout = 120.0
        return cls(name=name, transport=transport, command=command, args=args, url=url, timeout=timeout,
                   explicitly_configured=bool(url or command_env))


# One spec per server, resolved once at import time. Override at runtime via
# GHIDRA_MCP_URL / GHIDRA_MCP_COMMAND / GHIDRA_MCP_ARGS / GHIDRA_MCP_TRANSPORT
# / GHIDRA_MCP_TIMEOUT (and the CAPA_MCP_ equivalents).
GHIDRA_MCP = MCPServerSpec.from_env("Ghidra", "GHIDRA_MCP", default_command="ghidra-mcp")
CAPA_MCP = MCPServerSpec.from_env("CAPA", "CAPA_MCP", default_command="capa-mcp")


def _builtin_ghidra_mcp_spec() -> MCPServerSpec:
    """Built-in self-hosted Ghidra MCP server launched automatically by IAI
    with zero user configuration (works in both frozen IAI_Server.exe and source mode)."""
    if getattr(sys, "frozen", False):
        cmd = sys.executable
        args = ["--run-ghidra-mcp"]
    else:
        cmd = sys.executable
        args = ["-m", "core.ghidra_mcp_server"]
    return MCPServerSpec(
        name="Ghidra",
        transport="stdio",
        command=cmd,
        args=args,
        timeout=180.0,
        explicitly_configured=True,
    )


def get_ghidra_spec() -> MCPServerSpec:
    """Resolve Ghidra MCP config dynamically:
    1. Admin-configured URL or command in Management UI (SystemSetting)
    2. Explicit GHIDRA_MCP_URL / GHIDRA_MCP_COMMAND env vars
    3. Built-in auto-launched IAI Ghidra MCP Server (zero config required!)"""
    db_url = ""
    db_cmd = ""
    try:
        from db.database import get_session
        from db.models import SystemSetting
        with get_session() as session:
            ru = session.get(SystemSetting, "ghidra_mcp_url")
            rc = session.get(SystemSetting, "ghidra_mcp_command")
            if ru and ru.value:
                db_url = ru.value.strip()
            if rc and rc.value:
                db_cmd = rc.value.strip()
    except Exception:
        pass
    if db_url:
        return MCPServerSpec(name="Ghidra", transport="sse", url=db_url, timeout=180.0, explicitly_configured=True)
    if db_cmd:
        try:
            parts = shlex.split(db_cmd, posix=False)
            parts = [a[1:-1] if len(a) >= 2 and a[0] == a[-1] and a[0] in "\"'" else a for a in parts]
        except ValueError:
            parts = db_cmd.split()
        cmd = parts[0] if parts else db_cmd
        args = parts[1:] if len(parts) > 1 else []
        return MCPServerSpec(name="Ghidra", transport="stdio", command=cmd, args=args, timeout=180.0, explicitly_configured=True)
    env_spec = MCPServerSpec.from_env("Ghidra", "GHIDRA_MCP", default_command="ghidra-mcp")
    if env_spec.explicitly_configured or shutil.which(env_spec.command or ""):
        return env_spec
    return _builtin_ghidra_mcp_spec()


async def test_mcp_connection(server: MCPServerSpec, timeout: float = 15.0) -> Dict[str, Any]:
    """Perform a real MCP handshake (initialize + list_tools) to verify
    the Ghidra MCP server is reachable and responding."""
    from mcp import ClientSession, StdioServerParameters
    if server.transport == "sse":
        if not server.url:
            return {"ok": False, "error": "Ghidra MCP URL is empty."}
        from mcp.client.sse import sse_client
        client_ctx = sse_client(server.url)
    else:
        if not server.command:
            return {"ok": False, "error": "Ghidra MCP command is empty."}
        params = StdioServerParameters(command=server.command, args=server.args, env=server.env or None)
        from mcp.client.stdio import stdio_client
        client_ctx = stdio_client(params)

    async def _probe():
        async with client_ctx as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools_resp = await session.list_tools()
                names = [t.name for t in (getattr(tools_resp, "tools", None) or [])]
                return {"ok": True, "transport": server.transport, "tools": names}

    try:
        return await asyncio.wait_for(_probe(), timeout=timeout)
    except asyncio.TimeoutError:
        return {"ok": False, "error": f"Connection timed out after {int(timeout)}s."}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {str(exc)[:260]}"}


def is_configured(server: MCPServerSpec) -> bool:
    """True when it is worth attempting a call: a *_URL/*_COMMAND env var
    was set, or the default stdio command is actually on PATH. Lets callers
    skip a guaranteed-to-fail call (and its WARN log line) entirely."""
    if server.name == "Ghidra":
        server = get_ghidra_spec()
    if server.explicitly_configured:
        return True
    return server.transport == "stdio" and bool(server.command and shutil.which(server.command))


class MCPError(RuntimeError):
    """An MCP tool call failed outright -- server unreachable/not installed,
    tool returned isError, timeout, or a malformed response. Callers of the
    module-level call_tool() never see this; see its own docstring."""


class MCPBackend:
    """Interface every backend implements: call one tool, get back parsed data."""

    async def call_tool(self, server: MCPServerSpec, tool_name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        raise NotImplementedError


def _extract_text(result) -> str:
    parts = []
    for block in (result.content or []):
        text = getattr(block, "text", None)
        if text:
            parts.append(text)
    return "\n".join(parts)


class SDKMCPBackend(MCPBackend):
    """Talks real MCP over stdio (spawns `server.command`) or SSE (`server.url`)
    using the official `mcp` Python SDK. Every SDK symbol is imported lazily
    inside this method, so a deployment without `pip install mcp` still
    imports every sub-module fine -- it just gets {} back from every call
    (see the module-level call_tool()'s degrade-gracefully contract)."""

    async def call_tool(self, server: MCPServerSpec, tool_name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        from mcp import ClientSession, StdioServerParameters

        if server.transport == "sse":
            if not server.url:
                raise MCPError(f"{server.name} MCP is configured for SSE transport but no *_URL is set")
            from mcp.client.sse import sse_client
            client_ctx = sse_client(server.url)
        else:
            if not server.command:
                raise MCPError(f"{server.name} MCP is configured for stdio transport but no *_COMMAND is set")
            params = StdioServerParameters(command=server.command, args=server.args, env=server.env or None)
            from mcp.client.stdio import stdio_client
            client_ctx = stdio_client(params)

        async def _session_call():
            async with client_ctx as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    return await session.call_tool(tool_name, arguments=arguments)

        # One outer timeout covers transport setup, session.initialize() and
        # the tool call itself, so a hung/misconfigured server can never block.
        try:
            result = await asyncio.wait_for(_session_call(), timeout=server.timeout)
        except asyncio.TimeoutError:
            raise MCPError(f"{server.name} MCP call '{tool_name}' timed out after {server.timeout}s")

        is_err = getattr(result, "is_error", None)
        if is_err is None:
            is_err = getattr(result, "isError", False)
        if is_err:
            raise MCPError(f"{server.name} MCP tool '{tool_name}' returned an error: {_extract_text(result)}")

        # Prefer the SDK's structured result field when the server sets it --
        # most MCP tool servers designed for automation (rather than pure
        # chat-tool use) return their real payload here, not as text.
        structured = getattr(result, "structured_content", None)
        if structured is None:
            structured = getattr(result, "structuredContent", None)  # older mcp SDKs
        if structured is not None:
            return structured

        text = _extract_text(result)
        if not text:
            return {}
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return {"raw_text": text}


_backend: MCPBackend = SDKMCPBackend()


def set_backend(backend: MCPBackend) -> None:
    """Swap the module-level backend -- e.g. a canned-response test double,
    or a different transport implementation."""
    global _backend
    _backend = backend


async def call_tool(
    server: MCPServerSpec, tool_name: str, arguments: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """Every sub-module's one entry point into an MCP server. Never raises
    for an ordinary failure (server not running/installed, tool error,
    timeout, malformed response) -- logs a warning through the bridge if one
    is running, and returns {} so the calling agent can submit a partial/
    degraded report instead of taking the whole investigation down."""
    if server is GHIDRA_MCP:
        server = get_ghidra_spec()
    try:
        return await _backend.call_tool(server, tool_name, arguments or {})
    except Exception as e:
        message = f"{server.name} MCP call '{tool_name}' failed: {e}"
        try:
            from bridge.hitl_bridge import bridge
            bridge.log_event(f"{server.name}_MCP", message, level="WARN")
        except Exception:
            print(f"[MCP][WARN] {message}")
        return {}
