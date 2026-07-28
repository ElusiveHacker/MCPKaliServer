"""FastMCP server assembly: lifespan, health tools and tool registration."""

from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from typing import AsyncIterator

from mcp.server.fastmcp import FastMCP

from . import runtime
from .config import Config
from .health import HealthState, heartbeat_loop
from .ssh_client import SSHManager
from .tools import register_all
from .tools._common import q, run_remote

log = logging.getLogger(__name__)

# Binaries the health check reports on (dedicated tools that back the MCP tools).
EXPECTED_TOOLS = [
    "nmap", "dig", "dnsrecon", "subfinder", "whois", "httpx", "katana", "gau",
    "theHarvester", "cloud_enum", "sslscan", "whatweb", "nikto", "feroxbuster",
    "ffuf", "arjun", "nuclei", "enum4linux-ng", "wpscan", "scout", "testssl.sh",
    "sqlmap", "hydra", "commix", "msfconsole", "pacu", "aws",
]


def _build_lifespan(cfg: Config, ssh: SSHManager, health: HealthState):
    @asynccontextmanager
    async def lifespan(_server: FastMCP) -> AsyncIterator[dict]:
        # Establish the SSH connection up front so failures surface early.
        try:
            await ssh.connect()
            health.ssh_connected = True
            log.info("SSH connection established at startup")
        except Exception as exc:  # noqa: BLE001 - report, keep serving
            health.ssh_connected = False
            health.last_error = str(exc)
            log.error("Initial SSH connection failed: %s", exc)

        hb_task = asyncio.create_task(heartbeat_loop(ssh, health, cfg.heartbeat_interval))
        try:
            yield {}
        finally:
            hb_task.cancel()
            try:
                await hb_task
            except asyncio.CancelledError:
                pass
            await ssh.close()
            log.info("Server shut down; SSH connection closed")

    return lifespan


def build_server(cfg: Config) -> FastMCP:
    """Construct the FastMCP server with all tools and the heartbeat lifespan."""
    ssh = SSHManager(cfg)
    health = HealthState()
    runtime.set_runtime(cfg, ssh, health)

    mcp = FastMCP(
        cfg.server_name,
        host=cfg.http.host,
        port=cfg.http.port,
        lifespan=_build_lifespan(cfg, ssh, health),
    )

    _register_health_tools(mcp, cfg, health)
    register_all(mcp)
    return mcp


def _register_health_tools(mcp: FastMCP, cfg: Config, health: HealthState) -> None:
    @mcp.tool()
    async def health_check() -> dict:
        """Check server and Kali-host health.

        Actively probes the SSH connection and returns uptime, heartbeat state,
        remote identity (whoami/uname), scope and exploitation settings.
        """
        probe = await run_remote("whoami; hostname; uname -a; uptime", timeout=30, enforce_scope=False)
        remote_ok = probe["exit_status"] == 0
        health.record(remote_ok, error=None if remote_ok else probe["stderr"])
        return {
            "status": "ok" if remote_ok else "degraded",
            "server": health.to_dict(),
            "remote": {
                "reachable": remote_ok,
                "info": probe["stdout"].strip(),
                "error": None if remote_ok else probe["stderr"].strip(),
            },
            "config": {
                "ssh_host": cfg.ssh.host,
                "ssh_user": cfg.ssh.username,
                "transport": cfg.transport,
                "heartbeat_interval": cfg.heartbeat_interval,
                "allow_exploitation": cfg.allow_exploitation,
                "scope_enforced": bool(cfg.scope),
                "scope": cfg.scope,
            },
        }

    @mcp.tool()
    async def server_status() -> dict:
        """Return cached health/heartbeat state without contacting the Kali host."""
        return {"server": health.to_dict(), "allow_exploitation": cfg.allow_exploitation}

    @mcp.tool()
    async def list_available_tools() -> dict:
        """Report which expected pentest binaries are installed on the Kali host."""
        checks = "; ".join(f"command -v {q(t)} >/dev/null 2>&1 && echo {q(t)}" for t in EXPECTED_TOOLS)
        result = await run_remote(checks, timeout=60, enforce_scope=False)
        installed = set(result["stdout"].split())
        return {
            "installed": sorted(installed),
            "missing": sorted(t for t in EXPECTED_TOOLS if t not in installed),
        }
