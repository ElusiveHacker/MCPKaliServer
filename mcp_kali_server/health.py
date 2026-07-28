"""Health tracking and the periodic heartbeat loop.

The heartbeat runs a trivial command over SSH on a fixed interval (2 minutes by
default) so that connection loss is detected proactively rather than only when a
tool is invoked. The most recent result is exposed through the ``health_check``
and ``server_status`` MCP tools.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Optional

from .ssh_client import SSHManager

log = logging.getLogger(__name__)


class HealthState:
    """Mutable snapshot of server + connection health."""

    def __init__(self) -> None:
        self.started_at: float = time.time()
        self.ssh_connected: bool = False
        self.heartbeat_count: int = 0
        self.last_heartbeat_at: Optional[float] = None
        self.last_heartbeat_ok: Optional[bool] = None
        self.last_error: Optional[str] = None

    def record(self, ok: bool, error: Optional[str] = None) -> None:
        self.heartbeat_count += 1
        self.last_heartbeat_at = time.time()
        self.last_heartbeat_ok = ok
        self.ssh_connected = ok
        self.last_error = None if ok else error

    def uptime_seconds(self) -> float:
        return time.time() - self.started_at

    def to_dict(self) -> dict:
        last_hb = None
        if self.last_heartbeat_at is not None:
            last_hb = {
                "at_epoch": round(self.last_heartbeat_at, 3),
                "seconds_ago": round(time.time() - self.last_heartbeat_at, 1),
                "ok": self.last_heartbeat_ok,
            }
        return {
            "uptime_seconds": round(self.uptime_seconds(), 1),
            "ssh_connected": self.ssh_connected,
            "heartbeat_count": self.heartbeat_count,
            "last_heartbeat": last_hb,
            "last_error": self.last_error,
        }


async def heartbeat_loop(ssh: SSHManager, state: HealthState, interval: int) -> None:
    """Continuously probe the SSH connection every ``interval`` seconds."""
    log.info("Heartbeat loop started (interval=%ss)", interval)
    while True:
        try:
            result = await ssh.probe()
            ok = result.exit_status == 0 and "mcp-kali-alive" in result.stdout
            state.record(ok, error=None if ok else (result.stderr or "probe failed"))
            if not ok:
                log.warning("Heartbeat unhealthy: %s", result.stderr)
        except asyncio.CancelledError:
            log.info("Heartbeat loop cancelled")
            raise
        except Exception as exc:  # noqa: BLE001 - heartbeat must never die
            state.record(False, error=str(exc))
            log.warning("Heartbeat error: %s", exc)
        await asyncio.sleep(interval)
