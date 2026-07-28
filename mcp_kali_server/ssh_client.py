"""Asynchronous SSH transport to the Kali host.

Wraps :mod:`asyncssh` with:

* public-key **and** OpenSSH-certificate authentication (plus password fallback),
* strict host-key verification via a ``known_hosts`` file,
* a single pooled connection guarded by a lock, with transparent
  reconnect-and-retry on transport failures,
* a uniform :class:`CommandResult` return type with per-command timeouts.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from typing import Any, List, Optional

import asyncssh

from .config import Config

log = logging.getLogger(__name__)


@dataclass
class CommandResult:
    """Normalised result of a remote command."""

    exit_status: int
    stdout: str
    stderr: str
    timed_out: bool = False


class SSHManager:
    """Manages a single, lazily-established SSH connection to the Kali host."""

    def __init__(self, config: Config) -> None:
        self.cfg = config
        self._conn: Optional[asyncssh.SSHClientConnection] = None
        self._lock = asyncio.Lock()

    # -- connection lifecycle ------------------------------------------------ #

    def _build_client_keys(self) -> List[Any]:
        """Build the ``client_keys`` list, loading a certificate when configured."""
        ssh = self.cfg.ssh
        keys: List[Any] = []
        if not ssh.private_key:
            return keys

        if ssh.certificate:
            # Load the private key and its signed certificate together so
            # asyncssh authenticates with the certificate.
            key = asyncssh.read_private_key(ssh.private_key, passphrase=ssh.passphrase)
            cert = asyncssh.read_certificate(ssh.certificate)
            keys.append((key, cert))
        elif ssh.passphrase:
            keys.append(asyncssh.read_private_key(ssh.private_key, passphrase=ssh.passphrase))
        else:
            keys.append(ssh.private_key)
        return keys

    def _connect_kwargs(self) -> dict:
        ssh = self.cfg.ssh
        kwargs: dict = {
            "host": ssh.host,
            "port": ssh.port,
            "username": ssh.username,
        }

        client_keys = self._build_client_keys()
        if client_keys:
            kwargs["client_keys"] = client_keys
        if ssh.password:
            kwargs["password"] = ssh.password

        if not ssh.strict_host_key_checking:
            log.warning("Host-key verification DISABLED for %s (insecure)", ssh.host)
            kwargs["known_hosts"] = None
        elif ssh.known_hosts:
            kwargs["known_hosts"] = ssh.known_hosts
        # else: asyncssh uses the default ~/.ssh/known_hosts

        return kwargs

    async def _open(self) -> None:
        kwargs = self._connect_kwargs()
        log.info("Opening SSH connection to %s@%s:%s", kwargs["username"], kwargs["host"], kwargs["port"])
        self._conn = await asyncio.wait_for(
            asyncssh.connect(**kwargs), timeout=self.cfg.ssh.connect_timeout
        )

    async def _get_conn(self) -> asyncssh.SSHClientConnection:
        async with self._lock:
            if self._conn is None:
                await self._open()
            return self._conn

    async def _reset(self) -> None:
        async with self._lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                except Exception:  # noqa: BLE001 - best effort
                    pass
                self._conn = None

    async def connect(self) -> None:
        """Eagerly establish the connection (used at server startup)."""
        await self._get_conn()

    async def close(self) -> None:
        await self._reset()

    # -- command execution --------------------------------------------------- #

    async def run(
        self,
        command: str,
        timeout: Optional[int] = None,
        stdin: Optional[str] = None,
    ) -> CommandResult:
        """Run ``command`` on the Kali host and return a :class:`CommandResult`.

        On a transport-level error the connection is reset and the command is
        retried exactly once.
        """
        timeout = timeout if timeout is not None else self.cfg.command_timeout

        try:
            return await self._run_once(command, timeout, stdin)
        except asyncio.TimeoutError:
            return CommandResult(
                exit_status=-1,
                stdout="",
                stderr=f"Command timed out after {timeout}s",
                timed_out=True,
            )
        except (asyncssh.Error, OSError, ConnectionError) as exc:
            log.warning("SSH error (%s); reconnecting and retrying once", exc)
            await self._reset()
            try:
                return await self._run_once(command, timeout, stdin)
            except asyncio.TimeoutError:
                return CommandResult(-1, "", f"Command timed out after {timeout}s", timed_out=True)

    async def _run_once(self, command: str, timeout: int, stdin: Optional[str]) -> CommandResult:
        conn = await self._get_conn()
        completed = await asyncio.wait_for(
            conn.run(command, check=False, input=stdin), timeout=timeout
        )
        exit_status = completed.exit_status if completed.exit_status is not None else -1
        return CommandResult(
            exit_status=exit_status,
            stdout=completed.stdout or "",
            stderr=completed.stderr or "",
        )

    async def probe(self) -> CommandResult:
        """Lightweight connectivity probe used by health checks/heartbeats."""
        return await self.run("echo mcp-kali-alive", timeout=30)
