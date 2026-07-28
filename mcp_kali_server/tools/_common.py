"""Helpers shared by all tool modules."""

from __future__ import annotations

import base64
import shlex
from typing import Optional

from ..guard import ensure_in_scope
from ..runtime import get_config, get_ssh


def q(value) -> str:
    """Shell-quote a single argument (used for untrusted values like targets)."""
    return shlex.quote(str(value))


def _truncate(text: str, limit: int) -> tuple[str, bool]:
    if len(text) > limit:
        return text[:limit], True
    return text, False


async def run_remote(
    command: str,
    timeout: Optional[int] = None,
    target: Optional[str] = None,
    enforce_scope: bool = True,
    stdin: Optional[str] = None,
) -> dict:
    """Execute ``command`` on the Kali host and return a structured result.

    If ``target`` is given and scope enforcement is enabled, the target host is
    validated against the configured engagement scope first.
    """
    cfg = get_config()
    if target and enforce_scope:
        ensure_in_scope(target)

    result = await get_ssh().run(command, timeout=timeout, stdin=stdin)

    stdout, out_trunc = _truncate(result.stdout, cfg.max_output_bytes)
    stderr, err_trunc = _truncate(result.stderr, cfg.max_output_bytes)
    return {
        "command": command,
        "exit_status": result.exit_status,
        "success": result.exit_status == 0,
        "timed_out": result.timed_out,
        "stdout": stdout,
        "stderr": stderr,
        "truncated": out_trunc or err_trunc,
    }


async def run_script(script: str, interpreter: str = "bash", timeout: Optional[int] = None) -> dict:
    """Run a multi-line script on the Kali host, safely, via base64 transport."""
    encoded = base64.b64encode(script.encode("utf-8")).decode("ascii")
    command = f"echo {encoded} | base64 -d | {interpreter}"
    return await run_remote(command, timeout=timeout, enforce_scope=False)


def require_exploitation() -> None:
    """Raise if exploitation-phase tools are disabled in configuration."""
    cfg = get_config()
    if not cfg.allow_exploitation:
        raise PermissionError(
            "Exploitation-phase tools are disabled (allow_exploitation=false). "
            "Enable them in the config to run active exploitation."
        )
