"""Generic command-execution tools.

These are the escape hatch for anything the phase-specific tools do not cover.
They run operator-supplied commands verbatim on the Kali host, so they are NOT
scope-enforced. Prefer the phase-specific tools where they exist.
"""

from __future__ import annotations

from typing import Optional

from ._common import run_remote, run_script


def register(mcp) -> None:
    @mcp.tool()
    async def execute_command(command: str, timeout: int = 300, workdir: Optional[str] = None) -> dict:
        """Run an arbitrary shell command on the Kali host over SSH.

        The single generic executor. Use it for any tool or one-liner not covered
        by a dedicated phase tool. Returns exit status, stdout and stderr.

        Args:
            command: The shell command to execute (run verbatim under the login shell).
            timeout: Per-command timeout in seconds.
            workdir: Optional working directory to ``cd`` into before running.
        """
        full = command if not workdir else f"cd {workdir!r} && {command}"
        return await run_remote(full, timeout=timeout, enforce_scope=False)

    @mcp.tool()
    async def execute_script(script: str, interpreter: str = "bash", timeout: int = 600) -> dict:
        """Run a multi-line script on the Kali host.

        The script is transferred safely (base64) and piped to the interpreter,
        so quoting and special characters are handled for you.

        Args:
            script: Full script body (e.g. a multi-line bash or python program).
            interpreter: Interpreter to pipe the script into (bash, sh, python3, ...).
            timeout: Timeout in seconds.
        """
        return await run_script(script, interpreter=interpreter, timeout=timeout)
