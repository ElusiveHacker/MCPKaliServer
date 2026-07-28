"""Setup/provisioning tools: install the pentest tooling on the Kali host."""

from __future__ import annotations

import base64
from typing import Optional

from ..installer import COMPONENTS, build_install_script
from ._common import q, run_remote


def register(mcp) -> None:
    @mcp.tool()
    async def install_kali_tools(
        components: str = "all",
        use_sudo: bool = True,
        sudo_password: Optional[str] = None,
        update_templates: bool = True,
        timeout: int = 3600,
    ) -> dict:
        """Install or refresh the required pentest tooling ON the Kali host over SSH.

        Generates the installer and runs it remotely (apt packages, Go-based
        ProjectDiscovery tools, cloud tooling like ScoutSuite/Pacu, cloud_enum and
        awscli). This is long-running; raise ``timeout`` for a full install.

        After it finishes, call ``list_available_tools`` to confirm what is present.

        Args:
            components: "all" (default) or a comma-separated subset of
                {apt, go, cloud, cloudenum, aws}.
            use_sudo: Run the installer with sudo (needed unless the SSH user is root).
            sudo_password: Password for sudo if the host requires one. If omitted,
                passwordless sudo (`sudo -n`) is used and fails fast if a password
                is required. Prefer configuring passwordless sudo for the install user.
            update_templates: Also refresh nuclei templates.
            timeout: Overall timeout in seconds (default 3600 = 1 hour).
        """
        try:
            script = build_install_script(components, update_templates=update_templates)
        except ValueError as exc:
            return {"success": False, "error": str(exc), "valid_components": ["all", *COMPONENTS]}

        encoded = base64.b64encode(script.encode("utf-8")).decode("ascii")

        if use_sudo:
            sudo_prefix = "sudo -S" if sudo_password else "sudo -n"
        else:
            sudo_prefix = ""

        # Write the script to a temp file (via base64, no sudo needed), then run it.
        # stdin is reserved for the sudo password, so the script arrives via `printf`.
        command = (
            'TMP="$(mktemp /tmp/mcp_install.XXXXXX.sh)" && '
            f"printf %s {q(encoded)} | base64 -d > \"$TMP\" && "
            f'{sudo_prefix} bash "$TMP"; rc=$?; rm -f "$TMP"; exit $rc'
        )
        stdin = (sudo_password + "\n") if sudo_password else None

        result = await run_remote(command, timeout=timeout, enforce_scope=False, stdin=stdin)
        result["components_installed"] = (
            list(COMPONENTS) if components.strip().lower() in ("", "all") else components
        )
        result["hint"] = "Run list_available_tools to verify which binaries are now present."
        return result
