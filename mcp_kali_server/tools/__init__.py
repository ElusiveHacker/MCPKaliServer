"""MCP tool registrations, grouped by pentest phase.

Each module exposes a ``register(mcp)`` function that attaches its tools to the
FastMCP server instance.
"""

from . import enumeration, exploitation, generic, recon, setup


def register_all(mcp) -> None:
    setup.register(mcp)
    generic.register(mcp)
    recon.register(mcp)
    enumeration.register(mcp)
    exploitation.register(mcp)


__all__ = ["register_all", "setup", "generic", "recon", "enumeration", "exploitation"]
