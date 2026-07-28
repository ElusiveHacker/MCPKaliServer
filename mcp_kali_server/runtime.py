"""Process-wide runtime singletons shared between the server and tool modules.

The tool modules live in separate files but all need access to the same SSH
connection, configuration and health state. Rather than thread those objects
through every call, they are stored here and initialised once at startup.
"""

from __future__ import annotations

from typing import Optional

from .config import Config
from .health import HealthState
from .ssh_client import SSHManager

_config: Optional[Config] = None
_ssh: Optional[SSHManager] = None
_health: Optional[HealthState] = None


def set_runtime(config: Config, ssh: SSHManager, health: HealthState) -> None:
    global _config, _ssh, _health
    _config, _ssh, _health = config, ssh, health


def get_config() -> Config:
    if _config is None:
        raise RuntimeError("Runtime not initialised: config is unavailable")
    return _config


def get_ssh() -> SSHManager:
    if _ssh is None:
        raise RuntimeError("Runtime not initialised: SSH manager is unavailable")
    return _ssh


def get_health() -> HealthState:
    if _health is None:
        raise RuntimeError("Runtime not initialised: health state is unavailable")
    return _health
