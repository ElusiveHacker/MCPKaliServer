"""Configuration loading and validation for the MCP Kali Server.

Configuration is layered:  defaults  <  YAML file  <  environment variables.
Secrets should be supplied via environment variables (see ``.env.example``).
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import List, Optional

import yaml
from pydantic import BaseModel, Field, field_validator


def _expand(path: Optional[str]) -> Optional[str]:
    """Expand ``~`` and environment variables in a filesystem path."""
    if not path:
        return path
    return os.path.expandvars(os.path.expanduser(path))


class SSHConfig(BaseModel):
    """SSH connection parameters for the Kali host."""

    host: str
    port: int = 22
    username: str

    private_key: Optional[str] = None
    certificate: Optional[str] = None
    passphrase: Optional[str] = None
    password: Optional[str] = None

    known_hosts: Optional[str] = None
    strict_host_key_checking: bool = True
    connect_timeout: int = 30

    @field_validator("private_key", "certificate", "known_hosts")
    @classmethod
    def _expand_paths(cls, value: Optional[str]) -> Optional[str]:
        return _expand(value)


class HTTPConfig(BaseModel):
    """Options for the streamable-http transport (TLS / mTLS)."""

    host: str = "127.0.0.1"
    port: int = 8000

    tls_cert: Optional[str] = None
    tls_key: Optional[str] = None
    tls_client_ca: Optional[str] = None  # presence => require client certs (mTLS)

    @field_validator("tls_cert", "tls_key", "tls_client_ca")
    @classmethod
    def _expand_paths(cls, value: Optional[str]) -> Optional[str]:
        return _expand(value)

    @property
    def tls_enabled(self) -> bool:
        return bool(self.tls_cert and self.tls_key)

    @property
    def mtls_enabled(self) -> bool:
        return bool(self.tls_enabled and self.tls_client_ca)


class Config(BaseModel):
    """Top-level server configuration."""

    server_name: str = "mcp-kali-server"
    transport: str = "stdio"  # stdio | streamable-http
    heartbeat_interval: int = 120
    command_timeout: int = 300
    max_output_bytes: int = 100_000
    allow_exploitation: bool = True
    scope: List[str] = Field(default_factory=list)

    ssh: SSHConfig
    http: HTTPConfig = Field(default_factory=HTTPConfig)

    @field_validator("transport")
    @classmethod
    def _valid_transport(cls, value: str) -> str:
        allowed = {"stdio", "streamable-http"}
        if value not in allowed:
            raise ValueError(f"transport must be one of {sorted(allowed)}")
        return value


# --------------------------------------------------------------------------- #
# Loading
# --------------------------------------------------------------------------- #

_ENV_STR = {
    "server_name": "MCP_KALI_SERVER_NAME",
    "transport": "MCP_KALI_TRANSPORT",
}
_ENV_INT = {
    "heartbeat_interval": "MCP_KALI_HEARTBEAT_INTERVAL",
    "command_timeout": "MCP_KALI_COMMAND_TIMEOUT",
    "max_output_bytes": "MCP_KALI_MAX_OUTPUT_BYTES",
}
_ENV_SSH_STR = {
    "host": "MCP_KALI_SSH_HOST",
    "username": "MCP_KALI_SSH_USER",
    "private_key": "MCP_KALI_SSH_KEY",
    "certificate": "MCP_KALI_SSH_CERT",
    "passphrase": "MCP_KALI_SSH_PASSPHRASE",
    "password": "MCP_KALI_SSH_PASSWORD",
    "known_hosts": "MCP_KALI_SSH_KNOWN_HOSTS",
}
_ENV_HTTP_STR = {
    "host": "MCP_KALI_HTTP_HOST",
    "tls_cert": "MCP_KALI_TLS_CERT",
    "tls_key": "MCP_KALI_TLS_KEY",
    "tls_client_ca": "MCP_KALI_TLS_CLIENT_CA",
}


def _as_bool(value: str) -> bool:
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _apply_env(data: dict) -> dict:
    """Overlay environment variables onto a raw config dict (in place)."""
    ssh = data.setdefault("ssh", {})
    http = data.setdefault("http", {})

    for key, env in _ENV_STR.items():
        if os.environ.get(env):
            data[key] = os.environ[env]
    for key, env in _ENV_INT.items():
        if os.environ.get(env):
            data[key] = int(os.environ[env])

    if os.environ.get("MCP_KALI_ALLOW_EXPLOITATION"):
        data["allow_exploitation"] = _as_bool(os.environ["MCP_KALI_ALLOW_EXPLOITATION"])
    if os.environ.get("MCP_KALI_SCOPE"):
        data["scope"] = [s.strip() for s in os.environ["MCP_KALI_SCOPE"].split(",") if s.strip()]

    for key, env in _ENV_SSH_STR.items():
        if os.environ.get(env):
            ssh[key] = os.environ[env]
    if os.environ.get("MCP_KALI_SSH_PORT"):
        ssh["port"] = int(os.environ["MCP_KALI_SSH_PORT"])
    if os.environ.get("MCP_KALI_SSH_STRICT"):
        ssh["strict_host_key_checking"] = _as_bool(os.environ["MCP_KALI_SSH_STRICT"])

    for key, env in _ENV_HTTP_STR.items():
        if os.environ.get(env):
            http[key] = os.environ[env]
    if os.environ.get("MCP_KALI_HTTP_PORT"):
        http["port"] = int(os.environ["MCP_KALI_HTTP_PORT"])

    return data


def load_config(path: Optional[str] = None) -> Config:
    """Load configuration from ``path`` (or ``$MCP_KALI_CONFIG``) plus env overrides.

    A YAML file is optional: if none is found the configuration is built purely
    from environment variables, which must at minimum supply the SSH host and
    username.
    """
    path = path or os.environ.get("MCP_KALI_CONFIG")

    data: dict = {}
    if path:
        cfg_path = Path(_expand(path))
        if not cfg_path.is_file():
            raise FileNotFoundError(f"Config file not found: {cfg_path}")
        with cfg_path.open("r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}

    data = _apply_env(data)

    if "ssh" not in data or not data["ssh"].get("host"):
        raise ValueError(
            "SSH host is required. Provide it in the YAML config (ssh.host) or via "
            "the MCP_KALI_SSH_HOST environment variable."
        )

    return Config(**data)
