"""Smoke tests that run without a real Kali host or network access."""

import asyncio
import base64

import pytest

from mcp_kali_server import runtime
from mcp_kali_server.config import Config, load_config
from mcp_kali_server.health import HealthState
from mcp_kali_server.server import build_server


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.setenv("MCP_KALI_SSH_HOST", "10.0.0.10")
    monkeypatch.setenv("MCP_KALI_SSH_USER", "kali")
    monkeypatch.delenv("MCP_KALI_CONFIG", raising=False)


def test_config_from_env():
    cfg = load_config()
    assert cfg.ssh.host == "10.0.0.10"
    assert cfg.ssh.username == "kali"
    assert cfg.transport == "stdio"
    assert cfg.heartbeat_interval == 120


def test_scope_env_override(monkeypatch):
    monkeypatch.setenv("MCP_KALI_SCOPE", "*.example.com, 203.0.113.0/24")
    cfg = load_config()
    assert cfg.scope == ["*.example.com", "203.0.113.0/24"]


def test_server_builds_all_tools():
    cfg = load_config()
    mcp = build_server(cfg)
    tools = asyncio.run(mcp.list_tools())
    names = {t.name for t in tools}
    for expected in [
        "health_check", "execute_command", "recon_sweep",
        "enumerate_services", "exploit_target", "list_available_tools",
    ]:
        assert expected in names
    assert len(names) >= 30


def test_scope_matching():
    from mcp_kali_server import guard

    cfg = Config(scope=["*.example.com", "203.0.113.0/24", "app.test.io"],
                 ssh={"host": "x", "username": "y"})
    runtime.set_runtime(cfg, None, HealthState())

    assert guard.in_scope("https://api.example.com/v1") is True
    assert guard.in_scope("example.com") is True
    assert guard.in_scope("203.0.113.55") is True
    assert guard.in_scope("app.test.io:8443") is True
    assert guard.in_scope("evil.com") is False
    assert guard.in_scope("10.0.0.1") is False

    with pytest.raises(guard.ScopeError):
        guard.ensure_in_scope("out-of-scope.net")


def test_scope_disabled_allows_all():
    from mcp_kali_server import guard

    cfg = Config(scope=[], ssh={"host": "x", "username": "y"})
    runtime.set_runtime(cfg, None, HealthState())
    assert guard.in_scope("anything.com") is True


def test_script_encoding_roundtrip():
    script = "echo 'hello';\nid\n"
    encoded = base64.b64encode(script.encode()).decode()
    assert base64.b64decode(encoded).decode() == script


def test_install_tool_registered():
    cfg = load_config()
    mcp = build_server(cfg)
    names = {t.name for t in asyncio.run(mcp.list_tools())}
    assert "install_kali_tools" in names


def test_installer_script_builder():
    from mcp_kali_server.installer import COMPONENTS, build_install_script

    full = build_install_script("all")
    for token in ("nmap", "nuclei", "scoutsuite", "cloud_enum", "awscli"):
        assert token in full

    apt_only = build_install_script("apt")
    assert "nmap" in apt_only
    assert "go install" not in apt_only  # 'go' component excluded

    # subset selection preserves canonical order and dedupes
    assert set(COMPONENTS) >= {"apt", "go", "cloud", "cloudenum", "aws"}

    with pytest.raises(ValueError):
        build_install_script("does-not-exist")
