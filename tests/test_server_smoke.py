"""Proves the server still builds and registers its tools after a dependency bump (no network calls)."""

import asyncio
import os
import shutil
import subprocess
import sys
from pathlib import Path

import fastmcp
import httpx
import pytest
import uvicorn

from threatlocker_mcp import config as config_module
from threatlocker_mcp.config import ConfigError
from threatlocker_mcp.server import build_server, main


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv("THREATLOCKER_API_KEY", "test-key")
    monkeypatch.setenv("THREATLOCKER_ORG_ID", "00000000-0000-0000-0000-000000000000")
    monkeypatch.setenv("THREATLOCKER_BASE_URL", "https://api.example.test")
    monkeypatch.setattr(config_module, "_config", None)
    yield
    config_module._config = None


async def test_build_server_registers_tools(env):
    mcp = build_server()
    tools = {t.name: t for t in await mcp.list_tools()}
    assert "list_organizations" in tools
    assert len(tools) >= 13  # one module per area under tools/; each adds at least one


def test_generator_writes_nothing_when_an_endpoint_is_missing(tmp_path):
    # A copy, because the script writes next to its own location.
    script = tmp_path / "scripts" / "generate_from_spec.py"
    script.parent.mkdir()
    shutil.copy(Path(__file__).parent.parent / "scripts" / script.name, script)
    tools = tmp_path / "src" / "threatlocker_mcp" / "tools"
    tools.mkdir(parents=True)
    (tools / "computer.py").write_text("kept")
    spec = tmp_path / "spec.json"
    spec.write_text('{"paths": {}, "components": {"schemas": {}}}')

    result = subprocess.run(
        [sys.executable, str(script), str(spec)], capture_output=True, text=True
    )

    assert result.returncode == 1
    assert "missing endpoint" in result.stderr
    assert (tools / "computer.py").read_text() == "kept"
    assert not (tools.parent / "models.py").exists()


def test_missing_api_key_fails_early(monkeypatch):
    monkeypatch.delenv("THREATLOCKER_API_KEY", raising=False)
    monkeypatch.setenv("THREATLOCKER_ORG_ID", "00000000-0000-0000-0000-000000000000")
    monkeypatch.setattr(config_module, "_config", None)
    with pytest.raises(ConfigError):
        build_server()
    config_module._config = None


@pytest.mark.parametrize(
    ("folder", "env_key", "expected"),
    [
        (".", None, "file-key https://file.test"),
        ("child", None, "None None"),  # a .env in a parent folder is not picked up
        (".", "env-key", "env-key None"),  # a stray .env cannot redirect a key from the environment
    ],
)
def test_dotenv_is_read_from_the_launch_directory(tmp_path, folder, env_key, expected):
    (tmp_path / ".env").write_text(
        "THREATLOCKER_API_KEY=file-key\nTHREATLOCKER_BASE_URL=https://file.test\n"
    )
    (tmp_path / "child").mkdir()
    env = {k: v for k, v in os.environ.items() if not k.startswith("THREATLOCKER_")}
    if env_key:
        env["THREATLOCKER_API_KEY"] = env_key
    # A script file, like the installed command: with `python -c` dotenv always looks in the cwd.
    probe = tmp_path / "probe.py"
    probe.write_text(
        "import os, threatlocker_mcp.config; "
        "print(os.getenv('THREATLOCKER_API_KEY'), os.getenv('THREATLOCKER_BASE_URL'))"
    )
    # A new process, because the file is read once, when the module is imported.
    result = subprocess.run(
        [sys.executable, str(probe)],
        cwd=tmp_path / folder,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert result.stdout.strip() == expected


@pytest.mark.parametrize(
    ("bind", "setting", "headers", "refused"),
    [
        ("127.0.0.1", None, {"Host": "evil.example"}, 421),
        ("127.0.0.1", None, {"Origin": "http://evil.example"}, 403),
        ("127.0.0.1", None, {}, None),
        ("0.0.0.0", None, {"Host": "evil.example"}, 421),
        ("127.0.0.1", "false", {"Host": "evil.example"}, None),
    ],
)
def test_http_transport_checks_host_and_origin(env, monkeypatch, bind, setting, headers, refused):
    name = "FASTMCP_HTTP_HOST_ORIGIN_PROTECTION"
    if setting is None:
        monkeypatch.delenv(name, raising=False)
    else:
        monkeypatch.setenv(name, setting)
    monkeypatch.setenv("FASTMCP_SHOW_SERVER_BANNER", "false")  # the banner looks up updates online
    monkeypatch.setattr(fastmcp, "settings", type(fastmcp.settings)())
    apps = []

    async def capture(self, sockets=None):  # take the real app instead of opening a port
        apps.append(self.config.app)

    monkeypatch.setattr(uvicorn.Server, "serve", capture)
    monkeypatch.setattr(sys, "argv", ["threatlocker-mcp", "--transport", "http", "--host", bind])
    assert main() == 0

    async def status():
        transport = httpx.ASGITransport(app=apps[0])
        async with httpx.AsyncClient(transport=transport) as client:
            url = "http://127.0.0.1:8765/no-such-path"  # 404 means the request got past the guard
            return (await client.get(url, headers=headers)).status_code

    assert asyncio.run(status()) == (refused or 404)
