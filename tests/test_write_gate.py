"""Safety rails checked the way a caller meets them: through an MCP client on the full server."""

from __future__ import annotations

import json

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

from threatlocker_mcp import client as client_module
from threatlocker_mcp import config as config_module
from threatlocker_mcp import write_safety
from threatlocker_mcp.server import build_server

BASE = "https://api.example.test"
ORG = "11111111-1111-1111-1111-111111111111"
OTHER_ORG = "22222222-2222-2222-2222-222222222222"
POLICY_INSERT_URL = f"{BASE}/portalapi/Policy/PolicyInsert"
NEW_POLICY = {"name": "p", "application_ids": ["a"], "applies_to": "organization"}


@pytest.fixture
async def mcp(monkeypatch, tmp_path):
    monkeypatch.setenv("THREATLOCKER_API_KEY", "test-key")
    monkeypatch.setenv("THREATLOCKER_ORG_ID", ORG)
    monkeypatch.setenv("THREATLOCKER_BASE_URL", BASE)
    monkeypatch.setenv(write_safety.AUDIT_LOG_ENV, str(tmp_path / "audit.jsonl"))
    monkeypatch.setattr(config_module, "_config", None)
    monkeypatch.setattr(client_module, "_client", None)
    async with Client(build_server()) as client:
        yield client
    await client_module.shutdown_client()


def audit(tmp_path) -> list[dict]:
    path = tmp_path / "audit.jsonl"
    return [json.loads(x) for x in path.read_text("utf-8").splitlines()] if path.exists() else []


# --- policy_insert extra_fields -------------------------------------------------


@pytest.mark.parametrize(
    "extra",
    [
        {"isEnabled": True},
        {"ISENABLED": True},
        {"computerGroupId": OTHER_ORG},
        {"appliesToId": OTHER_ORG},
        {"organizationId": OTHER_ORG},
        {"organizationIds": [OTHER_ORG]},
        {"logAction": False},
    ],
)
async def test_extra_fields_cannot_override_checked_fields(mcp, httpx_mock, extra):
    with pytest.raises(ToolError, match="extra_fields"):
        await mcp.call_tool("policy_insert", {**NEW_POLICY, "extra_fields": extra})
    assert httpx_mock.get_requests() == []


async def test_extra_fields_still_accepts_documented_fields(mcp):
    # allUserGroups has no argument of its own, so extra_fields is the only way to set it.
    extra = {"monitorMode": 1, "allUserGroups": False}
    result = await mcp.call_tool("policy_insert", {**NEW_POLICY, "extra_fields": extra})
    body = result.structured_content["requests"][0]["json"]
    assert body["monitorMode"] == 1 and body["allUserGroups"] is False
