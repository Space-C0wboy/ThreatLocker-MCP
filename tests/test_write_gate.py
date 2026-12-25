"""Safety rails checked the way a caller meets them: through an MCP client on the full server."""

from __future__ import annotations

import asyncio
import json
import re
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

from threatlocker_mcp import client as client_module
from threatlocker_mcp import config as config_module
from threatlocker_mcp import write_safety
from threatlocker_mcp.server import build_server, main

BASE = "https://api.example.test"
ORG = "11111111-1111-1111-1111-111111111111"
OTHER_ORG = "22222222-2222-2222-2222-222222222222"
UNSET_ORG = "00000000-0000-0000-0000-000000000000"
POLICY_INSERT_URL = f"{BASE}/portalapi/Policy/PolicyInsert"
NEW_POLICY = {"name": "p", "application_ids": ["a"], "applies_to": "organization"}
TAG = {"tagId": "t", "active": True, "tagType": 3}
# What tag_update and computer_update_for_edit require; the other write tools ignore it.
REQUIRED_STATE = {"active": True, "tagType": 3, "useProxyServer": True}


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


# --- audit log ------------------------------------------------------------------


async def test_sent_write_is_audited_when_the_response_cannot_be_read(mcp, httpx_mock, tmp_path):
    httpx_mock.add_response(
        url=POLICY_INSERT_URL, content=b"<html>", headers={"content-type": "application/json"}
    )
    with pytest.raises(ToolError):
        await mcp.call_tool("policy_insert", {**NEW_POLICY, "dry_run": False})
    assert len(httpx_mock.get_requests()) == 1
    [line] = audit(tmp_path)
    assert line["outcome"] == "unknown" and line["tool"] == "policy_insert"


@pytest.mark.parametrize(
    ("payload", "kept"),
    [
        (
            {"title": "Bad", "request": {"name": "SENT-BODY"}},
            "",
        ),  # no message: whole body was logged
        ({"message": "Name taken. " + "x" * 500 + "SENT-BODY"}, "Name taken."),
    ],
)
async def test_audit_detail_does_not_store_echoed_bodies(mcp, httpx_mock, tmp_path, payload, kept):
    httpx_mock.add_response(url=POLICY_INSERT_URL, status_code=400, json=payload)
    with pytest.raises(ToolError):
        await mcp.call_tool("policy_insert", {**NEW_POLICY, "dry_run": False})
    [line] = audit(tmp_path)
    assert line["detail"].startswith("HTTP 400") and kept in line["detail"]
    assert "SENT-BODY" not in line["detail"] and len(line["detail"]) < 250


KEY = "test-key"


@pytest.mark.parametrize("body", [{"message": {"sent": "SENT-BODY"}}, {"error": ["SENT-BODY"]}])
@pytest.mark.parametrize("status", [400, 500])
async def test_audit_ignores_error_fields_that_are_not_text(
    mcp, httpx_mock, tmp_path, body, status
):
    httpx_mock.add_response(url=POLICY_INSERT_URL, status_code=status, json=body)
    with pytest.raises(ToolError, match=f"HTTP {status}"):
        await mcp.call_tool("policy_insert", {**NEW_POLICY, "dry_run": False})
    [line] = audit(tmp_path)
    assert line["detail"] == f"HTTP {status}"


@pytest.mark.parametrize("failure", ["message", "long message", "text", "network"])
async def test_api_key_is_redacted_from_audit_and_tool_output(mcp, httpx_mock, tmp_path, failure):
    if failure == "network":
        httpx_mock.add_exception(httpx.ConnectError(f"bad {KEY}"), is_reusable=True)
    elif failure == "text":
        httpx_mock.add_response(status_code=401, text=f"bad {KEY}", is_reusable=True)
    else:  # long message: the 200 character cut must not leave half a key behind
        padding = "x" * 196 if failure == "long message" else "bad "
        httpx_mock.add_response(status_code=401, json={"message": padding + KEY}, is_reusable=True)
    with pytest.raises(ToolError) as err:
        await mcp.call_tool("policy_insert", {**NEW_POLICY, "dry_run": False})
    assert KEY not in str(err.value) and "[redacted]" in str(err.value)
    assert KEY[:4] not in json.dumps(audit(tmp_path))
    if failure == "text":
        with pytest.raises(ToolError) as err:  # reads share the same error text
            await mcp.call_tool("list_organizations", {})
        assert KEY not in str(err.value)


async def test_key_in_a_network_error_stays_out_of_the_server_log(mcp, httpx_mock, caplog):
    httpx_mock.add_exception(httpx.RemoteProtocolError(f"illegal status line: {KEY}"))
    with pytest.raises(ToolError):
        await mcp.call_tool("policy_insert", {**NEW_POLICY, "dry_run": False})
    assert "Error calling tool" in caplog.text and "Traceback" in caplog.text
    assert KEY not in caplog.text


async def test_key_stays_out_of_the_read_retry_warning(mcp, httpx_mock, monkeypatch, caplog):
    monkeypatch.setattr(client_module.random, "uniform", lambda *_: 0)
    httpx_mock.add_exception(httpx.ConnectError(f"bad {KEY}"))
    httpx_mock.add_response(json=[])
    await mcp.call_tool("list_organizations", {})
    assert "Network error on attempt 1: bad [redacted]" in caplog.text
    assert KEY not in caplog.text


async def test_key_in_a_status_line_stays_out_of_the_request_log(mcp, httpx_mock, caplog):
    caplog.set_level("INFO")
    reason = {"reason_phrase": KEY.encode(), "http_version": b"HTTP/1.1"}
    httpx_mock.add_callback(lambda _: httpx.Response(200, json=[], extensions=reason))
    await mcp.call_tool("list_organizations", {})
    assert "HTTP/1.1 200 [redacted]" in caplog.text and KEY not in caplog.text


@pytest.mark.parametrize(
    "reply", [{"json": [{"name": f"a {KEY}", KEY: 1}]}, {"text": f"a {KEY}"}], ids=["json", "text"]
)
async def test_key_in_a_successful_reply_is_redacted(mcp, httpx_mock, reply):
    httpx_mock.add_response(**reply)
    result = await mcp.call_tool("list_organizations", {})
    assert "[redacted]" in str(result) and KEY not in str(result)


async def test_redirected_read_is_an_error(mcp, httpx_mock):
    httpx_mock.add_response(status_code=302, text=f"moved {KEY}")
    with pytest.raises(ToolError, match=r"HTTP 302: moved \[redacted\]"):
        await mcp.call_tool("list_organizations", {})


async def test_key_with_quotes_and_backslashes_is_redacted(mcp, httpx_mock, monkeypatch):
    key = "te'st\"\\secret"
    monkeypatch.setenv("THREATLOCKER_API_KEY", key)
    monkeypatch.setattr(config_module, "_config", None)
    httpx_mock.add_response(status_code=400, json={"sent": [{"field": key}]})
    with pytest.raises(ToolError) as err:
        await mcp.call_tool("policy_insert", {**NEW_POLICY, "dry_run": False})
    assert "[redacted]" in str(err.value) and "secret" not in str(err.value)


async def test_every_audit_field_is_redacted(mcp, httpx_mock, tmp_path):
    httpx_mock.add_response(json={"ok": True})
    args = {**NEW_POLICY, "dry_run": False, "organization_id": f"org {KEY}"}
    await mcp.call_tool("policy_insert", args)
    [line] = audit(tmp_path)
    assert line["organization_id"] == "org [redacted]"


async def test_audit_target_and_label_are_redacted_and_short(mcp, httpx_mock, tmp_path):
    httpx_mock.add_response(json={"ok": True}, is_reusable=True)
    args = {"computer_id": KEY + "x" * 5000, "computer_name": "n" * 5000}
    await mcp.call_tool("policies_deploy", {**args, "dry_run": False, "confirm": True})
    [line] = audit(tmp_path)
    assert KEY not in json.dumps(line)
    assert len(line["target_id"]) < 2100 and len(line["detail"]) < 310


async def test_redirected_write_is_an_error_and_not_confirmed(mcp, httpx_mock, tmp_path):
    httpx_mock.add_response(url=POLICY_INSERT_URL, status_code=302, headers={"location": "/login"})
    with pytest.raises(ToolError, match="may already have been applied"):
        await mcp.call_tool("policy_insert", {**NEW_POLICY, "dry_run": False})
    [line] = audit(tmp_path)
    assert line["outcome"] == "unknown" and line["detail"].startswith("HTTP 302")


@pytest.mark.parametrize(
    ("status", "outcome"), [(400, "error"), (503, "unknown"), ("network", "unknown")]
)
async def test_audit_outcome_says_whether_the_write_may_have_landed(
    mcp, httpx_mock, tmp_path, status, outcome
):
    if status == "network":
        httpx_mock.add_exception(httpx.ReadTimeout("late"))
    else:
        httpx_mock.add_response(status_code=status)
    with pytest.raises(ToolError):
        await mcp.call_tool("policy_insert", {**NEW_POLICY, "dry_run": False})
    assert [x["outcome"] for x in audit(tmp_path)] == [outcome]


async def test_cancelled_write_is_audited(mcp, httpx_mock, tmp_path):
    started = asyncio.Event()

    async def hang(_request):
        started.set()
        await asyncio.Event().wait()

    httpx_mock.add_callback(hang)
    call = asyncio.create_task(
        build_server().call_tool("policy_insert", {**NEW_POLICY, "dry_run": False})
    )
    await started.wait()
    call.cancel()
    with pytest.raises(asyncio.CancelledError):
        await call
    [line] = audit(tmp_path)
    assert line["outcome"] == "unknown" and "CancelledError" in line["detail"]


# --- API key --------------------------------------------------------------------


@pytest.mark.parametrize("key", ["PART1\nPART2", "PART1\x00PART2", "PART1\u2013PART2"])
def test_unsendable_api_key_is_refused_without_echoing_it(monkeypatch, capsys, key):
    monkeypatch.setattr(config_module.os, "getenv", {"THREATLOCKER_API_KEY": key}.get)
    monkeypatch.setattr(config_module, "_config", None)
    monkeypatch.setattr("sys.argv", ["threatlocker-mcp"])
    assert main() == 2
    err = capsys.readouterr().err
    assert "THREATLOCKER_API_KEY contains" in err
    assert "PART1" not in err and "PART2" not in err


# --- fetched object belongs to another organization -------------------------------


@pytest.mark.parametrize(
    ("tool", "args", "path"),
    [
        ("application_delete", {"application_id": "a", "confirm": True}, "Application/Application"),
        ("application_update", {"application_id": "a", "name": "n"}, "Application/Application"),
        ("policy_delete", {"policy_ids": ["a"], "confirm": True}, "Policy/Policy"),
        ("policy_update", {"policy_id": "a", "name": "n"}, "Policy/Policy"),
    ],
)
async def test_object_from_another_org_is_refused(mcp, httpx_mock, tool, args, path):
    httpx_mock.add_response(
        method="GET",
        url=re.compile(re.escape(f"{BASE}/portalapi/{path}GetById")),
        json={"name": "x", "organizationId": OTHER_ORG, "osType": 1},
    )
    with pytest.raises(ToolError, match="belongs to organization"):
        await mcp.call_tool(tool, {**args, "dry_run": False})
    assert [r.method for r in httpx_mock.get_requests()] == ["GET"]


LETTER_ORG = "abcdefab-1111-1111-1111-abcdefabcdef"
FETCHING_WRITES = [
    ("application_delete", {"application_id": "a", "confirm": True}),
    ("application_update", {"application_id": "a", "name": "n"}),
    ("application_add_sha256_bulk", {"application_id": "a", "sha256_list": ["a" * 64]}),
    ("policy_delete", {"policy_ids": ["a"], "confirm": True}),
    ("policy_update", {"policy_id": "a", "name": "n"}),
    ("policy_set_order", {"orders": [{"policy_id": "a", "order_by": 1}]}),
]


def answer_with_org(httpx_mock, org):
    found = {"name": "x", "organizationId": org, "osType": 1, "computerGroupId": "g"}
    httpx_mock.add_response(method="GET", json=found, is_reusable=True)
    httpx_mock.add_response(json={"ok": True}, is_reusable=True, is_optional=True)


@pytest.mark.parametrize(("tool", "args"), FETCHING_WRITES)
async def test_org_ids_match_whatever_their_case_or_padding(mcp, httpx_mock, tool, args):
    answer_with_org(httpx_mock, LETTER_ORG.upper())
    args = {**args, "organization_id": f" {LETTER_ORG} "}
    if tool == "application_add_sha256_bulk":
        args["skip_existing"] = False
    result = await mcp.call_tool(tool, args)
    assert result.structured_content["organization_id"] == LETTER_ORG
    assert "all zeros" not in json.dumps(result.structured_content)


@pytest.mark.parametrize(
    "zeros", [f"{{{UNSET_ORG}}}", UNSET_ORG.replace("-", ""), f" {UNSET_ORG} "]
)
async def test_every_spelling_of_the_all_zero_org_is_flagged(mcp, httpx_mock, zeros):
    answer_with_org(httpx_mock, zeros)
    result = await mcp.call_tool("policy_delete", {"policy_ids": ["a"]})
    assert "all zeros" in json.dumps(result.structured_content["notes"])
    [item] = result.structured_content["requests"][0]["json"]
    assert item["organizationId"] == ORG


async def test_same_org_in_another_spelling_is_accepted(mcp, httpx_mock):
    answer_with_org(httpx_mock, "{" + ORG.replace("-", "") + "}")
    await mcp.call_tool("policy_delete", {"policy_ids": ["a"]})


@pytest.mark.parametrize("org", [5, 0])
async def test_numeric_org_is_a_clear_refusal(mcp, httpx_mock, org):
    answer_with_org(httpx_mock, org)
    with pytest.raises(ToolError, match=f"belongs to organization {org}, not"):
        await mcp.call_tool("policy_delete", {"policy_ids": ["a"]})


@pytest.mark.parametrize("dry_run", [True, False])
@pytest.mark.parametrize(("tool", "args"), FETCHING_WRITES)
async def test_all_zero_org_counts_as_missing_and_is_flagged(mcp, httpx_mock, tool, args, dry_run):
    answer_with_org(httpx_mock, UNSET_ORG)
    if tool == "application_add_sha256_bulk":
        args = {**args, "skip_existing": False}
    result = await mcp.call_tool(tool, {**args, "dry_run": dry_run, "confirm": True})
    notes = json.dumps(result.structured_content["notes"])
    assert "all zeros" in notes and "every organization" in notes
    sent = [r for r in httpx_mock.get_requests() if r.method != "GET"]
    assert bool(sent) != dry_run
    assert all(UNSET_ORG.encode() not in r.content for r in sent)


# The two deletes always need confirm and refuse before they read anything.
@pytest.mark.parametrize(("tool", "args"), [w for w in FETCHING_WRITES if "confirm" not in w[1]])
async def test_possibly_global_object_is_not_changed_without_confirm(mcp, httpx_mock, tool, args):
    answer_with_org(httpx_mock, UNSET_ORG)
    with pytest.raises(ToolError, match="confirm=true"):
        await mcp.call_tool(tool, {**args, "dry_run": False})
    assert [r for r in httpx_mock.get_requests() if r.method != "GET"] == []


@pytest.mark.parametrize("found", [{}, {"organizationId": None}, {"OrganizationId": ""}])
@pytest.mark.parametrize(("tool", "args"), FETCHING_WRITES)
async def test_object_without_an_org_is_noted(mcp, httpx_mock, tool, args, found):
    httpx_mock.add_response(method="GET", json={"name": "x", **found}, is_reusable=True)
    if tool == "application_add_sha256_bulk":
        args = {**args, "skip_existing": False}
    result = await mcp.call_tool(tool, args)
    assert "without an organization id" in json.dumps(result.structured_content["notes"])


# --- every tool is classified ----------------------------------------------------

# A new tool must be added here deliberately, otherwise it has to behave like a write tool.
READ_ONLY_TOOLS = {
    "action_log_get_all_for_file_history_v2",
    "action_log_get_by_id_v2",
    "action_log_get_by_parameters_v2",
    "action_log_get_file_download_details_by_id",
    "action_log_search",
    "application_files_list",
    "application_get_by_id",
    "application_get_for_application_options",
    "application_get_for_maintenance_mode",
    "application_get_matching_list",
    "application_get_research_details_by_id",
    "application_list",
    "approval_request_get_by_id",
    "approval_request_get_by_parameters",
    "approval_request_get_count",
    "approval_request_get_file_download_details_by_id",
    "approval_request_get_permit_application_by_id",
    "approval_request_get_storage_approval_by_id",
    "computer_get_by_all_parameters",
    "computer_get_for_edit_by_id",
    "computer_group_get_dropdown_by_organization_id",
    "computer_group_get_group_and_computer",
    "list_organizations",
    "maintenance_mode_get_by_computer_id",
    "online_devices_get_by_parameters",
    "policy_get_by_id",
    "policy_list",
    "report_get_by_organization_id",
    "system_audit_get_by_parameters",
    "system_audit_get_for_health_center",
    "tag_get_by_id",
    "tag_get_dropdown_options_by_organization_id",
}
# Writes that only claim a request; every other write is destructive.
NON_DESTRUCTIVE_WRITES = {"approval_request_update_for_take_ownership"}


async def test_every_tool_declares_whether_it_writes(mcp):
    tools = {t.name: t.annotations for t in await mcp.list_tools()}
    assert READ_ONLY_TOOLS <= set(tools)
    unlabelled = sorted(n for n, a in tools.items() if a is None)
    assert unlabelled == []
    hints = {n: a.model_dump(by_alias=True) for n, a in tools.items()}
    assert {n for n, h in hints.items() if h["readOnlyHint"]} == READ_ONLY_TOOLS
    writes = set(tools) - READ_ONLY_TOOLS
    assert {n for n in writes if not hints[n]["destructiveHint"]} == NON_DESTRUCTIVE_WRITES


# --- a write is never sent twice ----------------------------------------------------


def call_args(tool, args: dict) -> dict:
    """Arguments that make a write tool really send, whichever gate arguments it has."""
    props = tool.inputSchema["properties"]
    return {**args, **{k: v for k, v in {"dry_run": False, "confirm": True}.items() if k in props}}


async def body_tools(mcp, *, read_only: bool) -> list:
    tools = [t for t in await mcp.list_tools() if "body" in t.inputSchema["properties"]]
    return [t for t in tools if (t.name in READ_ONLY_TOOLS) == read_only]


@pytest.mark.parametrize("failure", ["network", 500, 503, 429])
async def test_writes_are_resent_only_after_429(mcp, httpx_mock, monkeypatch, failure):
    monkeypatch.setattr(client_module.random, "uniform", lambda *_: 0)
    # a move needs a destination, the rest ignore it
    body = {**REQUIRED_STATE, "targetOrganizationId": OTHER_ORG}
    writes = [(t, {"body": body}) for t in await body_tools(mcp, read_only=False)]
    assert len(writes) == 16
    writes += [(t, NEW_POLICY) for t in await mcp.list_tools() if t.name == "policy_insert"]
    if failure == "network":
        httpx_mock.add_exception(httpx.ReadTimeout("late"), is_reusable=True)
    else:
        httpx_mock.add_response(status_code=failure, is_reusable=True)
    sent, errors = {}, []
    for tool, args in writes:
        before = len(httpx_mock.get_requests())
        with pytest.raises(ToolError) as err:
            await mcp.call_tool(tool.name, call_args(tool, args))
        sent[tool.name] = len(httpx_mock.get_requests()) - before
        errors.append("may already have been applied" in str(err.value))
    assert set(sent.values()) == {3 if failure == 429 else 1}, sent
    assert set(errors) == {failure != 429}


@pytest.mark.parametrize("failure", ["network", 503])
async def test_post_reads_are_still_retried(mcp, httpx_mock, monkeypatch, failure):
    monkeypatch.setattr(client_module.random, "uniform", lambda *_: 0)
    reads = await body_tools(mcp, read_only=True)
    assert reads
    for tool in reads:
        if failure == "network":
            httpx_mock.add_exception(httpx.ReadTimeout("late"))
        else:
            httpx_mock.add_response(status_code=failure)
        httpx_mock.add_response(json={"ok": True})
        await mcp.call_tool(tool.name, {"body": {}})
    assert {r.method for r in httpx_mock.get_requests()} == {"POST"}
    assert len(httpx_mock.get_requests()) == 2 * len(reads)


# --- the gate covers generated write tools ----------------------------------------

NEEDS_CONFIRM = {
    "application_delete",
    "application_update",
    "approval_request_permit_application",
    "approval_request_permit_storage_approval",
    "computer_disable_protection",
    "computer_move_to_other_organization",
    "computer_update_maintenance_mode",
    "maintenance_mode_end_by_id",  # the body below has no endDateTime
    "maintenance_mode_insert",
    "maintenance_mode_update_end_date_time_for_specific_date",
    "policies_deploy",
    "policy_delete",
}
MAY_NEED_CONFIRM = {
    "computer_enable_protection",
    "computer_update_baseline_rescan",
    "computer_update_to_finish_maintenance_mode",
    "maintenance_mode_end_by_id",
}
# These ask for confirm only when the object they read may be global.
GLOBAL_NEEDS_CONFIRM = {"application_add_sha256_bulk", "policy_set_order", "policy_update"}
GENERATED_WRITES = sorted(
    NON_DESTRUCTIVE_WRITES
    | MAY_NEED_CONFIRM
    | {n for n in NEEDS_CONFIRM if n.startswith(("approval_", "computer_", "maintenance_"))}
    | {
        "approval_request_update_for_ignore",
        "approval_request_update_for_reject",
        "computer_update_for_edit",
        "tag_update",
    }
)


async def test_every_tool_not_listed_read_only_has_the_gate(mcp):
    props = {t.name: t.inputSchema["properties"] for t in await mcp.list_tools()}
    writes = {n: p for n, p in props.items() if n not in READ_ONLY_TOOLS}
    assert sorted(n for n, p in writes.items() if "dry_run" not in p) == []
    assert all(p["dry_run"]["default"] is True for p in writes.values())
    assert sorted(n for n, p in writes.items() if "override_organization_id" in p) == []
    may_need = MAY_NEED_CONFIRM | GLOBAL_NEEDS_CONFIRM
    assert {n for n, p in writes.items() if "confirm" in p} == NEEDS_CONFIRM | may_need


def from_now(**delta) -> datetime:
    return datetime.now(UTC) + timedelta(**delta)


FINISH, END, RESCAN = (
    "computer_update_to_finish_maintenance_mode",
    "maintenance_mode_end_by_id",
    "computer_update_baseline_rescan",
)
ENABLE = "computer_enable_protection"


def computers(*entries: dict) -> dict:
    return {"computerDetailDtos": list(entries)}


@pytest.mark.parametrize(
    ("tool", "body"),
    [
        (RESCAN, {"enableLearning": True}),
        (RESCAN, {"EnableLearning": True}),  # API ignores key case
        (FINISH, {"maintenanceEndDate": from_now(hours=1).isoformat()}),
        (FINISH, {"monitorOnlyDateTime": from_now(hours=1).isoformat()}),
        (FINISH, {"MaintenanceEndDate": from_now(hours=1).isoformat()}),
        (END, {"endDateTime": from_now(hours=1).isoformat()}),
        (END, {"endDateTime": from_now(hours=-11).strftime("%Y-%m-%dT%H:%M:%S")}),  # no zone
        (END, {"endDateTime": from_now(hours=1).strftime("%Y-%m-%dT%H:%M:%S.1234567Z")}),
        (END, {"maintenanceModeId": "m"}),  # no end date
        (END, {"endDateTime": None}),
        (END, {"startDateTime": from_now(hours=1).isoformat()}),
        (END, {"endDateTime": "tomorrow"}),
        (END, {"endDateTime": ""}),
        (END, {"endDateTime": "20990101"}),  # not a Unix time
        (END, {"endDateTime": "0001-01-01T00:00:00Z"}),  # unset in .NET
        (END, {"endDateTime": "1970-01-01T00:00:00"}),
        (ENABLE, computers({"maintenanceEndDate": "2099-01-01T00:00:00Z", "maintenanceTypeId": 3})),
        (ENABLE, computers({"computerId": "c"}, {"MaintenanceEndDate": "2099-01-01T00:00:00Z"})),
        (ENABLE, {"ComputerDetailDtos": [{"maintenanceEndDate": "2099-01-01T00:00:00Z"}]}),
    ],
)
async def test_ending_or_rescanning_needs_confirm_if_it_could_lower_protection(
    mcp, httpx_mock, tool, body
):
    await mcp.call_tool(tool, {"body": body})
    with pytest.raises(ToolError, match="confirm=true"):
        await mcp.call_tool(tool, {"body": body, "dry_run": False})
    assert httpx_mock.get_requests() == []
    httpx_mock.add_response(json={"ok": True})
    await mcp.call_tool(tool, {"body": body, "dry_run": False, "confirm": True})


@pytest.mark.parametrize(
    ("tool", "body"),
    [
        (RESCAN, {"enableLearning": False}),
        # only enable protection reads end dates from the entries
        (RESCAN, computers({"maintenanceEndDate": "2099-01-01T00:00:00Z"})),
        (FINISH, {"computerId": "c", "maintenanceEndDate": from_now(hours=-1).isoformat()}),
        (END, {"endDateTime": from_now(minutes=2).isoformat()}),  # clock skew
        (END, {"endDateTime": from_now(hours=-1).strftime("%Y-%m-%dT%H:%M:%S.1234567Z")}),
        (END, {"endDateTime": from_now(hours=-13).strftime("%Y-%m-%dT%H:%M:%S")}),  # no zone
        (END, {"EndDateTime": from_now(hours=-1).isoformat()}),  # API ignores key case
        (ENABLE, computers({"computerId": "c"})),
        (ENABLE, computers({"maintenanceEndDate": from_now(hours=-1).isoformat()})),
    ],
)
async def test_plain_end_or_rescan_needs_no_confirm(mcp, httpx_mock, tool, body):
    httpx_mock.add_response(json={"ok": True})
    await mcp.call_tool(tool, {"body": body, "dry_run": False})


@pytest.mark.parametrize("tool", GENERATED_WRITES)
async def test_generated_write_is_gated_scoped_and_audited(mcp, httpx_mock, tmp_path, tool):
    body = {
        **REQUIRED_STATE,
        "computerId": "c-1",
        "marker": "SENT-BODY",
        "targetOrganizationId": OTHER_ORG,
    }
    dry = (await mcp.call_tool(tool, {"body": body})).structured_content
    assert dry["dry_run"] is True and dry["organization_id"] == ORG
    assert dry["requests"][0]["json"]["marker"] == "SENT-BODY"
    live = {"body": body, "dry_run": False, "organization_id": OTHER_ORG}
    if tool in NEEDS_CONFIRM:
        with pytest.raises(ToolError, match="confirm=true"):
            await mcp.call_tool(tool, live)
        live["confirm"] = True
    assert httpx_mock.get_requests() == [] and audit(tmp_path) == []

    httpx_mock.add_response(json={"ok": True}, match_headers={"ManagedOrganizationId": OTHER_ORG})
    result = (await mcp.call_tool(tool, live)).structured_content
    assert result["results"][0]["response"] == {"ok": True}
    [line] = audit(tmp_path)
    assert (line["tool"], line["organization_id"], line["target_id"]) == (tool, OTHER_ORG, "c-1")
    assert "SENT-BODY" not in json.dumps(line)


@pytest.mark.parametrize(
    ("tool", "body", "field"),
    [
        ("tag_update", TAG, "active"),
        ("tag_update", TAG, "tagType"),
        ("computer_update_for_edit", {"computerId": "c", "useProxyServer": True}, "useProxyServer"),
    ],
)
async def test_edit_never_sends_a_state_the_caller_left_out(mcp, httpx_mock, tool, body, field):
    # These used to go out as false or 0, switching off a tag or proxy during another edit.
    dry = await mcp.call_tool(tool, {"body": body})
    assert dry.structured_content["requests"][0]["json"] == body
    partial = {k: v for k, v in body.items() if k != field}
    with pytest.raises(ToolError, match=field):
        await mcp.call_tool(tool, {"body": partial, "dry_run": False})
    assert httpx_mock.get_requests() == []


async def test_audit_names_nested_targets(mcp):
    body = {"computerDetailDtos": [{"computerId": "c-1"}, {"computerId": "c-2"}]}
    dry = await mcp.call_tool("computer_disable_protection", {"body": body})
    assert dry.structured_content["requests"][0]["target_id"] == "c-1,c-2"
    body = {"approvalRequest": {"approvalRequestId": "r-1"}, "computerId": "c-1"}
    dry = await mcp.call_tool("approval_request_permit_application", {"body": body})
    assert dry.structured_content["requests"][0]["target_id"] == "r-1,c-1"
    # Nulls survive: the permit endpoint rejects a body with them stripped.
    assert dry.structured_content["requests"][0]["json"]["policyExpirationDate"] is None
    body = {
        "allowedApprovalRequestDtos": [{"approvalRequestId": "r-2"}],
        "deniedApprovalRequestDtos": [{"ApprovalRequestID": "r-3", "ComputerId": "c-3"}],
    }
    for tool in ("approval_request_update_for_reject", "approval_request_update_for_ignore"):
        dry = await mcp.call_tool(tool, {"body": body})
        assert dry.structured_content["requests"][0]["target_id"] == "r-2,r-3,c-3"


# --- organization ids inside the body -----------------------------------------------

COMPUTERS = {"computerDetailDtos": [{"computerId": "c-1", "organizationId": ORG}]}


@pytest.mark.parametrize(
    ("tool", "body"),
    [
        ("tag_update", {**TAG, "organizationId": OTHER_ORG}),
        ("tag_update", {**TAG, "OrganizationID": OTHER_ORG}),  # API ignores key case
        ("computer_update_to_finish_maintenance_mode", {"organizationId": OTHER_ORG}),
        ("maintenance_mode_update_end_date_time_for_specific_date", {"organizationId": OTHER_ORG}),
        ("computer_update_maintenance_mode", {"computerDetailDto": {"organizationId": OTHER_ORG}}),
        *(
            (tool, {"computerDetailDtos": [{"organizationId": ORG}, {"organizationId": OTHER_ORG}]})
            for tool in (
                "computer_enable_protection",
                "computer_disable_protection",
                "computer_update_baseline_rescan",
                "computer_move_to_other_organization",
            )
        ),
        ("approval_request_update_for_take_ownership", {"organizationId": OTHER_ORG}),
        ("approval_request_permit_application", {"organizationId": OTHER_ORG}),
        *(
            (tool, {"approvalRequest": {"organizationId": OTHER_ORG}})
            for tool in (
                "approval_request_permit_application",
                "approval_request_permit_storage_approval",
            )
        ),
        *(
            (tool, {key: [{"organizationId": OTHER_ORG}]})
            for tool in ("approval_request_update_for_reject", "approval_request_update_for_ignore")
            for key in (
                "approvalRequestDtos",
                "allowedApprovalRequestDtos",
                "deniedApprovalRequestDtos",
            )
        ),
    ],
)
async def test_body_naming_another_org_is_refused(mcp, httpx_mock, tmp_path, tool, body):
    tools = {t.name: t for t in await mcp.list_tools()}
    for args in ({"body": body}, call_args(tools[tool], {"body": body})):  # dry run, then live
        with pytest.raises(ToolError, match="belongs to organization"):
            await mcp.call_tool(tool, args)
    assert httpx_mock.get_requests() == [] and audit(tmp_path) == []


async def test_body_naming_the_target_org_is_sent(mcp, httpx_mock):
    httpx_mock.add_response(json={"ok": True})
    body = {"computerDetailDtos": [{"organizationId": ORG.upper()}, {"organizationId": UNSET_ORG}]}
    await mcp.call_tool("computer_enable_protection", {"body": body, "dry_run": False})
    assert len(httpx_mock.get_requests()) == 1


async def test_storage_permit_sends_unused_objects_as_null(mcp):
    tool = "approval_request_permit_storage_approval"
    sent = (await mcp.call_tool(tool, {"body": {}})).structured_content["requests"][0]["json"]
    assert sent["existingStoragePolicy"] is None and sent["newStorageDevice"] is None
    assert {"existingStoragePolicy", "newStorageDevice"} <= sent.keys()


@pytest.mark.parametrize("status", [200, 503])
async def test_move_shows_its_destination(mcp, httpx_mock, tmp_path, status):
    tool = "computer_move_to_other_organization"
    body = {**COMPUTERS, "targetOrganizationId": OTHER_ORG}
    dry = (await mcp.call_tool(tool, {"body": body})).structured_content
    expected = {"targetOrganizationId": [OTHER_ORG]}
    assert dry["requests"][0]["other_organizations"] == expected

    httpx_mock.add_response(status_code=status, json={"ok": True})
    live = {"body": body, "dry_run": False, "confirm": True}
    await mcp.call_tool(tool, live, raise_on_error=False)
    [line] = audit(tmp_path)
    assert (line["organization_id"], line["other_organizations"]) == (ORG, expected)


@pytest.mark.parametrize("dry_run", [True, False])
@pytest.mark.parametrize(
    "target",
    [
        {},
        {"targetOrganizationId": None},
        {"targetOrganizationId": " "},
        {"targetOrganizationId": UNSET_ORG},
        {"targetOrganizationId": f"{{{UNSET_ORG}}}"},
        {"targetOrganizationId": UNSET_ORG.replace("-", "")},
        {"targetOrganizationId": "Acme"},
        {"TargetOrganizationId": UNSET_ORG},
        {"targetOrganizationId": OTHER_ORG, "TargetOrganizationId": UNSET_ORG},
    ],
)
async def test_move_without_a_real_destination_is_refused(mcp, httpx_mock, target, dry_run):
    body = {**COMPUTERS, **target}
    args = {"body": body, "dry_run": dry_run, "confirm": True}
    with pytest.raises(ToolError, match="targetOrganizationId"):
        await mcp.call_tool("computer_move_to_other_organization", args)
    assert httpx_mock.get_requests() == []


async def test_move_to_its_own_org_is_shown(mcp):
    body = {**COMPUTERS, "targetOrganizationId": ORG}
    dry = await mcp.call_tool("computer_move_to_other_organization", {"body": body})
    request = dry.structured_content["requests"][0]
    assert request["other_organizations"] == {"targetOrganizationId": [ORG]}


async def test_body_org_ids_match_whatever_their_case_or_padding(mcp):
    body = {**TAG, "organizationId": f" {LETTER_ORG.upper()} "}
    args = {"body": body, "organization_id": LETTER_ORG}
    dry = await mcp.call_tool("tag_update", args)
    assert "other_organizations" not in dry.structured_content["requests"][0]


async def test_target_org_is_not_listed_as_another_whatever_its_spelling(mcp):
    spellings = [LETTER_ORG.upper(), f"{{{LETTER_ORG}}}", LETTER_ORG.replace("-", "")]
    args = {"body": {"organizationIds": [*spellings, OTHER_ORG]}, "organization_id": LETTER_ORG}
    dry = await mcp.call_tool("approval_request_permit_application", args)
    request = dry.structured_content["requests"][0]
    assert request["other_organizations"] == {"organizationIds": [OTHER_ORG]}


async def test_unset_org_in_a_body_is_ignored_in_every_spelling(mcp):
    body = {**TAG, "organizationId": f"{{{UNSET_ORG}}}"}
    dry = await mcp.call_tool("tag_update", {"body": body})
    assert "other_organizations" not in dry.structured_content["requests"][0]


async def test_key_in_an_organization_field_is_never_half_stored(mcp, httpx_mock, tmp_path):
    httpx_mock.add_response(json={"ok": True})
    body = {**TAG, "ownerOrganizationId": "x" * 60 + KEY}
    await mcp.call_tool("tag_update", {"body": body, "dry_run": False})
    [line] = audit(tmp_path)
    assert KEY[:4] not in json.dumps(line["other_organizations"])


async def test_audit_target_skips_ids_that_are_not_scalars(mcp):
    body = {**TAG, "tagId": "t-7", "computerId": {"echo": "SENT-BODY"}}
    dry = await mcp.call_tool("tag_update", {"body": body})
    assert dry.structured_content["requests"][0]["target_id"] == "t-7"


async def test_other_org_fields_are_shown_not_blocked(mcp):
    body = {
        "organizationId": ORG,
        "organizationIds": [OTHER_ORG],
        "approvalRequest": {"organizationId": ORG, "masterOrganizationId": OTHER_ORG},
        "matchingApplications": {"matchingApplication": {"organizationId": OTHER_ORG}},
        "policyLevel": {"selectedComputerGroup": {"organizationId": OTHER_ORG}},
    }
    dry = await mcp.call_tool("approval_request_permit_application", {"body": body})
    assert dry.structured_content["requests"][0]["other_organizations"] == {
        "organizationIds": [OTHER_ORG],
        "approvalRequest.masterOrganizationId": [OTHER_ORG],
        "matchingApplications.matchingApplication.organizationId": [OTHER_ORG],
        "policyLevel.selectedComputerGroup.organizationId": [OTHER_ORG],
    }
