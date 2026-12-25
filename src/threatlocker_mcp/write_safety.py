"""Guard rails shared by every tool that changes ThreatLocker state.

Every write tool goes through the helpers here: the hand-written application and
policy tools, and the generated ones (WRITE_ENDPOINTS in
scripts/generate_from_spec.py). tests/test_write_gate.py fails when a tool that
is not listed as read-only lacks the gate. The same three rules apply everywhere:

1. ``dry_run`` defaults to **True**. A dry run returns the exact request(s)
   that would be sent plus the target organization, and sends nothing.
2. The target organization is either an explicit ``organization_id`` or the
   configured default (``THREATLOCKER_ORG_ID``). Write tools deliberately do
   not accept ``override_organization_id``; there is no other way to hit a
   different org. A body that names another org as the one being changed is
   refused; every other org id in it is listed in the dry run and audit line.
3. Deploying, deleting, removing rules, approving requests, disabling protection,
   starting or extending maintenance mode and moving a computer to another
   organization additionally require ``confirm=True`` when ``dry_run=False``.
   Ending maintenance, rescanning and enabling protection need it only for some
   bodies, see ``may_lower_protection``; changing an application or policy that may be global
   needs it too, see ``check_owner``.

Every write that was sent is appended to a local JSON-lines audit file. A line
holds ids, a short label (which can include an object name) and, on failure, the
API's short error text, with the API key redacted. Headers and whole request bodies
are not stored. If the file cannot be written, a warning is logged and the write
still goes out.
"""

from __future__ import annotations

import json
import logging
import os
import re
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from pydantic import TypeAdapter, ValidationError

from .client import ThreatLockerAPIError, api_message, get_client, redact
from .config import get_config

logger = logging.getLogger(__name__)

# Body fields that say which organization is being changed, lower-cased because the API ignores
# key case. Any other org id is only reported: a move's destination, parent and owner orgs.
_ACTING_ORG_FIELDS = {
    "organizationid",
    "computerdetaildto.organizationid",
    "computerdetaildtos.organizationid",
    "approvalrequest.organizationid",
    "approvalrequestdtos.organizationid",
    "allowedapprovalrequestdtos.organizationid",
    "deniedapprovalrequestdtos.organizationid",
}

AUDIT_LOG_ENV = "THREATLOCKER_AUDIT_LOG"
_DEFAULT_AUDIT_LOG = Path.home() / ".threatlocker-mcp" / "audit.jsonl"

_UNSET_ORG = uuid.UUID(int=0)


class WriteBlocked(ValueError):
    """Raised before any HTTP call when a safety precondition is not met."""


@dataclass
class PlannedRequest:
    """One HTTP request a write tool intends to send."""

    method: str
    path: str
    params: dict[str, Any] | None = None
    json: Any = None
    # Human-readable id of the object being changed (policy id, app id, ...).
    target_id: str | None = None
    # Free-text label shown in dry-run output and the audit log.
    purpose: str = ""
    # Org ids in the body other than the target, by field path. Filled in by WritePlan.add.
    other_organizations: dict[str, list[str]] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"method": self.method, "path": self.path}
        if self.purpose:
            out["purpose"] = self.purpose
        if self.target_id is not None:
            out["target_id"] = self.target_id
        if self.other_organizations:
            out["other_organizations"] = self.other_organizations
        if self.params:
            out["params"] = self.params
        if self.json is not None:
            out["json"] = self.json
        return out


@dataclass
class WritePlan:
    """Everything a write tool decided to do, before deciding whether to send it."""

    tool: str
    organization_id: str
    requests: list[PlannedRequest] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def add(self, request: PlannedRequest) -> PlannedRequest:
        for path, org in _body_orgs(request.json):
            if path.lower() in _ACTING_ORG_FIELDS:
                require_same_org(f"request body ({path})", org, self.organization_id)
            elif (
                _org_key(org) != _org_key(self.organization_id)
                or path.lower() == "targetorganizationid"
            ):
                seen = request.other_organizations.setdefault(path, [])
                if org not in seen:
                    seen.append(org)
        self.requests.append(request)
        return request


def _body_orgs(node: Any, path: str = "") -> Iterator[tuple[str, str]]:
    """Every organization id in a request body with its field path (list positions left out)."""
    if isinstance(node, list):
        for item in node:
            yield from _body_orgs(item, path)
    elif isinstance(node, dict):
        for key, value in node.items():
            yield from _body_orgs(value, f"{path}.{key}" if path else key)
    elif node and path.lower().endswith(("organizationid", "organizationids")):
        org = redact(str(node), get_config().api_key).strip()[:64]
        if _org_key(org) != _UNSET_ORG:
            yield path, org


def resolve_target_org(organization_id: str | None) -> str:
    """Return the org a write will target.

    An explicit ``organization_id`` wins. Otherwise the configured default is
    used. There is intentionally no third option.
    """
    org = (organization_id or "").strip()
    return org or get_config().default_org_id


def _org_key(org: Any) -> uuid.UUID | str:
    """An organization id in comparable form, whatever its case, padding, braces or hyphens."""
    text = str(org).strip().lower()
    try:
        return uuid.UUID(text)
    except ValueError:
        return text


def require_same_org(kind: str, object_org: Any, target_org: str) -> None:
    """Block a write to an object the API says belongs to a different organization."""
    if object_org not in (None, "") and _org_key(object_org) != _org_key(target_org):
        raise WriteBlocked(
            f"This {kind} belongs to organization {object_org}, not the target {target_org}. "
            "Nothing was sent. Pass that organization_id explicitly to change it."
        )


def check_owner(
    plan: WritePlan,
    kind: str,
    object_id: str,
    data: dict[str, Any],
    *,
    dry_run: bool,
    confirm: bool,
) -> None:
    """Block a fetched object of another organization; one that may be global needs ``confirm``.

    An all-zero id is dropped from ``data``, so callers treat it like a missing one.
    """
    keys = [k for k in data if k.lower() == "organizationid"]
    if all(data[key] in (None, "") for key in keys):
        plan.notes.append(
            f"The API returned {kind} {object_id} without an organization id, so its owner "
            "could not be checked against the target organization."
        )
    for key in keys:
        if _org_key(data[key]) == _UNSET_ORG:
            require_confirmation(
                dry_run,
                confirm,
                f"The API returned {kind} {object_id} with an organization id of all zeros, so it "
                "may be global and this write could affect every organization. Changing it",
            )
            del data[key]
            plan.notes.append(
                f"WARNING: the API returned {kind} {object_id} with an organization id of all "
                "zeros. It may be global, so this write could affect every organization. "
                "Check it in the portal before executing."
            )
        else:
            require_same_org(kind, data[key], plan.organization_id)


def require_confirmation(dry_run: bool, confirm: bool, action: str) -> None:
    """Block destructive calls unless the caller passed ``confirm=True``."""
    if dry_run:
        return
    if not confirm:
        raise WriteBlocked(
            f"{action} requires confirm=true in addition to dry_run=false. "
            "Nothing was sent. Re-run with dry_run=false and confirm=true to proceed."
        )


def target_ids(body: Any) -> str | None:
    """Ids of the requests, computers or tags a generated write names, for dry runs and the audit."""
    # Lower-case: the API ignores key case.
    wanted = ("approvalrequestid", "computerid", "maintenancemodeid", "tagid")
    nested = (
        "approvalrequest",
        "approvalrequestdtos",
        "allowedapprovalrequestdtos",
        "deniedapprovalrequestdtos",
        "computerdetaildto",
        "computerdetaildtos",
    )
    found: list[str] = []

    def collect(node: Any) -> None:
        if isinstance(node, list):
            for item in node:
                collect(item)
        elif isinstance(node, dict):

            def named(name: str) -> list[Any]:
                return [v for k, v in node.items() if k.lower() == name]

            for name in nested:
                collect(named(name))
            found.extend(
                str(v) for name in wanted for v in named(name) if v and isinstance(v, (str, int))
            )

    collect(body)
    return ",".join(dict.fromkeys(found)) or None


def require_move_target(body: dict[str, Any]) -> None:
    """Block a computer move unless its destination organization is a GUID that is not zero."""
    targets = [v for k, v in body.items() if k.lower() == "targetorganizationid"] or [None]
    keys = [_org_key(target) for target in targets]
    if not all(isinstance(key, uuid.UUID) and key != _UNSET_ORG for key in keys):
        raise WriteBlocked(
            "targetOrganizationId is missing, all zeros or not a GUID, so the move has no "
            "usable destination. "
            "Nothing was sent."
        )


_END_DATES = ("enddatetime", "maintenanceenddate", "monitoronlydatetime")
_CLOCK_SKEW = timedelta(minutes=5)


def _is_past(value: Any) -> bool:
    """Whether an ISO date is not later than now. Unreadable or unset: False.

    A date without a zone counts only once it is past in every zone, up to 12 hours behind UTC.
    """
    if not re.match(r"\d{4}-\d\d-\d\d", str(value)):  # pydantic also reads plain numbers
        return False
    try:
        when = TypeAdapter(datetime).validate_python(value)
    except ValidationError:
        return False
    if when.year < 2000:  # an unset .NET or Unix date, which may mean "no end"
        return False
    now = datetime.now(UTC)
    if when.tzinfo is None:
        return when.replace(tzinfo=UTC) < now - timedelta(hours=12)
    return when <= now + _CLOCK_SKEW


def may_lower_protection(
    body: dict[str, Any], *, end_date_required: bool = False, check_entries: bool = False
) -> bool:
    """Whether a request to end maintenance, rescan or enable protection could start learning
    or extend a window.

    How the API treats these values is unknown, so anything not clearly harmless counts.
    With ``end_date_required``, a body without ``endDateTime`` counts too: a .NET server
    would likely read it as the unset date. With ``check_entries``, the entries in
    ``computerDetailDtos`` are checked too.
    """
    if end_date_required and not any(key.lower() == "enddatetime" for key in body):
        return True
    for key, value in body.items():
        name = key.lower()
        if name == "enablelearning" and value:
            return True
        if name in _END_DATES and not _is_past(value):
            return True
        if check_entries and name == "computerdetaildtos" and isinstance(value, list):
            if any(isinstance(item, dict) and may_lower_protection(item) for item in value):
                return True
    return False


def audit_log_path() -> Path:
    override = os.getenv(AUDIT_LOG_ENV, "").strip()
    # os.path, not Path.expanduser: that raises on an unknown ~user, and auditing must not.
    return Path(os.path.expanduser(override)) if override else _DEFAULT_AUDIT_LOG


def record_audit(
    *,
    tool: str,
    organization_id: str,
    method: str,
    path: str,
    target_id: str | None,
    outcome: str,
    detail: str | None = None,
    other_organizations: dict[str, list[str]] | None = None,
) -> None:
    """Append one audit line. Failures to write the audit file are logged, never raised."""

    def clean(text: str, limit: int) -> str:
        text = redact(text, get_config().api_key)
        return text if len(text) <= limit else text[:limit] + "..."

    record = {
        "timestamp": datetime.now(UTC).isoformat(timespec="seconds"),
        "tool": tool,
        "organization_id": organization_id,
        "method": method,
        "path": path,
        "target_id": None if target_id is None else clean(target_id, 2000),
        "outcome": outcome,
    }
    if other_organizations:
        record["other_organizations"] = other_organizations
    if detail:
        record["detail"] = clean(detail, 300)
    try:
        log_path = audit_log_path()
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(redact(record, get_config().api_key), default=str) + "\n")
    except OSError as e:  # pragma: no cover - depends on filesystem state
        logger.warning("Could not write audit record to %s: %s", audit_log_path(), e)


def dry_run_result(plan: WritePlan) -> dict[str, Any]:
    """The payload every write tool returns when ``dry_run`` is true."""
    return {
        "dry_run": True,
        "tool": plan.tool,
        "organization_id": plan.organization_id,
        "request_count": len(plan.requests),
        "requests": [r.as_dict() for r in plan.requests],
        "notes": plan.notes
        + ["Nothing was sent. Re-run with dry_run=false to execute these requests."],
    }


def _error_detail(e: ThreatLockerAPIError) -> str:
    """Status plus the vendor's short message; a raw body may echo the request, so it is dropped."""
    has_message = e.body is None or api_message(e.body)
    return f"HTTP {e.status_code}: {e.message[:200]}" if has_message else f"HTTP {e.status_code}"


async def send_one(plan: WritePlan, request: PlannedRequest) -> Any:
    """Send a single planned request and audit the outcome."""
    client = await get_client()
    try:
        result = await client.request(
            request.method,
            request.path,
            organization_id=plan.organization_id,
            params=request.params or None,
            json=request.json,
            is_write=True,
        )
    except ThreatLockerAPIError as e:
        record_audit(
            tool=plan.tool,
            organization_id=plan.organization_id,
            method=request.method,
            path=request.path,
            target_id=request.target_id,
            other_organizations=request.other_organizations,
            # Only a 4xx says the API turned the write down; after anything else it may have landed.
            outcome="error" if 400 <= e.status_code < 500 else "unknown",
            detail=_error_detail(e),
        )
        raise
    except BaseException as e:  # unreadable response or cancelled call: the write may have landed
        record_audit(
            tool=plan.tool,
            organization_id=plan.organization_id,
            method=request.method,
            path=request.path,
            target_id=request.target_id,
            other_organizations=request.other_organizations,
            outcome="unknown",
            detail=f"No usable response ({type(e).__name__}); the change may have been applied",
        )
        raise
    record_audit(
        tool=plan.tool,
        organization_id=plan.organization_id,
        method=request.method,
        path=request.path,
        target_id=request.target_id,
        other_organizations=request.other_organizations,
        outcome="ok",
        detail=request.purpose or None,
    )
    return result


def _partial_failure(plan: WritePlan, done: int, error: Exception) -> str:
    """Error text for a plan that stopped at request number ``done`` (counted from 0)."""

    def listed(requests: list[PlannedRequest]) -> str:
        items = (f"{r.method} {r.path} ({r.purpose}, target {r.target_id})" for r in requests)
        return "; ".join(items) or "none"

    return redact(
        f"Request {done + 1} of {len(plan.requests)} failed: {error}\n"
        f"Completed: {listed(plan.requests[:done])}\n"
        f"Failed: {listed(plan.requests[done : done + 1])}\n"
        f"Not sent: {listed(plan.requests[done + 1 :])}\n"
        "Do not repeat the whole call: the completed requests would be sent again.",
        get_config().api_key,
    )


async def execute_plan(plan: WritePlan, *, dry_run: bool) -> dict[str, Any]:
    """Either describe the plan (dry run) or send every request in order.

    Requests are sent sequentially; the first failure stops the run. In a plan of
    more than one request, the raised error lists which were completed, which one
    failed and which were not sent. Callers that need batching semantics (bulk
    SHA256) implement their own loop on top of :func:`send_one`.
    """
    if dry_run:
        return dry_run_result(plan)
    results = []
    for request in plan.requests:
        try:
            response = await send_one(plan, request)
        except Exception as e:
            if len(plan.requests) == 1:
                raise
            raise RuntimeError(_partial_failure(plan, len(results), e)) from e
        results.append(
            {
                "method": request.method,
                "path": request.path,
                "target_id": request.target_id,
                "purpose": request.purpose or None,
                "response": response,
            }
        )
    return {
        "dry_run": False,
        "tool": plan.tool,
        "organization_id": plan.organization_id,
        "request_count": len(results),
        "results": results,
        "notes": plan.notes,
    }
