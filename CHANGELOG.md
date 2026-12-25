# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.0] - 2026-12-25

### Changed (breaking)
- Python 3.11 or newer is now required. Python 3.10 is no longer supported, because the fixes for the `dnspython` alerts GHSA-vvf4-9x63-8xvv and GHSA-45c3-73f7-pv4m need a release that does not support it. If you are on 3.10, install Python 3.11 or newer, or stay on an earlier version of this server, which does not get these fixes.
- `tag_update` now requires `active` and `tagType`, and `computer_update_for_edit` requires `useProxyServer`. Before, leaving them out sent `false` / `0`, which could switch off a tag or a computer's proxy during an unrelated edit. Read the current values with `tag_get_by_id` / `computer_get_for_edit_by_id` and pass them.
- The server reads `.env` only from the directory it is started in, and only when `THREATLOCKER_API_KEY` is not already set in the environment. Before, it searched upward from the installed package, so a `.env` above the virtual environment or source checkout was found from any directory, and could be combined with a key from the environment. Start the server in the folder that holds the `.env`, and keep all settings in one place.
- `THREATLOCKER_BASE_URL` is now required, as the README says. Before, leaving it unset sent the API key to `https://portalapi.g.threatlocker.com`. The server now stops with an error. Set it to your portal's API address; if you relied on the default, that is `https://portalapi.g.threatlocker.com`.

### Removed
- `requirements.txt`. CI and releases install from `uv.lock`, so nothing tested the file, and its unmarked `pywin32` pin failed to install outside Windows. To work from a checkout, use `uv sync`.

### Fixed
- `scripts/generate_from_spec.py` now exits with an error and writes nothing when the spec lacks an endpoint it expects. Before, it warned, dropped those tools and reported success.
- `approval_request_permit_storage_approval` now sends unset fields as `null`, as its description asks. Before, they were left out of the request, even when passed as `null`. This tool has not been tested against the live API.
- `policy_list`, `application_files_list`, `action_log_search`, `application_add_sha256_bulk` and `application_update` now stop with an error when the API answers with something that holds no list of rows, such as a proxy's HTML page. Before, it was counted as an empty result, so hashes could be planned again as new.
- `policy_list` with `application_id` now returns a note that `search_text`, `include_inactive`, `filter`, `os_type` and `show_all_policies` were not applied, so rows may include disabled or expired policies. Before, they were dropped without a message.
- `policy_set_order` now notes, for each policy, which fields were carried over and which the read did not return and the server will therefore reset, as `policy_update` does.
- When a write of several requests (`application_update`, `policy_set_order`) fails partway, the error now lists which requests were completed, which one failed and which were not sent. Before, it showed only the failure, so repeating the call sent the completed requests again.
- A leading `~` in `THREATLOCKER_AUDIT_LOG` now means your home directory, as the `.env.example` line suggests. Before, the audit lines went to a folder literally named `~` under the current directory.
- Client-side `aggregate_by` in `action_log_search` now reports `truncated: true` when `max_rows` cut rows from the last page, and `false` when the total shows every match was scanned. Before, both could be wrong.
- The README example for pinning a version now pins 0.5.0. It showed 0.2.1, where the 16 generated write tools send at once, without a dry run.
- A `.env` file in the launch directory is now loaded when the package is installed with `uv tool install`, `uvx` or `pip`, as the README says. Before, it was ignored and the server stopped with "THREATLOCKER_API_KEY is required".
- `action_log_search` with `aggregate_by` `sha256`, `fileSize` or `eventTime` now reads the column the API documents (`sha256Hash`, `size`, `dateTime`) instead of returning counts with a null value. When no returned row has the requested column, it now stops with an error that lists the columns that came back.
- The dry run and audit line now name the targets listed in `allowedApprovalRequestDtos` and `deniedApprovalRequestDtos`, and match id keys in any case. Before, such a reject or ignore was audited with `target_id: null`.

### Security
- `maintenance_mode_end_by_id` now needs `confirm=true` with `dry_run=false` when `endDateTime` is left out or null, as it already did for the unset date `0001-01-01`: the server would likely read both the same way.
- `policy_update`, `policy_set_order`, `application_add_sha256_bulk` and `application_update` now need `confirm=true` with `dry_run=false` when the API returns the application or policy with an all-zero organization id, because it may be global. Before, the change was sent first and the warning came with the result. When the API returns no organization id, the result now notes that the owner could not be checked.
- `computer_enable_protection` now needs `confirm=true` with `dry_run=false` when a `maintenanceEndDate` in `computerDetailDtos` is in the future, unreadable or recent without a time zone, and is now labelled destructive, so an MCP client may ask before running it.
- `--transport http` now checks the `Host` and `Origin` of requests that arrive on a loopback address with every supported fastmcp version, and also when bound to `0.0.0.0`. Before, fastmcp older than 4.2.9 (always the case on Python 3.10) checked nothing, so a web page could reach the server through DNS rebinding. A proxy or tunnel on the same machine that forwards its public hostname now gets a `421` until that name is in `FASTMCP_HTTP_ALLOWED_HOSTS`; an explicit `FASTMCP_HTTP_HOST_ORIGIN_PROTECTION` is still honoured. Where the check used to be off, a `FASTMCP_HTTP_ALLOWED_HOSTS` or `FASTMCP_HTTP_ALLOWED_ORIGINS` that was set but ignored is now enforced.

## [0.4.0] - 2026-12-24

### Changed (breaking)
- The 16 generated write tools (computer, approval request, maintenance mode, tag) now have the same safety gate as the application and policy tools. `dry_run` defaults to true, so **existing calls return a preview and change nothing until `dry_run=false` is passed**. Disabling protection, changing maintenance mode, moving a computer to another organization and permitting a request also need `confirm=true`. Executed calls are written to the audit log and return the write result wrapper (`results[].response`) instead of the bare API response. These tools no longer accept `override_organization_id`.
- `computer_update_baseline_rescan` with `enableLearning`, and `computer_update_to_finish_maintenance_mode` / `maintenance_mode_end_by_id` with an end date that is in the future, unreadable, or without a time zone and not more than 12 hours past, also need `confirm=true`: the API might start learning or extend the window.

### Security
- `policy_insert`: `extra_fields` can no longer override the tool's own arguments (enabled flag, scope, action, logging) or set an organization id.
- Audit log: a write that was sent but got an unreadable response (or was cancelled) is now recorded with outcome `unknown` instead of leaving no line. Failed writes store the HTTP status and at most 200 characters of the API's text message, not the whole response body.
- An API key with an embedded line break, control or non-ASCII character is refused at startup; the HTTP library used to quote the key in the error text.
- Application and policy writes are refused when the object the API returns belongs to a different organization than the one targeted. Pass its `organization_id` explicitly.
- Every tool now carries MCP `readOnlyHint` / `destructiveHint` annotations, so clients can tell reads from writes.
- A write is no longer resent after a network error or a 5xx response, because it may already have been applied; the error says so. Reads are still retried, and so is a write turned away with 429.
- The API key, exactly as written, is redacted from API replies, error text, the audit log and the server log (not from HTTP library output at `LOG_LEVEL=DEBUG`). The audit log keeps an API error message only when it is text, and long target ids and labels are cut. The tool result can still show what the API echoes back.
- A redirect answer is now an error instead of a success. For writes, redirects, 5xx responses and network errors are audited as `unknown`, not `error`, because the change may have been applied.
- An application or policy the API returns with an all-zero organization id, in any GUID spelling, is treated as having none, and the result warns that it may be global.
- A write is refused when its body names a different organization as the one being changed. Other organization ids in the body, such as the destination of a computer move, are shown as `other_organizations` in the dry run and the audit log.
- `computer_move_to_other_organization` is refused when `targetOrganizationId` is missing, all zeros or not a GUID.

### CI
- GitHub Actions are pinned to full commit SHAs, the build backend is pinned, and CI installs from a committed `uv.lock`.

## [0.3.0] - 2026-11-22

### Added
- **Application management tools** (`application_list`, `application_files_list`, `application_insert`, `application_update`, `application_add_sha256_bulk`, `application_delete`) wrapping the KB-documented `Application/*` and `ApplicationFile/*` endpoints. File rules are modelled as a list of conditions (full path / process path / created by / cert combinable; hash and SHA256 standalone).
- **Policy management tools** (`policy_list`, `policy_insert`, `policy_update`, `policy_set_order`, `policy_delete`, `policies_deploy`) wrapping `Policy/PolicyGetByParameters`, `PolicyInsert`, `PolicyUpdateById`, `PolicyUpdateForDeleteByIds` and `DeployPolicyQueue/DeployPolicies`.
- **`action_log_search`**: explicit paging with totals from the response headers, `fields` projection, and `aggregate_by` counts (server-side `groupBys` or client-side folder roll-up).
- **Write-safety layer** (`write_safety.py`): `dry_run` defaults to true on every write, explicit `organization_id` required for any non-default org, `confirm=true` required for deploy / delete / rule removal, and a local JSON-lines audit log (`THREATLOCKER_AUDIT_LOG`).

### Changed
- `policy_list` compact rows map the API's `entityTypeId` (1 org, 2 group, 3 computer) to `policyLevel` and `lastMatchDateTime` to `lastMatch`, matching the shape `PolicyGetByParameters` actually returns (verified live against a non-production org).
- `ThreatLockerClient.request` accepts `include_headers=True` to return `(payload, headers)`.
- `scripts/generate_from_spec.py` preserves and registers the hand-written tool modules on regeneration.
- `threatlocker_mcp.__version__` now reads the installed package version instead of a stale hard-coded `0.1.0`.
- Dependency updates: cachetools 7.3.0, a grouped minor/patch batch, and weekly security fixes.

## [0.2.3] - 2026-11-05

0.2.2 went out on PyPI by mistake before testing and was yanked; 0.2.3 is the first stable release of these changes.

### Changed
- Moved to **fastmcp 4** (mcp SDK 2.3). Tool input schemas now carry `additionalProperties: false`, so calls with unexpected arguments are rejected.
- Dependency updates: cryptography 50.0.2, cyclopts 4.25.3, websockets 16.1.1 and a grouped minor/patch batch; pytest allowed up to 9.x.

### CI
- Workflows run with a read-only token by default; jobs that publish get only the grants they need.
- ruff pinned at 0.17.3 with a `ruff format --check` step; the codebase is formatted.
- The release workflow refuses to publish unless the tag matches the `pyproject.toml` version.

## [0.2.2] - 2026-06-25

### Security

- **[High] Pinned `cryptography>=48.0.1`** to address CVE-2026-34180 (out-of-bounds read). Previously resolved to 48.0.0 as a transitive dependency.
- **[Medium] Pinned `idna>=3.15`** to address CVE-2026-45409 (ReDoS). Previously resolved to 3.11 as a transitive dependency.
- Removed hardcoded test credential in `tests/test_client.py`; `api_key` now reads from the `THREATLOCKER_API_KEY` environment variable set at the top of the test module (CWE-547).
- Added path validation in `scripts/generate_from_spec.py`: CLI argument is resolved via `os.path.realpath()` and validated as an existing file before use (CWE-23).
- Added `requirements.txt` (generated via `pip-compile`) to lock transitive dependency versions for reproducible installs.

## [0.2.1] - Initial release baseline

See [GitHub releases](https://github.com/Space-C0wboy/ThreatLocker-MCP/releases) for earlier history.
