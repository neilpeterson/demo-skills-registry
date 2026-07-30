#!/usr/bin/env python3
"""Analyze App Service network configuration and observed HTTP traffic."""

from __future__ import annotations

import argparse
import datetime as dt
import html
import ipaddress
import json
import pathlib
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
import uuid
from collections import defaultdict
from typing import Any, Callable


SKILL_ROOT = pathlib.Path(__file__).resolve().parents[1]
INVENTORY_QUERY_PATH = SKILL_ROOT / "queries" / "app-service-inventory.kql"
HTTP_QUERY_PATH = SKILL_ROOT / "queries" / "app-service-http-profile.kql"
APIM_QUERY_PATH = SKILL_ROOT / "queries" / "apim-network-addresses.kql"
TEMPLATES_ROOT = SKILL_ROOT / "templates"
SERVICE_TAGS_DOWNLOAD_PAGE = (
    "https://www.microsoft.com/en-us/download/confirmation.aspx?id=56519"
)
SERVICE_TAG_DOWNLOAD_PATTERN = re.compile(
    r"https://download\.microsoft\.com/download/[^\"'<> ]+/"
    r"ServiceTags_Public_(\d{8})\.json",
    re.IGNORECASE,
)
MAX_DOWNLOAD_PAGE_BYTES = 5 * 1024 * 1024
MAX_SERVICE_TAG_BYTES = 100 * 1024 * 1024

SPAM_PATH_PATTERN = re.compile(
    r"(?i)(?:"
    r"/\.env(?:$|/)|/\.git(?:$|/)|/wp-admin(?:$|/)|/wp-login\.php|"
    r"/xmlrpc\.php|/phpmyadmin(?:$|/)|/vendor/phpunit|/cgi-bin(?:$|/)|"
    r"/actuator(?:$|/)|/boaform(?:$|/)|/hnap1(?:$|/)|"
    r"/server-status(?:$|/)|/autodiscover/autodiscover\.xml|"
    r"\.(?:php|asp|aspx)\?.*(?:cmd|exec)="
    r")"
)
SPAM_AGENT_PATTERN = re.compile(
    r"(?i)(?:sqlmap|nikto|masscan|zgrab|nmap|nuclei|acunetix|nessus|"
    r"dirbuster|gobuster|wpscan|internetmeasurement|securityscan)"
)
SUPPORTED_RULE_FIELDS = (
    "ipAddress",
    "action",
    "tag",
    "priority",
    "name",
    "description",
    "headers",
    "ignoreMissingVnetServiceEndpoint",
    "subnetMask",
    "vnetSubnetResourceId",
    "vnetTrafficTag",
    "subnetTrafficTag",
)


class ToolError(RuntimeError):
    """A user-actionable deterministic tool failure."""


def normalize_subscriptions(values: list[str] | None) -> list[str]:
    normalized = []
    for value in values or []:
        try:
            normalized.append(str(uuid.UUID(value)))
        except ValueError as exc:
            raise ToolError(f"Invalid subscription ID: {value}") from exc
    return sorted(set(normalized))


def current_subscription_id(
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> str:
    payload = run_json(
        [
            "az",
            "account",
            "show",
            "--output",
            "json",
            "--only-show-errors",
        ],
        runner,
    )
    if not isinstance(payload, dict):
        raise ToolError("Azure CLI did not return the current subscription.")
    raw_subscription_id = str(payload.get("id") or "").strip()
    try:
        return str(uuid.UUID(raw_subscription_id))
    except ValueError as exc:
        raise ToolError(
            "Azure CLI returned an invalid current subscription ID."
        ) from exc


def resolve_subscription_access(
    subscription_ids: list[str],
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> list[dict[str, Any]]:
    results = []
    for subscription_id in subscription_ids:
        try:
            run_json(
                [
                    "az",
                    "graph",
                    "query",
                    "--graph-query",
                    "Resources | project id | take 1",
                    "--subscriptions",
                    subscription_id,
                    "--first",
                    "1",
                    "--output",
                    "json",
                    "--only-show-errors",
                ],
                runner,
            )
            results.append(
                {
                    "subscription_id": subscription_id,
                    "accessible": True,
                    "details": "Azure Resource Graph query succeeded.",
                }
            )
        except ToolError as exc:
            results.append(
                {
                    "subscription_id": subscription_id,
                    "accessible": False,
                    "details": f"Azure Resource Graph query failed: {exc}",
                }
            )
    return results


def run_command(
    command: list[str],
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> str:
    try:
        result = runner(command, check=True, capture_output=True, text=True)
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or "Azure CLI command failed.").strip()
        raise ToolError(detail) from exc
    return result.stdout


def run_json(
    command: list[str],
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> Any:
    output = run_command(command, runner)
    try:
        return json.loads(output)
    except json.JSONDecodeError as exc:
        raise ToolError(f"Command returned invalid JSON: {' '.join(command[:3])}") from exc


def ensure_extension(
    name: str,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> None:
    try:
        run_command(
            [
                "az",
                "extension",
                "show",
                "--name",
                name,
                "--output",
                "none",
                "--only-show-errors",
            ],
            runner,
        )
    except ToolError as exc:
        raise ToolError(
            f"Azure CLI extension '{name}' is required. "
            f"Install it explicitly with 'az extension add --name {name}'."
        ) from exc


def run_resource_graph_query(
    query_path: pathlib.Path,
    subscription_ids: list[str],
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> list[dict[str, Any]]:
    ensure_extension("resource-graph", runner)
    query = query_path.read_text(encoding="utf-8")
    records: list[dict[str, Any]] = []
    skip_token: str | None = None
    seen_tokens: set[str] = set()

    while True:
        command = [
            "az",
            "graph",
            "query",
            "--graph-query",
            query,
            "--first",
            "1000",
            "--output",
            "json",
            "--only-show-errors",
        ]
        if subscription_ids:
            command.extend(["--subscriptions", *subscription_ids])
        if skip_token:
            command.extend(["--skip-token", skip_token])

        payload = run_json(command, runner)
        page = payload.get("data") if isinstance(payload, dict) else None
        if not isinstance(page, list) or not all(isinstance(item, dict) for item in page):
            raise ToolError("Azure Resource Graph response did not contain valid resource data.")
        records.extend(page)

        next_token = payload.get("skip_token") or payload.get("skipToken")
        if not next_token:
            break
        if not isinstance(next_token, str) or next_token in seen_tokens:
            raise ToolError("Azure Resource Graph returned an invalid pagination token.")
        seen_tokens.add(next_token)
        skip_token = next_token

    return records


def inventory_apps(
    subscription_ids: list[str],
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> list[dict[str, Any]]:
    return run_resource_graph_query(INVENTORY_QUERY_PATH, subscription_ids, runner)


def inventory_apim_networks(
    subscription_ids: list[str],
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> list[dict[str, Any]]:
    return run_resource_graph_query(APIM_QUERY_PATH, subscription_ids, runner)


def get_access_restrictions(
    resource_id: str,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> dict[str, Any]:
    payload = run_json(
        [
            "az",
            "webapp",
            "config",
            "access-restriction",
            "show",
            "--ids",
            resource_id,
            "--output",
            "json",
            "--only-show-errors",
        ],
        runner,
    )
    if not isinstance(payload, dict):
        raise ToolError(f"Invalid access restriction response for {resource_id}.")
    return payload


def get_diagnostic_settings(
    resource_id: str,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> list[dict[str, Any]]:
    payload = run_json(
        [
            "az",
            "monitor",
            "diagnostic-settings",
            "list",
            "--resource",
            resource_id,
            "--output",
            "json",
            "--only-show-errors",
        ],
        runner,
    )
    if isinstance(payload, dict):
        payload = payload.get("value")
    if not isinstance(payload, list) or not all(isinstance(item, dict) for item in payload):
        raise ToolError(f"Invalid diagnostic settings response for {resource_id}.")
    return payload


def analyze_diagnostic_settings(settings: list[dict[str, Any]]) -> dict[str, Any]:
    http_logging_enabled = False
    workspace_ids: set[str] = set()
    workspace_queries: set[str] = set()
    setting_summaries = []

    for setting in settings:
        logs = setting.get("logs") or []
        enabled_categories = []
        setting_has_http_logs = False
        for log in logs:
            if not isinstance(log, dict) or not log.get("enabled"):
                continue
            category = log.get("category") or log.get("categoryGroup")
            if category:
                enabled_categories.append(str(category))
            if category in ("AppServiceHTTPLogs", "allLogs"):
                http_logging_enabled = True
                setting_has_http_logs = True

        workspace_id = setting.get("workspaceId")
        if setting_has_http_logs and isinstance(workspace_id, str) and workspace_id:
            normalized_workspace_id = workspace_id.lower()
            workspace_ids.add(normalized_workspace_id)
            workspace_queries.add(normalized_workspace_id)
        setting_summaries.append(
            {
                "name": setting.get("name"),
                "enabled_log_categories": sorted(enabled_categories),
                "workspace_id": workspace_id,
                "log_analytics_destination_type": setting.get(
                    "logAnalyticsDestinationType"
                ),
                "storage_account_id": setting.get("storageAccountId"),
                "event_hub_authorization_rule_id": setting.get(
                    "eventHubAuthorizationRuleId"
                ),
            }
        )

    return {
        "http_logging_enabled": http_logging_enabled,
        "log_analytics_enabled": http_logging_enabled and bool(workspace_ids),
        "workspace_ids": sorted(workspace_ids),
        "workspace_queries": sorted(workspace_queries),
        "settings": setting_summaries,
    }


def get_workspace_customer_id(
    workspace_resource_id: str,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> str:
    customer_id = run_command(
        [
            "az",
            "monitor",
            "log-analytics",
            "workspace",
            "show",
            "--ids",
            workspace_resource_id,
            "--query",
            "customerId",
            "--output",
            "tsv",
            "--only-show-errors",
        ],
        runner,
    ).strip()
    try:
        return str(uuid.UUID(customer_id))
    except ValueError as exc:
        raise ToolError(
            f"Workspace returned an invalid customer ID: {workspace_resource_id}"
        ) from exc


def build_http_query(resource_ids: list[str]) -> str:
    template = HTTP_QUERY_PATH.read_text(encoding="utf-8")
    return template.replace("__APP_RESOURCE_IDS__", json.dumps(resource_ids))


def parse_log_analytics_rows(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        if not all(isinstance(item, dict) for item in payload):
            raise ToolError("Log Analytics returned an invalid record list.")
        return payload

    if not isinstance(payload, dict):
        raise ToolError("Log Analytics returned an invalid response.")
    if isinstance(payload.get("data"), list):
        data = payload["data"]
        if not all(isinstance(item, dict) for item in data):
            raise ToolError("Log Analytics returned an invalid data array.")
        return data

    tables = payload.get("tables") or payload.get("Tables")
    if not isinstance(tables, list) or not tables:
        raise ToolError("Log Analytics response did not contain a result table.")
    table = tables[0]
    columns = table.get("columns") or table.get("Columns")
    rows = table.get("rows") or table.get("Rows")
    if not isinstance(columns, list) or not isinstance(rows, list):
        raise ToolError("Log Analytics result table has an invalid shape.")

    names = []
    for column in columns:
        if isinstance(column, str):
            names.append(column)
        elif isinstance(column, dict):
            names.append(column.get("name") or column.get("ColumnName"))
        else:
            names.append(None)
    if not all(isinstance(name, str) and name for name in names):
        raise ToolError("Log Analytics returned an invalid column definition.")

    parsed = []
    for row in rows:
        if not isinstance(row, list) or len(row) != len(names):
            raise ToolError("Log Analytics returned a row with an unexpected shape.")
        parsed.append(dict(zip(names, row)))
    return parsed


def query_workspace(
    workspace_customer_id: str,
    resource_ids: list[str],
    days: int,
    token: str,
) -> list[dict[str, Any]]:
    query = build_http_query(resource_ids)
    request = urllib.request.Request(
        f"https://api.loganalytics.io/v1/workspaces/{workspace_customer_id}/query",
        data=json.dumps({"query": query, "timespan": f"P{days}D"}).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=300) as response:
            payload = json.load(response)
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise ToolError(
            f"Log Analytics query failed with HTTP {exc.code}: {detail}"
        ) from exc
    except urllib.error.URLError as exc:
        raise ToolError(f"Log Analytics connection failed: {exc.reason}") from exc
    except json.JSONDecodeError as exc:
        raise ToolError("Log Analytics returned invalid JSON.") from exc

    if isinstance(payload, dict) and payload.get("error"):
        error = payload["error"]
        raise ToolError(
            "Log Analytics returned incomplete or failed results: "
            + json.dumps(error, sort_keys=True)
        )
    return parse_log_analytics_rows(payload)


def get_access_token(
    resource: str,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> str:
    token = run_command(
        [
            "az",
            "account",
            "get-access-token",
            "--resource",
            resource,
            "--query",
            "accessToken",
            "--output",
            "tsv",
            "--only-show-errors",
        ],
        runner,
    ).strip()
    if not token:
        raise ToolError(f"Azure CLI returned an empty token for {resource}.")
    return token


def row_value(row: dict[str, Any], name: str, default: Any = None) -> Any:
    target = name.lower()
    for key, value in row.items():
        if key.lower() == target:
            return value
    return default


def integer_value(row: dict[str, Any], name: str) -> int:
    value = row_value(row, name, 0)
    try:
        return int(value or 0)
    except (TypeError, ValueError) as exc:
        raise ToolError(f"Log Analytics returned invalid {name}: {value}") from exc


def status_code_counts(row: dict[str, Any]) -> dict[str, int]:
    value = row_value(row, "status_code_counts", {})
    if value in (None, ""):
        return {}
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError as exc:
            raise ToolError(
                "Log Analytics returned invalid status_code_counts JSON."
            ) from exc
    if not isinstance(value, dict):
        raise ToolError("Log Analytics returned invalid status_code_counts.")

    normalized = {}
    for status_code, count in value.items():
        try:
            normalized[str(int(status_code))] = int(count)
        except (TypeError, ValueError) as exc:
            raise ToolError(
                f"Log Analytics returned an invalid status-code count: "
                f"{status_code}={count}"
            ) from exc
    return normalized


def user_agent_bucket(value: Any) -> str:
    user_agent = str(value or "").strip()
    if not user_agent:
        return "(empty)"
    if SPAM_AGENT_PATTERN.search(user_agent):
        return "Known scanner"

    lowered = user_agent.lower()
    if re.search(r"(?:bot|crawler|spider|slurp|bingpreview)", lowered):
        return "Bot or crawler"
    if "edg/" in lowered or "edgios/" in lowered or "edga/" in lowered:
        return "Microsoft Edge"
    if "opr/" in lowered or "opera/" in lowered:
        return "Opera"
    if "chrome/" in lowered or "crios/" in lowered:
        return "Google Chrome"
    if "firefox/" in lowered or "fxios/" in lowered:
        return "Mozilla Firefox"
    if "safari/" in lowered and (
        "version/" in lowered or "mobile/" in lowered
    ):
        return "Apple Safari"
    if "msie " in lowered or "trident/" in lowered:
        return "Internet Explorer"
    if "postmanruntime/" in lowered:
        return "Postman"
    if "curl/" in lowered:
        return "curl"
    if "python-requests/" in lowered or "aiohttp/" in lowered:
        return "Python HTTP client"
    if "go-http-client/" in lowered:
        return "Go HTTP client"
    if "okhttp/" in lowered:
        return "OkHttp"
    if user_agent.startswith("Mozilla/"):
        return "Mozilla-compatible client"
    return user_agent


def spam_reasons(row: dict[str, Any]) -> list[str]:
    reasons = []
    path = str(row_value(row, "request_path", ""))
    user_agent = str(row_value(row, "user_agent", ""))
    requests = integer_value(row, "request_count")
    client_errors = integer_value(row, "client_error_requests")
    successes = integer_value(row, "successful_requests")

    if SPAM_PATH_PATTERN.search(path):
        reasons.append("known_scan_path")
    if SPAM_AGENT_PATTERN.search(user_agent):
        reasons.append("known_scanner_user_agent")
    if requests >= 5 and successes == 0 and client_errors / requests >= 0.9:
        reasons.append("high_client_error_ratio")
    return reasons


def normalize_source_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    candidate = value.strip()
    if not candidate:
        return None
    if candidate.startswith("[") and "]" in candidate:
        candidate = candidate[1 : candidate.index("]")]
    elif candidate.count(":") == 1 and "." in candidate:
        candidate = candidate.rsplit(":", 1)[0]
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


def normalize_network_value(value: Any) -> str:
    text = str(value or "").strip()
    try:
        return str(ipaddress.ip_network(text, strict=False))
    except ValueError:
        return text.casefold()


def read_url(
    url: str,
    maximum_bytes: int,
    timeout: int = 60,
) -> bytes:
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/json,text/html;q=0.9,*/*;q=0.8",
            "User-Agent": "app-service-public-access-analysis/1.0",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            content = response.read(maximum_bytes + 1)
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError) as exc:
        raise ToolError(f"Could not download {url}: {exc}") from exc
    if len(content) > maximum_bytes:
        raise ToolError(f"Download exceeded the {maximum_bytes}-byte limit: {url}")
    return content


def service_tag_download_url(page_content: str) -> str:
    normalized = (
        html.unescape(page_content)
        .replace("\\u002F", "/")
        .replace("\\u002f", "/")
        .replace("\\/", "/")
    )
    matches = SERVICE_TAG_DOWNLOAD_PATTERN.findall(normalized)
    if not matches:
        raise ToolError(
            "The official Microsoft Download Center page did not expose a "
            "ServiceTags_Public_YYYYMMDD.json URL."
        )
    latest_date = max(matches)
    url_match = re.search(
        r"https://download\.microsoft\.com/download/[^\"'<> ]+/"
        rf"ServiceTags_Public_{latest_date}\.json",
        normalized,
        re.IGNORECASE,
    )
    if not url_match:
        raise ToolError("Could not resolve the latest Azure service-tag download URL.")
    return url_match.group(0)


def build_service_tag_index(
    payload: dict[str, Any],
) -> tuple[dict[int, dict[int, dict[int, list[dict[str, Any]]]]], int]:
    values = payload.get("values")
    if not isinstance(values, list):
        raise ToolError("Azure service-tag JSON did not contain a values array.")

    index: dict[int, dict[int, dict[int, list[dict[str, Any]]]]] = {
        4: defaultdict(lambda: defaultdict(list)),
        6: defaultdict(lambda: defaultdict(list)),
    }
    prefix_count = 0
    for value in values:
        if not isinstance(value, dict):
            continue
        properties = value.get("properties")
        if not isinstance(properties, dict):
            continue
        prefixes = properties.get("addressPrefixes")
        if not isinstance(prefixes, list):
            continue
        for raw_prefix in prefixes:
            try:
                network = ipaddress.ip_network(str(raw_prefix), strict=False)
            except ValueError:
                continue
            match = {
                "service_tag": str(value.get("name") or value.get("id") or ""),
                "service_tag_id": str(value.get("id") or ""),
                "region": str(properties.get("region") or ""),
                "system_service": str(properties.get("systemService") or ""),
                "address_prefix": str(network),
            }
            bucket = index[network.version][network.prefixlen][
                int(network.network_address)
            ]
            if match not in bucket:
                bucket.append(match)
                prefix_count += 1
    if prefix_count == 0:
        raise ToolError("Azure service-tag JSON contained no valid address prefixes.")
    return index, prefix_count


def download_service_tag_index() -> tuple[
    dict[int, dict[int, dict[int, list[dict[str, Any]]]]],
    dict[str, Any],
]:
    page = read_url(SERVICE_TAGS_DOWNLOAD_PAGE, MAX_DOWNLOAD_PAGE_BYTES).decode(
        "utf-8", errors="replace"
    )
    download_url = service_tag_download_url(page)
    try:
        payload = json.loads(
            read_url(download_url, MAX_SERVICE_TAG_BYTES, timeout=120).decode("utf-8")
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ToolError("Azure service-tag download was not valid JSON.") from exc
    if not isinstance(payload, dict):
        raise ToolError("Azure service-tag download must contain a JSON object.")
    index, prefix_count = build_service_tag_index(payload)
    return index, {
        "status": "available",
        "source_page": SERVICE_TAGS_DOWNLOAD_PAGE,
        "download_url": download_url,
        "cloud": str(payload.get("cloud") or ""),
        "change_number": payload.get("changeNumber"),
        "service_tag_count": len(payload.get("values") or []),
        "address_prefix_count": prefix_count,
    }


def match_service_tags(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
    index: dict[int, dict[int, dict[int, list[dict[str, Any]]]]],
) -> list[dict[str, Any]]:
    family_index = index.get(address.version, {})
    address_value = int(address)
    max_prefix = address.max_prefixlen
    matches = []
    for prefix_length in sorted(family_index, reverse=True):
        shift = max_prefix - prefix_length
        network_value = (address_value >> shift) << shift if shift else address_value
        for match in family_index[prefix_length].get(network_value, []):
            if match not in matches:
                matches.append(match)
    return matches


def build_apim_address_index(
    apim_resources: list[dict[str, Any]]
) -> dict[str, list[dict[str, Any]]]:
    index: dict[str, list[dict[str, Any]]] = defaultdict(list)

    def add_addresses(
        resource: dict[str, Any],
        values: Any,
        address_type: str,
        location: str | None = None,
    ) -> None:
        if not isinstance(values, list):
            return
        for value in values:
            address = normalize_source_ip(str(value))
            if not address:
                continue
            evidence = {
                "type": "apim_exact_address_match",
                "apim_resource_id": resource.get("resource_id"),
                "apim_name": resource.get("name"),
                "address_type": address_type,
                "location": location,
            }
            if evidence not in index[str(address)]:
                index[str(address)].append(evidence)

    for resource in apim_resources:
        add_addresses(resource, resource.get("public_ip_addresses"), "public")
        add_addresses(resource, resource.get("private_ip_addresses"), "private")
        additional_locations = resource.get("additional_locations") or []
        if not isinstance(additional_locations, list):
            continue
        for location in additional_locations:
            if not isinstance(location, dict):
                continue
            location_name = location.get("location")
            add_addresses(
                resource,
                location.get("publicIPAddresses"),
                "additional_location_public",
                location_name,
            )
            add_addresses(
                resource,
                location.get("privateIPAddresses"),
                "additional_location_private",
                location_name,
            )
    return index


def classify_azure_service_tag_matches(
    matches: list[dict[str, Any]],
) -> str:
    if not matches:
        return "Not identified as Azure"
    system_services = sorted(
        {
            str(match.get("system_service") or "").strip()
            for match in matches
            if str(match.get("system_service") or "").strip()
        }
    )
    if system_services:
        return "Azure service tag: " + ", ".join(system_services)
    return "Azure with unspecified source"


def add_source_attribution(
    traffic: dict[str, Any],
    apim_address_index: dict[str, list[dict[str, Any]]],
    service_tag_index: (
        dict[int, dict[int, dict[int, list[dict[str, Any]]]]] | None
    ) = None,
) -> None:
    for collection_name in (
        "source_profiles",
        "request_profiles",
        "allowlist_candidates",
    ):
        for item in traffic[collection_name]:
            address = normalize_source_ip(str(item.get("source_ip", "")))
            matches = apim_address_index.get(str(address), []) if address else []
            service_tag_matches = (
                match_service_tags(address, service_tag_index)
                if address and service_tag_index
                else []
            )
            item["origin_matches"] = matches
            item["origin_status"] = (
                "exact_apim_address_match" if matches else "unattributed"
            )
            item["azure_service_tag_matches"] = service_tag_matches
            item["is_azure_service_tag_address"] = bool(service_tag_matches)
            item["azure_source_classification"] = (
                classify_azure_service_tag_matches(service_tag_matches)
            )


def profile_traffic(
    rows: list[dict[str, Any]],
    minimum_requests: int,
    maximum_spam_ratio: float,
) -> dict[str, Any]:
    normalized_rows = []
    source_stats: dict[str, dict[str, Any]] = defaultdict(
        lambda: {
            "request_count": 0,
            "successful_requests": 0,
            "non_scan_successful_requests": 0,
            "client_error_requests": 0,
            "server_error_requests": 0,
            "spam_requests": 0,
            "paths": set(),
            "methods": set(),
            "hosts": set(),
            "user_agents": set(),
            "user_agent_profiles": defaultdict(
                lambda: {"request_count": 0, "spam_requests": 0}
            ),
            "referers": set(),
            "path_profiles": defaultdict(
                lambda: {
                    "request_count": 0,
                    "successful_requests": 0,
                    "client_error_requests": 0,
                    "server_error_requests": 0,
                    "spam_requests": 0,
                    "methods": set(),
                    "hosts": set(),
                    "user_agents": set(),
                    "referers": set(),
                    "status_code_counts": defaultdict(int),
                    "spam_reasons": set(),
                }
            ),
            "first_seen": None,
            "last_seen": None,
        }
    )

    for row in rows:
        requests = integer_value(row, "request_count")
        successes = integer_value(row, "successful_requests")
        reasons = spam_reasons(row)
        is_spam = bool(reasons)
        raw_source_ip = str(row_value(row, "source_ip", "")).strip()
        address = normalize_source_ip(raw_source_ip)
        source_ip = str(address) if address else raw_source_ip
        request_path = str(row_value(row, "request_path", ""))
        normalized = {
            "source_ip": source_ip,
            "request_path": request_path,
            "method": row_value(row, "method"),
            "host": row_value(row, "host"),
            "user_agent": row_value(row, "user_agent"),
            "referer": row_value(row, "referer"),
            "request_count": requests,
            "successful_requests": successes,
            "client_error_requests": integer_value(row, "client_error_requests"),
            "server_error_requests": integer_value(row, "server_error_requests"),
            "first_seen": row_value(row, "first_seen"),
            "last_seen": row_value(row, "last_seen"),
            "status_code_counts": status_code_counts(row),
            "likely_spam": is_spam,
            "spam_reasons": reasons,
        }
        normalized_rows.append(normalized)

        stats = source_stats[source_ip]
        stats["request_count"] += requests
        stats["successful_requests"] += successes
        if "known_scan_path" not in reasons:
            stats["non_scan_successful_requests"] += successes
        stats["client_error_requests"] += normalized["client_error_requests"]
        stats["server_error_requests"] += normalized["server_error_requests"]
        stats["spam_requests"] += requests if is_spam else 0
        agent_bucket = user_agent_bucket(normalized["user_agent"])
        agent_profile = stats["user_agent_profiles"][agent_bucket]
        agent_profile["request_count"] += requests
        agent_profile["spam_requests"] += requests if is_spam else 0
        if request_path:
            stats["paths"].add(request_path)
        for field, key in (
            ("method", "methods"),
            ("host", "hosts"),
            ("user_agent", "user_agents"),
            ("referer", "referers"),
        ):
            value = normalized[field]
            if value:
                stats[key].add(str(value))

        path_key = request_path or "(empty path)"
        path_profile = stats["path_profiles"][path_key]
        path_profile["request_count"] += requests
        path_profile["successful_requests"] += successes
        path_profile["client_error_requests"] += normalized[
            "client_error_requests"
        ]
        path_profile["server_error_requests"] += normalized[
            "server_error_requests"
        ]
        path_profile["spam_requests"] += requests if is_spam else 0
        for field, key in (
            ("method", "methods"),
            ("host", "hosts"),
            ("user_agent", "user_agents"),
            ("referer", "referers"),
        ):
            value = normalized[field]
            if value:
                path_profile[key].add(str(value))
        for status_code, count in normalized["status_code_counts"].items():
            path_profile["status_code_counts"][status_code] += count
        path_profile["spam_reasons"].update(reasons)
        first_seen = normalized["first_seen"]
        last_seen = normalized["last_seen"]
        if first_seen and (not stats["first_seen"] or first_seen < stats["first_seen"]):
            stats["first_seen"] = first_seen
        if last_seen and (not stats["last_seen"] or last_seen > stats["last_seen"]):
            stats["last_seen"] = last_seen

    candidates = []
    source_profiles = []
    for source_ip, stats in source_stats.items():
        requests = stats["request_count"]
        spam_ratio = stats["spam_requests"] / requests if requests else 1.0
        address = normalize_source_ip(source_ip)
        public_address = bool(address and address.is_global)
        profile = {
            "source_ip": source_ip,
            "request_count": requests,
            "successful_requests": stats["successful_requests"],
            "non_scan_successful_requests": stats[
                "non_scan_successful_requests"
            ],
            "client_error_requests": stats["client_error_requests"],
            "server_error_requests": stats["server_error_requests"],
            "spam_requests": stats["spam_requests"],
            "spam_ratio": round(spam_ratio, 4),
            "distinct_paths": len(stats["paths"]),
            "methods": sorted(stats["methods"]),
            "hosts": sorted(stats["hosts"]),
            "user_agents": sorted(stats["user_agents"]),
            "user_agent_profiles": [
                {
                    "bucket": agent_bucket,
                    "request_count": agent_stats["request_count"],
                    "spam_requests": agent_stats["spam_requests"],
                    "classification": (
                        "scanner"
                        if agent_bucket == "Known scanner"
                        else "client"
                    ),
                }
                for agent_bucket, agent_stats in sorted(
                    stats["user_agent_profiles"].items(),
                    key=lambda item: (-item[1]["request_count"], item[0]),
                )
            ],
            "referers": sorted(stats["referers"]),
            "paths": [
                {
                    "request_path": path,
                    "request_count": path_stats["request_count"],
                    "successful_requests": path_stats["successful_requests"],
                    "client_error_requests": path_stats[
                        "client_error_requests"
                    ],
                    "server_error_requests": path_stats[
                        "server_error_requests"
                    ],
                    "spam_requests": path_stats["spam_requests"],
                    "methods": sorted(path_stats["methods"]),
                    "hosts": sorted(path_stats["hosts"]),
                    "user_agents": sorted(path_stats["user_agents"]),
                    "referers": sorted(path_stats["referers"]),
                    "status_code_counts": dict(
                        sorted(
                            path_stats["status_code_counts"].items(),
                            key=lambda item: int(item[0]),
                        )
                    ),
                    "spam_reasons": sorted(path_stats["spam_reasons"]),
                }
                for path, path_stats in sorted(
                    stats["path_profiles"].items(),
                    key=lambda item: (-item[1]["request_count"], item[0]),
                )
            ],
            "first_seen": stats["first_seen"],
            "last_seen": stats["last_seen"],
            "is_public_ip": public_address,
            "allowlist_candidate": False,
        }
        source_profiles.append(profile)

        if (
            public_address
            and stats["non_scan_successful_requests"] >= minimum_requests
            and spam_ratio <= maximum_spam_ratio
        ):
            profile["allowlist_candidate"] = True
            prefix = 32 if address.version == 4 else 128
            candidates.append(
                {
                    **profile,
                    "cidr": f"{address}/{prefix}",
                    "confidence": "candidate",
                    "reason": (
                        "Observed enough successful traffic to paths not identified as "
                        "known scan targets."
                    ),
                    "origin_matches": [],
                    "origin_status": "unattributed",
                }
            )

    source_profiles.sort(key=lambda item: (-item["request_count"], item["source_ip"]))
    candidates.sort(key=lambda item: (-item["request_count"], item["source_ip"]))
    normalized_rows.sort(
        key=lambda item: (-item["request_count"], item["source_ip"], item["request_path"])
    )
    total_requests = sum(item["request_count"] for item in normalized_rows)
    spam_requests = sum(
        item["request_count"] for item in normalized_rows if item["likely_spam"]
    )
    return {
        "request_count": total_requests,
        "likely_spam_requests": spam_requests,
        "retained_requests": total_requests - spam_requests,
        "source_profiles": source_profiles,
        "request_profiles": normalized_rows,
        "allowlist_candidates": candidates,
    }


def normalize_existing_rules(access: dict[str, Any]) -> list[dict[str, Any]]:
    rules = access.get("ipSecurityRestrictions") or []
    normalized = []
    for rule in rules:
        if not isinstance(rule, dict):
            raise ToolError("Access restrictions contain a non-object rule.")
        unknown_fields = {
            key
            for key, value in rule.items()
            if key not in SUPPORTED_RULE_FIELDS and value is not None
        }
        if unknown_fields:
            raise ToolError(
                "Access restriction cannot be preserved losslessly; unsupported fields: "
                + ", ".join(sorted(unknown_fields))
            )
        item = {
            key: rule[key]
            for key in SUPPORTED_RULE_FIELDS
            if key in rule and rule[key] is not None
        }
        if item:
            normalized.append(item)
    return normalized


def candidate_rules(
    existing_rules: list[dict[str, Any]], candidates: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    existing_addresses = {
        normalize_network_value(rule.get("ipAddress")) for rule in existing_rules
    }
    used_priorities = {
        int(rule["priority"])
        for rule in existing_rules
        if str(rule.get("priority", "")).isdigit()
    }
    deny_priorities = [
        int(rule["priority"])
        for rule in existing_rules
        if str(rule.get("action", "")).lower() == "deny"
        and str(rule.get("priority", "")).isdigit()
    ]
    deny_limit = min(deny_priorities) if deny_priorities else 2147483647
    priority = 100 if deny_limit > 100 else 1
    additions = []
    for index, candidate in enumerate(candidates, start=1):
        cidr = candidate["cidr"]
        if normalize_network_value(cidr) in existing_addresses:
            continue
        while priority in used_priorities and priority < deny_limit:
            priority += 1
        if priority >= deny_limit:
            raise ToolError(
                "No candidate-rule priority is available before an existing deny rule."
            )
        additions.append(
            {
                "ipAddress": cidr,
                "action": "Allow",
                "priority": priority,
                "name": f"ObservedTraffic{index:03d}",
                "description": (
                    "Generated review candidate from observed HTTP traffic."
                    + (
                        " Exact APIM address match: "
                        + ", ".join(
                            sorted(
                                {
                                    str(match.get("apim_name"))
                                    for match in candidate.get(
                                        "origin_matches", []
                                    )
                                    if match.get("apim_name")
                                }
                            )
                        )
                        if candidate.get("origin_matches")
                        else ""
                    )
                ),
            }
        )
        used_priorities.add(priority)
        priority += 1
    return additions


def split_site_and_slot(app: dict[str, Any]) -> tuple[str, str | None]:
    resource_type = str(app.get("resource_type", "")).lower()
    resource_id = str(app.get("resource_id", ""))
    if resource_type == "microsoft.web/sites/slots":
        parts = resource_id.strip("/").split("/")
        try:
            sites_index = [part.lower() for part in parts].index("sites")
            return parts[sites_index + 1], parts[sites_index + 3]
        except (ValueError, IndexError) as exc:
            raise ToolError(f"Could not parse App Service slot ID: {resource_id}") from exc
    return str(app.get("name", "")), None


def safe_file_name(value: str) -> str:
    result = re.sub(r"[^a-zA-Z0-9._-]+", "-", value).strip("-")
    return result or "app-service"


def unique_file_name(
    base_name: str, extension: str, used_names: set[str]
) -> str:
    stem = safe_file_name(base_name)
    candidate = f"{stem}{extension}"
    suffix = 2
    while candidate in used_names:
        candidate = f"{stem}-{suffix}{extension}"
        suffix += 1
    used_names.add(candidate)
    return candidate


def bicep_string(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def bicep_property_name(value: str) -> str:
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", value):
        return value
    return bicep_string(value)


def bicep_literal(value: Any, indent: int = 0) -> list[str]:
    padding = " " * indent
    if value is None:
        return [padding + "null"]
    if isinstance(value, bool):
        return [padding + str(value).lower()]
    if isinstance(value, (int, float)):
        return [padding + str(value)]
    if isinstance(value, str):
        return [padding + bicep_string(value)]
    if isinstance(value, list):
        if not value:
            return [padding + "[]"]
        lines = [padding + "["]
        for item in value:
            lines.extend(bicep_literal(item, indent + 2))
        lines.append(padding + "]")
        return lines
    if isinstance(value, dict):
        if not value:
            return [padding + "{}"]
        lines = [padding + "{"]
        for key, item in value.items():
            item_lines = bicep_literal(item, indent + 2)
            item_padding = " " * (indent + 2)
            lines.append(
                f"{item_padding}{bicep_property_name(str(key))}: "
                f"{item_lines[0][len(item_padding):]}"
            )
            lines.extend(item_lines[1:])
        lines.append(padding + "}")
        return lines
    raise ToolError(f"Unsupported Bicep value type: {type(value).__name__}")


def render_bicepparam(app: dict[str, Any]) -> str:
    app_name, slot_name = split_site_and_slot(app)
    restrictions = app["access_restrictions"]
    rules = restrictions["existing_rules"] + restrictions["candidate_rules"]
    rule_lines = bicep_literal(rules)
    lines = [
        "using '../main.bicep'",
        "",
        f"param appName = {bicep_string(app_name)}",
        f"param slotName = {bicep_string(slot_name or '')}",
        f"param ipSecurityRestrictions = {rule_lines[0].lstrip()}",
    ]
    lines.extend(rule_lines[1:])
    lines.append("")
    return "\n".join(lines)


def write_bicep_artifacts(output_dir: pathlib.Path, apps: list[dict[str, Any]]) -> None:
    deployment_dir = output_dir / "bicep-deployment"
    parameters_dir = deployment_dir / "bicep-params"
    parameters_dir.mkdir(parents=True, exist_ok=True)
    template_file = "main.bicep"
    shutil.copyfile(
        TEMPLATES_ROOT / "app-service-firewall.bicep",
        deployment_dir / template_file,
    )

    used_parameter_names: set[str] = set()
    for app in apps:
        parameters_file = unique_file_name(
            app["name"], ".bicepparam", used_parameter_names
        )
        (parameters_dir / parameters_file).write_text(
            render_bicepparam(app), encoding="utf-8"
        )
        candidate_count = len(app["access_restrictions"]["candidate_rules"])
        total_rule_count = len(app["access_restrictions"]["existing_rules"]) + candidate_count
        if not app["access_restrictions"].get("collection_complete"):
            app["bicep"] = {
                "template_file": f"bicep-deployment/{template_file}",
                "parameters_file": (
                    f"bicep-deployment/bicep-params/{parameters_file}"
                ),
                "generation_status": "generated_incomplete_current_rules",
                "reason": (
                    f"Parameterized {candidate_count} candidate rules, but the current "
                    "restrictions array is incomplete. Populate and review the complete "
                    "rule array before deployment."
                ),
            }
            continue
        app["bicep"] = {
            "template_file": f"bicep-deployment/{template_file}",
            "parameters_file": f"bicep-deployment/bicep-params/{parameters_file}",
            "generation_status": "generated_ready_for_review",
            "reason": (
                f"Parameterized {total_rule_count} total access rules, including "
                f"{candidate_count} candidates."
            ),
        }


def build_action_plan(app: dict[str, Any]) -> list[str]:
    actions = []
    public_access = str(app.get("public_network_access", "unknown"))
    traffic = app["traffic"]
    diagnostics = app["diagnostics"]
    restrictions = app["access_restrictions"]

    if public_access.lower().startswith("enabled"):
        actions.append(
            "Confirm whether public ingress is required and identify every legitimate "
            "entry path before changing the default action to Deny."
        )
    elif public_access.lower().startswith("unknown"):
        actions.append(
            "Resolve the effective publicNetworkAccess and private-endpoint state; "
            "do not deploy firewall changes while the state is unknown."
        )
    else:
        actions.append(
            "Public network access appears disabled; validate private connectivity and "
            "treat firewall changes as unnecessary unless current guidance says otherwise."
        )

    if not diagnostics.get("http_logging_enabled"):
        actions.append(
            "Enable App Service HTTP diagnostic logs to Log Analytics, then collect a "
            "representative traffic window before proposing restrictions."
        )
    elif not diagnostics.get("log_analytics_enabled"):
        actions.append(
            "Route App Service HTTP diagnostic logs to Log Analytics so source and path "
            "profiling can be performed deterministically."
        )
    elif traffic["request_count"] == 0:
        actions.append(
            "Verify workspace permissions, retention, time range, and application activity; "
            "zero observed requests is insufficient evidence for a deny-by-default change."
        )

    if traffic["likely_spam_requests"]:
        actions.append(
            f"Keep {traffic['likely_spam_requests']} likely scanning/spam requests excluded "
            "from allowlist decisions and review their paths for separate blocking controls."
        )

    unattributed = [
        source
        for source in traffic["source_profiles"]
        if source.get("origin_status") == "unattributed"
        and source["request_count"] > 0
    ]
    if unattributed:
        actions.append(
            f"Investigate ownership for {len(unattributed)} unattributed source IP addresses; "
            "do not infer callers from names or URL patterns."
        )

    if traffic["allowlist_candidates"]:
        actions.append(
            f"Validate all {len(traffic['allowlist_candidates'])} observed IP candidates "
            "with application owners, APIM/Front Door/NAT configuration, service tags, "
            "availability requirements, and expected address stability."
        )
    else:
        actions.append(
            "No IP addresses currently meet the allowlist-candidate thresholds; do not "
            "enable a deny-by-default firewall from this evidence."
        )

    if not restrictions.get("collection_complete"):
        actions.append(
            "Recollect access restrictions successfully and preserve all existing rules "
            "before deploying the generated parameters."
        )
    elif app.get("bicep", {}).get("parameters_file"):
        actions.append(
            "Review the linked Bicep template and parameters, validate in non-production, "
            "test application and deployment paths, document rollback, and obtain explicit "
            "approval before deployment."
        )
    return actions


def markdown_cell(value: Any) -> str:
    return str(value if value is not None else "").replace("|", "\\|").replace("\n", " ")


def truncate_text(value: Any, limit: int = 120) -> str:
    text = str(value or "")
    return text if len(text) <= limit else text[: limit - 3] + "..."


def source_attribution(source: dict[str, Any]) -> str:
    return (
        ", ".join(
            sorted(
                {
                    f"{match.get('apim_name')} ({match.get('address_type')})"
                    for match in source.get("origin_matches", [])
                    if match.get("apim_name")
                }
            )
        )
        or "unattributed"
    )


def service_tag_attribution(source: dict[str, Any]) -> str:
    matches = source.get("azure_service_tag_matches", [])
    labels = sorted(
        {
            "{tag} ({prefix})".format(
                tag=match.get("service_tag") or "unnamed tag",
                prefix=match.get("address_prefix") or "unknown prefix",
            )
            for match in matches
        }
    )
    return ", ".join(labels) or "no match"


def allowlist_justification(source: dict[str, Any], minimum_requests: int) -> str:
    justification = (
        f"Observed {source['non_scan_successful_requests']} successful requests to "
        f"non-scan paths, met the {minimum_requests}-success minimum, and had a "
        f"{source['spam_ratio']:.2%} spam ratio."
    )
    attribution = source_attribution(source)
    if attribution != "unattributed":
        justification += f" The address exactly matches {attribution}."
    service_tags = service_tag_attribution(source)
    if service_tags != "no match":
        justification += (
            f" The address is contained in Microsoft Azure service tag range(s): "
            f"{service_tags}."
        )
        if (
            source.get("azure_source_classification")
            == "Azure with unspecified source"
        ):
            justification += (
                " Microsoft identifies the range as Azure, but does not specify "
                "the originating Azure service or caller."
            )
    return justification


def exclusion_justification(
    source: dict[str, Any], minimum_requests: int, maximum_spam_ratio: float
) -> str:
    reasons = []
    if source.get("allowlist_suppression_reason"):
        reasons.append(str(source["allowlist_suppression_reason"]))
    address = normalize_source_ip(str(source.get("source_ip", "")))
    if not address:
        reasons.append("The observed source value is not a valid IP address.")
    elif not address.is_global:
        reasons.append("The address is not a public IP address.")
    if source["non_scan_successful_requests"] < minimum_requests:
        reasons.append(
            f"Only {source['non_scan_successful_requests']} successful requests to "
            f"non-scan paths were observed; the minimum is {minimum_requests}."
        )
    if source["spam_ratio"] > maximum_spam_ratio:
        reasons.append(
            f"The {source['spam_ratio']:.2%} spam ratio exceeds the "
            f"{maximum_spam_ratio:.2%} maximum."
        )
    return " ".join(reasons) or "The address did not meet the allowlist criteria."


def candidate_path_status_table(candidate: dict[str, Any]) -> list[str]:
    paths = candidate["paths"]
    if not paths:
        return ["No request paths were available."]

    status_codes = sorted(
        {
            status_code
            for path in paths
            for status_code in path["status_code_counts"]
        },
        key=int,
    )
    if not status_codes:
        lines = [
            "| Request path | Status counts |",
            "|---|---|",
        ]
        lines.extend(
            f"| {markdown_cell(path['request_path'])} | not available |"
            for path in paths
        )
        return lines

    lines = [
        "| Request path | " + " | ".join(status_codes) + " |",
        "|---|" + "|".join("---:" for _ in status_codes) + "|",
    ]
    for path in paths:
        counts = path["status_code_counts"]
        lines.append(
            f"| {markdown_cell(path['request_path'])} | "
            + " | ".join(str(counts.get(status_code, 0)) for status_code in status_codes)
            + " |"
        )
    return lines


def candidate_user_agent_table(candidate: dict[str, Any]) -> list[str]:
    agents = candidate["user_agent_profiles"]
    if not agents:
        return ["No user-agent values were available."]

    lines = [
        "| User-agent bucket | Classification | Requests | Spam |",
        "|---|---|---:|---:|",
    ]
    for agent in agents:
        lines.append(
            "| {agent} | {classification} | {requests} | {spam} |".format(
                agent=markdown_cell(truncate_text(agent["bucket"])),
                classification=agent["classification"],
                requests=agent["request_count"],
                spam=agent["spam_requests"],
            )
        )
    return lines


def diagnostic_readiness(app: dict[str, Any]) -> tuple[bool, str]:
    diagnostics = app.get("diagnostics") or {}
    if diagnostics.get("collection_error"):
        return False, "Diagnostic settings could not be read"
    if not diagnostics.get("http_logging_enabled"):
        return False, "App Service HTTP diagnostic logs are not enabled"
    if not diagnostics.get("log_analytics_enabled"):
        return False, "HTTP diagnostic logs are not routed to Log Analytics"
    return True, "Ready for traffic analysis"


def render_diagnostics_required_report(
    result: dict[str, Any], app: dict[str, Any]
) -> str:
    link_prefix = str(result.get("link_prefix") or "")
    analysis_link = f"{link_prefix}analysis.json"
    diagnostics = app.get("diagnostics") or {}
    _, readiness = diagnostic_readiness(app)
    collection_error = diagnostics.get("collection_error")
    lines = [
        result.get(
            "report_title",
            f"# App Service Diagnostic Settings Required: {app.get('name', '')}",
        ),
        "",
        (
            "Traffic analysis cannot be performed because the App Service does not "
            "have usable HTTP diagnostic logs in Log Analytics. Network-source and "
            "allowlist sections are intentionally omitted until representative "
            "telemetry is available."
        ),
        "",
        f"- Generated: `{result['generated_at']}`",
        f"- Status: **diagnostics required**",
        f"- App Service: **{app.get('name', '')}**",
        f"- Subscription: `{app.get('subscription_id', '')}`",
        f"- Resource ID: `{app.get('resource_id', '')}`",
        f"- Public network access: **{app.get('public_network_access', 'unknown')}**",
        "",
        "## Diagnostic Status",
        "",
        "| Check | Status |",
        "|---|---|",
        f"| Readiness | {markdown_cell(readiness)} |",
        (
            "| App Service HTTP logs | enabled |"
            if diagnostics.get("http_logging_enabled")
            else "| App Service HTTP logs | not enabled |"
        ),
        (
            "| Log Analytics destination | configured |"
            if diagnostics.get("log_analytics_enabled")
            else "| Log Analytics destination | not configured for HTTP logs |"
        ),
    ]
    if collection_error:
        lines.append(
            f"| Collection error | {markdown_cell(truncate_text(collection_error, 240))} |"
        )
    lines.extend(
        [
            "",
            "## Action Plan",
            "",
            (
                "1. Enable App Service HTTP diagnostic logs and route them to a "
                "Log Analytics workspace."
            ),
            (
                "2. Confirm that new records are arriving in `AppServiceHTTPLogs` "
                "or the legacy `AzureDiagnostics` table."
            ),
            (
                "3. Wait for a representative traffic window. Use at least 24 hours "
                "and include normal peak and scheduled workload periods; low-volume "
                "applications may require a longer window."
            ),
            (
                "4. Rerun the `app-service-public-access` skill for this App Service "
                "after telemetry has accumulated."
            ),
            "",
            (
                "No network allowlist recommendation is provided because missing "
                "diagnostic evidence cannot support a safe restriction decision."
            ),
            "",
            (
                f"Complete collection details remain available in "
                f"[`analysis.json`]({analysis_link})."
            ),
            "",
        ]
    )
    return "\n".join(lines)


def render_report(result: dict[str, Any]) -> str:
    link_prefix = str(result.get("link_prefix") or "")
    analysis_link = f"{link_prefix}analysis.json"
    apps = result["apps"]
    if len(apps) == 1 and not diagnostic_readiness(apps[0])[0]:
        return render_diagnostics_required_report(result, apps[0])
    total_requests = sum(app["traffic"]["request_count"] for app in apps)
    retained_requests = sum(app["traffic"]["retained_requests"] for app in apps)
    spam_requests = sum(app["traffic"]["likely_spam_requests"] for app in apps)
    source_count = sum(len(app["traffic"]["source_profiles"]) for app in apps)
    azure_source_count = sum(
        source.get("is_azure_service_tag_address", False)
        for app in apps
        for source in app["traffic"]["source_profiles"]
    )
    allow_count = sum(len(app["traffic"]["allowlist_candidates"]) for app in apps)
    exclude_count = source_count - allow_count
    minimum_requests = int(
        result["scope"].get(
            "minimum_successful_non_scan_requests",
            result["scope"].get("minimum_requests", 10),
        )
    )
    maximum_spam_ratio = float(result["scope"].get("maximum_spam_ratio", 0.25))

    lines = [
        result.get("report_title", "# App Service Network Access Analysis"),
        "",
        (
            f"This report analyzes observed HTTP traffic for {len(apps)} App Service "
            f"or slot resource{'s' if len(apps) != 1 else ''} and identifies source "
            f"IP addresses that may require firewall access. It found {allow_count} "
            f"address{'es' if allow_count != 1 else ''} to review for inclusion and "
            f"{exclude_count} observed address{'es' if exclude_count != 1 else ''} "
            "that should not be included based on the current analysis."
        ),
        "",
        f"- Generated: `{result['generated_at']}`",
        f"- Analysis window: `{result['scope']['days']} days`",
        f"- Status: **{result['status']}**",
        f"- App Services and slots: **{len(apps)}**",
        f"- Public access enabled/defaulted: **{result['summary']['public_access_candidates']}**",
        f"- HTTP diagnostic logging enabled: **{result['summary']['http_logging_enabled']}**",
        f"- Allowlist candidates: **{result['summary']['allowlist_candidates']}**",
        f"- Observed IPs matching Azure service tags: **{azure_source_count}**",
        f"- Total requests: **{total_requests}**",
        "",
        "## Network Analysis Overview",
        "",
        (
            f"The analysis reviewed {total_requests} requests. Of these, "
            f"{retained_requests} were assumed legitimate and {spam_requests} were "
            f"assumed to be scanning or spam traffic. It observed {source_count} source "
            f"IP addresses: {allow_count} currently meet the criteria for proposed "
            f"firewall inclusion, while {exclude_count} do not. An address must have "
            f"at least {minimum_requests} successful requests to paths not identified "
            f"as known scan targets and a spam ratio no greater than "
            f"{maximum_spam_ratio:.2%} to qualify."
        ),
        "",
        "## Detection Logic",
        "",
        "- HTTP status codes from 200 through 399 are counted as successful requests.",
        "- Known scan paths include common probes for environment files, Git metadata, WordPress, XML-RPC, phpMyAdmin, PHPUnit, CGI, actuator, device administration, server status, autodiscover, and command-execution endpoints.",
        "- Successful requests to known scan paths do not count toward the allowlist threshold.",
        "- A request group is assumed to be spam when its path matches a known scan target, its user agent identifies a known scanner such as sqlmap, Nikto, Masscan, Nmap, Nuclei, Nessus, or WPScan, or it contains at least five requests with no successes and at least 90% client errors.",
        (
            f"- An IP is proposed for inclusion only when it is globally routable, "
            f"has at least {minimum_requests} successful requests to non-scan paths, "
            f"and has a spam ratio no greater than {maximum_spam_ratio:.2%}."
        ),
        "- Proposed inclusion is based on observed traffic and must be confirmed before deployment.",
        (
            "- Azure-origin evidence is determined by downloading Microsoft's current "
            "public-cloud service-tag JSON and testing whether an observed address is "
            "contained in a published prefix. A match does not identify the exact Azure "
            "resource, tenant, or caller."
        ),
    ]
    service_tags = result.get("service_tags") or {}
    if service_tags.get("status") == "available":
        lines.extend(
            [
                (
                    f"- Service-tag source: [{service_tags.get('download_url')}]"
                    f"({service_tags.get('download_url')})"
                ),
                f"- Service-tag change number: `{service_tags.get('change_number')}`",
            ]
        )
    else:
        lines.append(
            f"- Azure service-tag comparison unavailable: "
            f"{service_tags.get('error') or 'service-tag data was not loaded'}"
        )

    for app in apps:
        traffic = app["traffic"]
        bicep = app.get("bicep", {})
        lines.extend(
            [
                "",
                "## Action Plan",
                "",
            ]
        )
        for index, action in enumerate(build_action_plan(app), start=1):
            lines.append(f"{index}. {action}")
        lines.append("")
        if bicep.get("template_file"):
            lines.append(
                f"- Deployment template: [`{bicep['template_file']}`]"
                f"({link_prefix}{bicep['template_file']})"
            )
        else:
            lines.append("- Deployment template: not generated")
        if bicep.get("parameters_file"):
            lines.append(
                f"- Deployment parameters: [`{bicep['parameters_file']}`]"
                f"({link_prefix}{bicep['parameters_file']})"
            )
        else:
            lines.append(
                f"- Deployment parameters: not generated "
                f"({bicep.get('reason') or 'unavailable'})"
            )
        if app["access_restrictions"].get("collection_complete"):
            lines.append(
                "- The generated deployment artifacts require review and explicit approval "
                "before deployment."
            )
        else:
            lines.append(
                "- Current access restrictions were not collected completely; do not "
                "deploy until the parameterized rule array is complete and reviewed."
            )

        lines.extend(
            [
                "",
                "## IP Address Details",
                "",
                "### IP Addresses to Allow",
                "",
            ]
        )
        if traffic["allowlist_candidates"]:
            lines.extend(
                [
                    "| IP address | CIDR | Azure source classification | Service tags | Requests | Non-scan successes | Spam ratio | Justification |",
                    "|---|---|---|---|---:|---:|---:|---|",
                ]
            )
            for candidate in traffic["allowlist_candidates"]:
                lines.append(
                    "| {source} | {cidr} | {azure} | {service_tags} | {requests} | {success} | {ratio:.2%} | {justification} |".format(
                        source=markdown_cell(candidate["source_ip"]),
                        cidr=markdown_cell(candidate["cidr"]),
                        azure=markdown_cell(
                            candidate.get("azure_source_classification")
                            or "Not identified as Azure"
                        ),
                        service_tags=markdown_cell(
                            service_tag_attribution(candidate)
                        ),
                        requests=candidate["request_count"],
                        success=candidate["non_scan_successful_requests"],
                        ratio=candidate["spam_ratio"],
                        justification=markdown_cell(
                            allowlist_justification(candidate, minimum_requests)
                        ),
                    )
                )
        else:
            lines.append("No IP addresses met the current allowlist criteria.")

        excluded_sources = [
            source
            for source in traffic["source_profiles"]
            if not source["allowlist_candidate"]
        ]
        lines.extend(["", "### IP Addresses Observed but Not to Allow", ""])
        if excluded_sources:
            lines.extend(
                [
                    "| IP address | Azure source classification | Service tags | Requests | Non-scan successes | Spam ratio | Justification |",
                    "|---|---|---|---:|---:|---:|---|",
                ]
            )
            for source in excluded_sources:
                lines.append(
                    "| {source} | {azure} | {service_tags} | {requests} | {success} | {ratio:.2%} | {justification} |".format(
                        source=markdown_cell(source["source_ip"]),
                        azure=markdown_cell(
                            source.get("azure_source_classification")
                            or "Not identified as Azure"
                        ),
                        service_tags=markdown_cell(service_tag_attribution(source)),
                        requests=source["request_count"],
                        success=source["non_scan_successful_requests"],
                        ratio=source["spam_ratio"],
                        justification=markdown_cell(
                            exclusion_justification(
                                source, minimum_requests, maximum_spam_ratio
                            )
                        ),
                    )
                )
        else:
            lines.append("No observed IP addresses were excluded.")

        for candidate in traffic["allowlist_candidates"]:
            lines.extend(
                [
                    "",
                    f"### Request Details for {candidate['source_ip']}",
                    "",
                ]
            )
            lines.extend(candidate_path_status_table(candidate))
            lines.extend(
                [
                    "",
                    "#### User Agents",
                    "",
                ]
            )
            lines.extend(candidate_user_agent_table(candidate))

    lines.extend(
        [
            "",
            (
                f"_This report was derived from best-effort data analysis. Confirm "
                f"the findings with application owners and network configuration "
                f"before making changes. Complete evidence is retained in "
                f"[`analysis.json`]({analysis_link})._"
            ),
            "",
        ]
    )
    return "\n".join(lines)


def report_file_name(base_name: str, used_names: set[str]) -> str:
    return unique_file_name(base_name, ".md", used_names)


def app_report_result(result: dict[str, Any], app: dict[str, Any]) -> dict[str, Any]:
    traffic = app["traffic"]
    app_resource_id = app["resource_id"]
    app_result = dict(result)
    app_result["report_title"] = (
        f"# App Service Network Access Analysis: {app['name']}"
    )
    app_result["link_prefix"] = "../"
    app_result["apps"] = [app]
    app_result["summary"] = {
        "app_count": 1,
        "public_access_candidates": int(
            str(app.get("public_network_access", "")).lower().startswith("enabled")
        ),
        "http_logging_enabled": int(
            app["diagnostics"]["http_logging_enabled"]
        ),
        "allowlist_candidates": len(traffic["allowlist_candidates"]),
    }
    app_result["errors"] = [
        error
        for error in result["errors"]
        if error.get("resource_id") == app_resource_id
    ]
    return app_result


def write_app_reports(output_dir: pathlib.Path, result: dict[str, Any]) -> None:
    reports_dir = output_dir / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)

    used_names: set[str] = set()
    for app in result["apps"]:
        file_name = report_file_name(app["name"], used_names)
        relative_path = f"reports/{file_name}"
        app["report_file"] = relative_path
        (reports_dir / file_name).write_text(
            render_report(app_report_result(result, app)), encoding="utf-8"
        )


def render_summary_report(result: dict[str, Any]) -> str:
    service_tags = result.get("service_tags") or {}
    lines = [
        "# App Service Public Access Remediation Index",
        "",
        f"- Generated: `{result['generated_at']}`",
        f"- Status: **{result['status']}**",
        f"- App Services investigated: **{len(result['apps'])}**",
        f"- Azure service-tag evidence: **{service_tags.get('status', 'unavailable')}**",
        "- Service-tag evidence: [`service-tag-evidence.json`](service-tag-evidence.json)",
        "",
    ]
    subscription_access = result["scope"].get("subscription_access", [])
    if subscription_access:
        lines.extend(
            [
                "## Subscription Access",
                "",
                "| Subscription | Resource Graph accessible | Details |",
                "|---|---|---|",
            ]
        )
        for subscription in subscription_access:
            lines.append(
                "| {subscription} | {accessible} | {details} |".format(
                    subscription=markdown_cell(subscription["subscription_id"]),
                    accessible="true" if subscription["accessible"] else "false",
                    details=markdown_cell(
                        truncate_text(subscription["details"], 200)
                    ),
                )
            )
        lines.append("")

    lines.extend(
        [
            "",
            "## Investigated App Services",
            "",
            "| App Service | Subscription | Public network access | Diagnostics | Requests | Candidate IPs | Report |",
            "|---|---|---|---|---|---|---|",
        ]
    )
    for app in result["apps"]:
        diagnostics_ready, diagnostics_status = diagnostic_readiness(app)
        lines.append(
            "| {app} | {subscription} | {public} | {diagnostics} | {requests} | {candidates} | "
            "[View report]({report}) |".format(
                app=markdown_cell(app["name"]),
                subscription=markdown_cell(app["subscription_id"]),
                public=markdown_cell(app["public_network_access"]),
                diagnostics=markdown_cell(diagnostics_status),
                requests=(
                    app["traffic"]["request_count"]
                    if diagnostics_ready
                    else "not analyzed"
                ),
                candidates=(
                    len(app["traffic"]["allowlist_candidates"])
                    if diagnostics_ready
                    else "not analyzed"
                ),
                report=app["report_file"],
            )
        )
    if not result["apps"]:
        lines.append(
            "| _No App Services were accessible for investigation_ |  |  |  |  |  |  |"
        )

    if result["errors"]:
        lines.extend(["", "## Collection errors", ""])
        for error in result["errors"]:
            lines.append(
                f"- `{error['resource_id']}` / `{error['stage']}`: {error['message']}"
            )
    lines.append("")
    return "\n".join(lines)


def empty_traffic() -> dict[str, Any]:
    return {
        "request_count": 0,
        "likely_spam_requests": 0,
        "retained_requests": 0,
        "source_profiles": [],
        "request_profiles": [],
        "allowlist_candidates": [],
        "destination_count": 0,
    }


def ensure_output_directory_available(output_dir: pathlib.Path) -> None:
    if output_dir.exists():
        if not output_dir.is_dir():
            raise ToolError(f"Output path is not a directory: {output_dir}")
        if any(output_dir.iterdir()):
            raise ToolError(
                "--output-dir must be new or empty to avoid overwriting existing files."
            )


def suppress_allowlist_candidates(traffic: dict[str, Any], reason: str) -> None:
    traffic["suppressed_allowlist_candidates"] = traffic["allowlist_candidates"]
    traffic["allowlist_candidates"] = []
    for source in traffic["source_profiles"]:
        if source.get("allowlist_candidate"):
            source["allowlist_candidate"] = False
            source["allowlist_suppression_reason"] = reason


def analyze(
    subscription_ids: list[str],
    days: int,
    minimum_requests: int,
    maximum_spam_ratio: float,
    output_dir: pathlib.Path,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> dict[str, Any]:
    ensure_output_directory_available(output_dir)
    if not shutil.which("az"):
        raise ToolError("Azure CLI was not found. Install it and run 'az login'.")

    errors = []
    subscription_access = []
    effective_subscription_ids = subscription_ids
    if subscription_ids:
        ensure_extension("resource-graph", runner)
        subscription_access = resolve_subscription_access(subscription_ids, runner)
        effective_subscription_ids = [
            item["subscription_id"]
            for item in subscription_access
            if item["accessible"]
        ]
        errors.extend(
            {
                "resource_id": f"/subscriptions/{item['subscription_id']}",
                "stage": "subscription_access",
                "message": item["details"],
            }
            for item in subscription_access
            if not item["accessible"]
        )

    apps = inventory_apps(effective_subscription_ids, runner)

    service_tag_index: dict[
        int, dict[int, dict[int, list[dict[str, Any]]]]
    ] = {}
    service_tags: dict[str, Any] = {
        "status": "not_needed",
        "source_page": SERVICE_TAGS_DOWNLOAD_PAGE,
        "reason": "No App Services were available for source-IP analysis.",
    }
    if apps:
        try:
            service_tag_index, service_tags = download_service_tag_index()
        except ToolError as exc:
            service_tags = {
                "status": "unavailable",
                "source_page": SERVICE_TAGS_DOWNLOAD_PAGE,
                "error": str(exc),
            }
            errors.append(
                {
                    "resource_id": "(analysis)",
                    "stage": "azure_service_tags",
                    "message": str(exc),
                }
            )

    workspace_apps: dict[str, list[str]] = defaultdict(list)
    traffic_rows_by_resource: dict[str, list[dict[str, Any]]] = defaultdict(list)
    traffic_destinations_by_resource: dict[str, set[tuple[str, str]]] = defaultdict(
        set
    )
    app_by_id = {}
    try:
        apim_address_index = build_apim_address_index(
            inventory_apim_networks(effective_subscription_ids, runner)
            if query_azure
            else []
        )
        apim_inventory_error = None
    except ToolError as exc:
        apim_address_index = {}
        apim_inventory_error = str(exc)
    for app in apps:
        resource_id = str(app.get("resource_id", "")).lower()
        app["resource_id"] = resource_id
        app["traffic"] = empty_traffic()
        app_by_id[resource_id] = app

        try:
            access = get_access_restrictions(resource_id, runner)
            app["access_restrictions"] = {
                "collection_complete": True,
                "default_action": access.get("ipSecurityRestrictionsDefaultAction"),
                "scm_default_action": access.get(
                    "scmIpSecurityRestrictionsDefaultAction"
                ),
                "scm_uses_main_rules": access.get(
                    "scmIpSecurityRestrictionsUseMain"
                ),
                "existing_rules": normalize_existing_rules(access),
                "candidate_rules": [],
            }
        except ToolError as exc:
            errors.append(
                {
                    "resource_id": resource_id,
                    "stage": "access_restrictions",
                    "message": str(exc),
                }
            )
            app["access_restrictions"] = {
                "collection_complete": False,
                "default_action": "unknown",
                "scm_default_action": "unknown",
                "scm_uses_main_rules": None,
                "existing_rules": [],
                "candidate_rules": [],
            }

        try:
            diagnostics = analyze_diagnostic_settings(
                get_diagnostic_settings(resource_id, runner)
            )
            app["diagnostics"] = diagnostics
            if diagnostics["log_analytics_enabled"]:
                for workspace_query in diagnostics["workspace_queries"]:
                    workspace_apps[workspace_query].append(resource_id)
        except ToolError as exc:
            errors.append(
                {
                    "resource_id": resource_id,
                    "stage": "diagnostic_settings",
                    "message": str(exc),
                }
            )
            app["diagnostics"] = {
                "http_logging_enabled": False,
                "log_analytics_enabled": False,
                "workspace_ids": [],
                "workspace_queries": [],
                "settings": [],
                "collection_error": str(exc),
            }

        if apim_inventory_error:
            errors.append(
                {
                    "resource_id": resource_id,
                    "stage": "source_attribution",
                    "message": apim_inventory_error,
                }
            )

    log_analytics_token = None
    if workspace_apps:
        try:
            log_analytics_token = get_access_token(
                "https://api.loganalytics.io", runner
            )
        except ToolError as exc:
            for resource_ids in workspace_apps.values():
                for resource_id in resource_ids:
                    errors.append(
                        {
                            "resource_id": resource_id,
                            "stage": "traffic_authentication",
                            "message": str(exc),
                        }
                    )

    for workspace_id, resource_ids in workspace_apps.items():
        if not log_analytics_token:
            continue
        try:
            customer_id = get_workspace_customer_id(workspace_id, runner)
            rows = query_workspace(
                customer_id,
                resource_ids,
                days,
                log_analytics_token,
            )
            rows_by_resource: dict[str, list[dict[str, Any]]] = defaultdict(list)
            for row in rows:
                resource_id = str(row_value(row, "resource_id", "")).lower()
                if resource_id:
                    rows_by_resource[resource_id].append(row)
            for resource_id in resource_ids:
                traffic_destinations_by_resource[resource_id].add(
                    (workspace_id, "adaptive_app_service_http_logs")
                )
                traffic_rows_by_resource[resource_id].extend(
                    rows_by_resource.get(resource_id, [])
                )
        except ToolError as exc:
            for resource_id in resource_ids:
                errors.append(
                    {
                        "resource_id": resource_id,
                        "stage": "traffic_query",
                        "message": str(exc),
                    }
                )

    for app in apps:
        resource_id = app["resource_id"]
        rows = traffic_rows_by_resource.get(resource_id, [])
        deduplicated_rows = list(
            {
                json.dumps(row, sort_keys=True, default=str): row
                for row in rows
            }.values()
        )
        app["traffic"] = profile_traffic(
            deduplicated_rows,
            minimum_requests,
            maximum_spam_ratio,
        )
        add_source_attribution(
            app["traffic"],
            apim_address_index,
            service_tag_index,
        )
        destination_count = len(traffic_destinations_by_resource[resource_id])
        app["traffic"]["destination_count"] = destination_count
        if destination_count > 1:
            suppress_allowlist_candidates(
                app["traffic"],
                "Allowlist candidacy was suppressed because traffic came from multiple "
                "Log Analytics destinations and could not be deduplicated losslessly.",
            )
            errors.append(
                {
                    "resource_id": resource_id,
                    "stage": "traffic_consolidation",
                    "message": (
                        "Multiple Log Analytics destinations were queried. "
                        "Traffic was deduplicated where rows matched exactly, but "
                        "allowlist candidates were suppressed."
                    ),
                }
            )

        existing = app["access_restrictions"]["existing_rules"]
        try:
            additions = candidate_rules(
                existing, app["traffic"]["allowlist_candidates"]
            )
        except ToolError as exc:
            additions = []
            errors.append(
                {
                    "resource_id": resource_id,
                    "stage": "candidate_rule_generation",
                    "message": str(exc),
                }
            )
        app["access_restrictions"]["candidate_rules"] = additions

    result = {
        "schema_version": "1.0",
        "kind": "app-service-network-analysis",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "status": "partial" if errors else "success",
        "scope": {
            "subscription_ids": effective_subscription_ids,
            "requested_subscription_ids": subscription_ids,
            "subscription_access": subscription_access,
            "all_accessible_subscriptions": not subscription_ids,
            "days": days,
            "minimum_requests": minimum_requests,
            "minimum_successful_non_scan_requests": minimum_requests,
            "maximum_spam_ratio": maximum_spam_ratio,
        },
        "summary": {
            "app_count": len(apps),
            "public_access_candidates": sum(
                str(app.get("public_network_access", "")).lower().startswith(
                    "enabled"
                )
                for app in apps
            ),
            "http_logging_enabled": sum(
                app["diagnostics"]["http_logging_enabled"] for app in apps
            ),
            "allowlist_candidates": sum(
                len(app["traffic"]["allowlist_candidates"]) for app in apps
            ),
            "azure_service_tag_sources": sum(
                source.get("is_azure_service_tag_address", False)
                for app in apps
                for source in app["traffic"]["source_profiles"]
            ),
        },
        "service_tags": service_tags,
        "apps": apps,
        "errors": errors,
    }

    output_dir.mkdir(parents=True, exist_ok=True)
    write_bicep_artifacts(output_dir, apps)
    write_app_reports(output_dir, result)
    (output_dir / "analysis.json").write_text(
        json.dumps(result, indent=2) + "\n", encoding="utf-8"
    )
    (output_dir / "service-tag-evidence.json").write_text(
        json.dumps(service_tags, indent=2) + "\n", encoding="utf-8"
    )
    (output_dir / "report.md").write_text(
        render_summary_report(result), encoding="utf-8"
    )
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--subscription", action="append")
    parser.add_argument("--days", type=int, default=90)
    parser.add_argument(
        "--minimum-successful-requests",
        "--minimum-requests",
        dest="minimum_requests",
        type=int,
        default=10,
        help=(
            "Minimum successful requests to paths not identified as known scan "
            "targets required for an allowlist candidate."
        ),
    )
    parser.add_argument("--maximum-spam-ratio", type=float, default=0.25)
    parser.add_argument(
        "--output-dir",
        default=f"app-service-network-analysis-{dt.datetime.now().strftime('%Y%m%d-%H%M%S')}",
    )
    args = parser.parse_args()

    try:
        if args.days < 1 or args.days > 365:
            raise ToolError("--days must be between 1 and 365.")
        if args.minimum_requests < 1:
            raise ToolError("--minimum-successful-requests must be at least 1.")
        if not 0 <= args.maximum_spam_ratio <= 1:
            raise ToolError("--maximum-spam-ratio must be between 0 and 1.")

        subscription_ids = normalize_subscriptions(args.subscription)
        if not subscription_ids:
            subscription_ids = [current_subscription_id()]
        result = analyze(
            subscription_ids,
            args.days,
            args.minimum_requests,
            args.maximum_spam_ratio,
            pathlib.Path(args.output_dir).resolve(),
        )
        print(
            json.dumps(
                {
                    "status": result["status"],
                    "output_dir": str(pathlib.Path(args.output_dir).resolve()),
                    "report_path": str(
                        pathlib.Path(args.output_dir).resolve() / "report.md"
                    ),
                    "analysis_path": str(
                        pathlib.Path(args.output_dir).resolve() / "analysis.json"
                    ),
                    "service_tag_evidence_path": str(
                        pathlib.Path(args.output_dir).resolve()
                        / "service-tag-evidence.json"
                    ),
                    "bicep_template_path": str(
                        pathlib.Path(args.output_dir).resolve()
                        / "bicep-deployment"
                        / "main.bicep"
                    ),
                    "bicep_parameters_directory": str(
                        pathlib.Path(args.output_dir).resolve()
                        / "bicep-deployment"
                        / "bicep-params"
                    ),
                    "reports_directory": str(
                        pathlib.Path(args.output_dir).resolve() / "reports"
                    ),
                    "app_count": result["summary"]["app_count"],
                    "allowlist_candidates": result["summary"][
                        "allowlist_candidates"
                    ],
                },
                indent=2,
            )
        )
        return 0 if result["status"] == "success" else 7
    except ToolError as exc:
        print(json.dumps({"status": "failed", "error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
