#!/usr/bin/env python3
"""Find App Services whose publicNetworkAccess setting is not disabled."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import pathlib
import shutil
import subprocess
import sys
import uuid
from typing import Any, Callable


QUERY_PATH = pathlib.Path(__file__).resolve().parents[1] / "queries" / "public-app-services.kql"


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


def run_resource_graph(
    subscription_ids: list[str],
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> list[dict[str, Any]]:
    if not shutil.which("az"):
        raise ToolError("Azure CLI was not found. Install it and run 'az login'.")

    try:
        runner(
            [
                "az",
                "extension",
                "show",
                "--name",
                "resource-graph",
                "--output",
                "none",
                "--only-show-errors",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
    except subprocess.CalledProcessError as exc:
        raise ToolError(
            "Azure CLI extension 'resource-graph' is required. "
            "Install it explicitly with 'az extension add --name resource-graph'."
        ) from exc

    query = QUERY_PATH.read_text(encoding="utf-8")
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

        try:
            result = runner(command, check=True, capture_output=True, text=True)
        except subprocess.CalledProcessError as exc:
            detail = (exc.stderr or exc.stdout or "Azure Resource Graph query failed.").strip()
            if "resource-graph" in detail and "extension" in detail:
                detail += " Install it explicitly with 'az extension add --name resource-graph'."
            raise ToolError(detail) from exc

        try:
            payload = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise ToolError("Azure Resource Graph returned invalid JSON.") from exc

        page = payload.get("data")
        if not isinstance(page, list):
            raise ToolError("Azure Resource Graph response did not contain a data array.")
        if not all(isinstance(item, dict) for item in page):
            raise ToolError("Azure Resource Graph returned an invalid resource record.")
        records.extend(page)

        next_token = payload.get("skip_token") or payload.get("skipToken")
        if not next_token:
            break
        if not isinstance(next_token, str) or next_token in seen_tokens:
            raise ToolError("Azure Resource Graph returned an invalid pagination token.")
        seen_tokens.add(next_token)
        skip_token = next_token

    return records


def build_result(
    records: list[dict[str, Any]], subscription_ids: list[str]
) -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "kind": "app-service-public-access-inventory",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "status": "success",
        "scope": {
            "subscription_ids": subscription_ids,
            "all_accessible_subscriptions": not subscription_ids,
        },
        "data": {
            "candidate_count": len(records),
            "resources": records,
        },
        "assessment": {
            "meaning": "publicNetworkAccess is enabled or defaults to enabled",
            "limitation": (
                "This setting alone does not prove unrestricted reachability or a policy violation."
            ),
        },
        "source": {
            "type": "Azure Resource Graph",
            "query_template": QUERY_PATH.name,
        },
    }


def write_output(result: dict[str, Any], output: str | None) -> None:
    text = json.dumps(result, indent=2) + "\n"
    if output:
        pathlib.Path(output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--subscription", action="append")
    parser.add_argument("--output")
    args = parser.parse_args()

    try:
        subscription_ids = normalize_subscriptions(args.subscription)
        records = run_resource_graph(subscription_ids)
        write_output(build_result(records, subscription_ids), args.output)
        return 0
    except ToolError as exc:
        print(json.dumps({"status": "failed", "error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
