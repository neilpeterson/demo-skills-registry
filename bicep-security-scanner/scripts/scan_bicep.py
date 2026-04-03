#!/usr/bin/env python3
"""
Bicep Security Scanner — static analysis for Azure Bicep templates.

Scans .bicep files for common security misconfigurations and produces
structured JSON output consumable by the parent Copilot skill.

Usage:
    python3 scan_bicep.py --path /repo/root
    python3 scan_bicep.py --file specific/template.bicep
"""

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, asdict
from enum import Enum
from pathlib import Path
from typing import Optional


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass
class Finding:
    severity: str
    rule_id: str
    title: str
    file: str
    line: int
    resource_type: str
    resource_name: str
    description: str
    remediation: str


# Each rule is a tuple: (rule_id, severity, title, resource_type_pattern, property_check_fn, description, remediation)
RULES: list[dict] = [
    {
        "id": "BICEP-SEC-001",
        "severity": Severity.CRITICAL,
        "title": "Storage account allows HTTP traffic",
        "resource_pattern": r"Microsoft\.Storage/storageAccounts",
        "anti_pattern": r"supportsHttpsTrafficOnly\s*:\s*false",
        "description": "Storage account does not enforce HTTPS-only traffic, allowing unencrypted data in transit.",
        "remediation": "Set 'supportsHttpsTrafficOnly: true' in the storage account properties.",
    },
    {
        "id": "BICEP-SEC-002",
        "severity": Severity.CRITICAL,
        "title": "Storage account allows public blob access",
        "resource_pattern": r"Microsoft\.Storage/storageAccounts",
        "anti_pattern": r"allowBlobPublicAccess\s*:\s*true",
        "description": "Storage account permits anonymous public access to blob containers.",
        "remediation": "Set 'allowBlobPublicAccess: false' in the storage account properties.",
    },
    {
        "id": "BICEP-SEC-003",
        "severity": Severity.HIGH,
        "title": "Storage account uses weak TLS version",
        "resource_pattern": r"Microsoft\.Storage/storageAccounts",
        "anti_pattern": r"minimumTlsVersion\s*:\s*'TLS1_[01]'",
        "description": "Storage account allows connections with TLS versions older than 1.2.",
        "remediation": "Set 'minimumTlsVersion: \"TLS1_2\"' in the storage account properties.",
    },
    {
        "id": "BICEP-SEC-004",
        "severity": Severity.HIGH,
        "title": "Key Vault soft delete disabled",
        "resource_pattern": r"Microsoft\.KeyVault/vaults",
        "anti_pattern": r"enableSoftDelete\s*:\s*false",
        "description": "Key Vault has soft delete disabled, risking permanent secret loss.",
        "remediation": "Set 'enableSoftDelete: true' and 'enablePurgeProtection: true'.",
    },
    {
        "id": "BICEP-SEC-005",
        "severity": Severity.CRITICAL,
        "title": "NSG rule allows unrestricted inbound access",
        "resource_pattern": r"Microsoft\.Network/networkSecurityGroups",
        "anti_pattern": r"sourceAddressPrefix\s*:\s*'\*'",
        "description": "Network Security Group contains a rule that allows inbound traffic from any source.",
        "remediation": "Restrict sourceAddressPrefix to specific IP ranges or service tags.",
    },
    {
        "id": "BICEP-SEC-006",
        "severity": Severity.HIGH,
        "title": "App Service HTTPS not enforced",
        "resource_pattern": r"Microsoft\.Web/sites",
        "anti_pattern": r"httpsOnly\s*:\s*false",
        "description": "App Service allows non-HTTPS traffic.",
        "remediation": "Set 'httpsOnly: true' on the App Service resource.",
    },
    {
        "id": "BICEP-SEC-007",
        "severity": Severity.MEDIUM,
        "title": "App Service FTP enabled",
        "resource_pattern": r"Microsoft\.Web/sites",
        "anti_pattern": r"ftpsState\s*:\s*'AllAllowed'",
        "description": "App Service allows unencrypted FTP connections.",
        "remediation": "Set 'ftpsState: \"Disabled\"' or 'ftpsState: \"FtpsOnly\"'.",
    },
    {
        "id": "BICEP-SEC-008",
        "severity": Severity.HIGH,
        "title": "SQL Server missing minimum TLS 1.2",
        "resource_pattern": r"Microsoft\.Sql/servers",
        "anti_pattern": r"minimalTlsVersion\s*:\s*'1\.[01]'",
        "description": "SQL Server allows connections with TLS versions older than 1.2.",
        "remediation": "Set 'minimalTlsVersion: \"1.2\"' on the SQL server resource.",
    },
    {
        "id": "BICEP-SEC-009",
        "severity": Severity.MEDIUM,
        "title": "Public IP address detected",
        "resource_pattern": r"Microsoft\.Network/publicIPAddresses",
        "anti_pattern": None,  # existence check
        "description": "A public IP address resource was found. Ensure it is necessary and properly secured.",
        "remediation": "Evaluate whether a public IP is required. Prefer private endpoints where possible.",
    },
    {
        "id": "BICEP-SEC-010",
        "severity": Severity.MEDIUM,
        "title": "Storage account network rules allow all",
        "resource_pattern": r"Microsoft\.Storage/storageAccounts",
        "anti_pattern": r"defaultAction\s*:\s*'Allow'",
        "description": "Storage account network ACL default action is Allow, permitting access from all networks.",
        "remediation": "Set 'networkAcls: { defaultAction: \"Deny\" }' and add explicit allow rules.",
    },
]


def find_bicep_files(root: str) -> list[Path]:
    """Recursively find all .bicep files under root."""
    return sorted(Path(root).rglob("*.bicep"))


def parse_resources(content: str) -> list[dict]:
    """Extract resource blocks with their type, name, and line number."""
    resources = []
    resource_re = re.compile(
        r"^resource\s+(\w+)\s+'([^']+)'\s*=", re.MULTILINE
    )
    for match in resource_re.finditer(content):
        line_num = content[: match.start()].count("\n") + 1
        # Find the matching closing brace to extract the block
        start = content.find("{", match.end())
        if start == -1:
            continue
        depth = 1
        pos = start + 1
        while pos < len(content) and depth > 0:
            if content[pos] == "{":
                depth += 1
            elif content[pos] == "}":
                depth -= 1
            pos += 1
        resources.append({
            "symbolic_name": match.group(1),
            "resource_type": match.group(2),
            "line": line_num,
            "block": content[start:pos],
        })
    return resources


def scan_file(filepath: Path) -> list[Finding]:
    """Scan a single Bicep file and return findings."""
    findings = []
    content = filepath.read_text(encoding="utf-8", errors="replace")
    resources = parse_resources(content)

    for resource in resources:
        for rule in RULES:
            # Check if this rule applies to this resource type
            if not re.search(rule["resource_pattern"], resource["resource_type"]):
                continue

            if rule["anti_pattern"] is None:
                # Existence check — the resource type itself is the finding
                findings.append(Finding(
                    severity=rule["severity"].value,
                    rule_id=rule["id"],
                    title=rule["title"],
                    file=str(filepath),
                    line=resource["line"],
                    resource_type=resource["resource_type"],
                    resource_name=resource["symbolic_name"],
                    description=rule["description"],
                    remediation=rule["remediation"],
                ))
            else:
                if re.search(rule["anti_pattern"], resource["block"]):
                    findings.append(Finding(
                        severity=rule["severity"].value,
                        rule_id=rule["id"],
                        title=rule["title"],
                        file=str(filepath),
                        line=resource["line"],
                        resource_type=resource["resource_type"],
                        resource_name=resource["symbolic_name"],
                        description=rule["description"],
                        remediation=rule["remediation"],
                    ))

    # Check for missing properties (things that SHOULD exist but don't)
    for resource in resources:
        rtype = resource["resource_type"]
        block = resource["block"]

        if "Microsoft.Storage/storageAccounts" in rtype:
            if "supportsHttpsTrafficOnly" not in block:
                findings.append(Finding(
                    severity=Severity.CRITICAL.value,
                    rule_id="BICEP-SEC-011",
                    title="Storage account missing HTTPS-only setting",
                    file=str(filepath),
                    line=resource["line"],
                    resource_type=rtype,
                    resource_name=resource["symbolic_name"],
                    description="Storage account does not explicitly set supportsHttpsTrafficOnly. Default may allow HTTP.",
                    remediation="Add 'supportsHttpsTrafficOnly: true' to the storage account properties.",
                ))

        if "Microsoft.Web/sites" in rtype:
            if "httpsOnly" not in block:
                findings.append(Finding(
                    severity=Severity.HIGH.value,
                    rule_id="BICEP-SEC-012",
                    title="App Service missing httpsOnly setting",
                    file=str(filepath),
                    line=resource["line"],
                    resource_type=rtype,
                    resource_name=resource["symbolic_name"],
                    description="App Service does not explicitly enforce HTTPS-only traffic.",
                    remediation="Add 'httpsOnly: true' to the App Service resource.",
                ))

        if "Microsoft.KeyVault/vaults" in rtype:
            if "enablePurgeProtection" not in block:
                findings.append(Finding(
                    severity=Severity.HIGH.value,
                    rule_id="BICEP-SEC-013",
                    title="Key Vault missing purge protection",
                    file=str(filepath),
                    line=resource["line"],
                    resource_type=rtype,
                    resource_name=resource["symbolic_name"],
                    description="Key Vault does not enable purge protection, risking permanent deletion.",
                    remediation="Add 'enablePurgeProtection: true' to the Key Vault properties.",
                ))

    return findings


def main():
    parser = argparse.ArgumentParser(description="Bicep Security Scanner")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--path", help="Root directory to scan recursively")
    group.add_argument("--file", help="Single Bicep file to scan")
    parser.add_argument("--format", choices=["json", "text"], default="text",
                        help="Output format (default: text)")
    args = parser.parse_args()

    if args.file:
        files = [Path(args.file)]
    else:
        files = find_bicep_files(args.path)

    if not files:
        print("No .bicep files found.", file=sys.stderr)
        sys.exit(0)

    all_findings: list[Finding] = []
    for f in files:
        if f.exists():
            all_findings.extend(scan_file(f))

    # Sort by severity
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    all_findings.sort(key=lambda f: severity_order.get(f.severity, 99))

    if args.format == "json":
        print(json.dumps([asdict(f) for f in all_findings], indent=2))
    else:
        if not all_findings:
            print("✅ No security issues found.")
            sys.exit(0)

        severity_icons = {
            "critical": "🔴",
            "high": "🟠",
            "medium": "🟡",
            "low": "🔵",
        }

        print(f"\n{'='*60}")
        print(f"  Bicep Security Scanner — {len(all_findings)} finding(s)")
        print(f"  Scanned {len(files)} file(s)")
        print(f"{'='*60}\n")

        for f in all_findings:
            icon = severity_icons.get(f.severity, "⚪")
            print(f"{icon} [{f.severity.upper()}] {f.title}")
            print(f"   Rule: {f.rule_id}")
            print(f"   File: {f.file}:{f.line}")
            print(f"   Resource: {f.resource_name} ({f.resource_type})")
            print(f"   Issue: {f.description}")
            print(f"   Fix: {f.remediation}")
            print()

        # Summary
        counts = {}
        for f in all_findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        print(f"Summary: ", end="")
        print(" | ".join(f"{severity_icons.get(s, '⚪')} {s}: {c}" for s, c in counts.items()))


if __name__ == "__main__":
    main()
