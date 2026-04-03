---
name: azure-nsg-auditor
description: >
  Audits Azure Network Security Group (NSG) configurations defined in Bicep, ARM JSON,
  or Terraform for overly permissive rules, missing deny-all baselines, and risky port
  exposure. Flags rules that allow unrestricted inbound access to sensitive ports (SSH,
  RDP, SQL, etc.) and generates hardened replacements. USE FOR: NSG review, network
  security audit, firewall rule analysis, port exposure check, inbound rule validation.
allowed-tools: Read, Grep, Glob, Bash, Edit
version: 1.0.0
---

# Azure NSG Auditor

Analyze Network Security Group configurations across Bicep, ARM JSON, and Terraform files to identify overly permissive rules, exposed management ports, missing deny-all baselines, and non-compliant network access patterns.

## When to Use

- Reviewing network security posture in infrastructure-as-code
- Validating NSG rules before deployment
- Auditing existing templates for compliance with CIS Azure Benchmark
- Investigating lateral movement risk within Azure virtual networks

## Sensitive Ports Reference

| Port | Service | Risk |
|------|---------|------|
| 22 | SSH | Remote shell access — restrict to bastion/jump hosts |
| 3389 | RDP | Windows remote desktop — high-value target for brute force |
| 1433 | MSSQL | Database access — should use private endpoints |
| 3306 | MySQL | Database access — should use private endpoints |
| 5432 | PostgreSQL | Database access — should use private endpoints |
| 443 | HTTPS | Generally safe but review if exposed to `*` |
| 80 | HTTP | Unencrypted web traffic — redirect to 443 |
| 445 | SMB | File sharing — never expose publicly |
| 1521 | Oracle DB | Database access — should be internal only |
| 27017 | MongoDB | Database access — should be internal only |

## Analysis Procedure

### Step 1: Discover NSG Definitions

Search for NSG resource declarations across supported formats:

**Bicep patterns:**
```
resource .* 'Microsoft.Network/networkSecurityGroups@.*'
resource .* 'Microsoft.Network/networkSecurityGroups/securityRules@.*'
```

**ARM JSON patterns:**
```json
"type": "Microsoft.Network/networkSecurityGroups"
"type": "Microsoft.Network/networkSecurityGroups/securityRules"
```

**Terraform patterns:**
```hcl
resource "azurerm_network_security_group"
resource "azurerm_network_security_rule"
```

### Step 2: Extract Security Rules

For each NSG, extract all security rules and their properties:

- `name` — rule name
- `priority` — rule priority (100-4096)
- `direction` — Inbound or Outbound
- `access` — Allow or Deny
- `protocol` — TCP, UDP, ICMP, or `*`
- `sourceAddressPrefix` / `sourceAddressPrefixes` — source CIDR or service tag
- `destinationPortRange` / `destinationPortRanges` — target port(s)
- `destinationAddressPrefix` — target CIDR or service tag

### Step 3: Evaluate Rules

Apply the following checks to each rule:

#### 3a: Unrestricted Source

Flag any **Allow** rule where `sourceAddressPrefix` is:
- `*` (any source)
- `0.0.0.0/0` (all IPv4)
- `Internet` (Internet service tag)

**Severity:** 🔴 Critical if targeting sensitive ports, 🟠 High otherwise.

#### 3b: Wildcard Destination Ports

Flag any **Allow** rule where `destinationPortRange` is `*` (all ports).

**Severity:** 🔴 Critical — this allows access to every service on the target.

#### 3c: Sensitive Port Exposure

Flag any **Allow** rule where `destinationPortRange` includes a sensitive port (see table above) AND `sourceAddressPrefix` is not a private IP range or specific service tag.

**Severity:** 🔴 Critical for ports 22, 3389; 🟠 High for database ports.

#### 3d: Missing Deny-All Baseline

Check whether the NSG includes a low-priority deny-all inbound rule (e.g., priority 4096, action Deny, source `*`, destination `*`).

**Severity:** 🟡 Medium if missing.

#### 3e: Overly Broad Protocol

Flag any **Allow** rule where `protocol` is `*` (all protocols).

**Severity:** 🟡 Medium — should specify TCP or UDP explicitly.

#### 3f: Priority Conflicts

Check for rules with conflicting priorities or allow rules that are shadowed by higher-priority deny rules.

**Severity:** 🔵 Low — informational.

### Step 4: Generate Report

Present findings using the following format:

```markdown
## NSG Audit Report

### NSG: `nsgName` (file: path/to/file.bicep)

| # | Severity | Rule Name | Issue | Port(s) | Source | Recommendation |
|---|----------|-----------|-------|---------|--------|----------------|
| 1 | 🔴 Critical | AllowSSH | Unrestricted SSH | 22 | * | Restrict to bastion IP range |
| 2 | 🟠 High | AllowAll | Wildcard ports | * | 10.0.0.0/8 | Specify required ports only |
```

### Step 5: Provide Hardened Replacements

For each critical or high finding, generate a corrected rule. Example:

**Before (insecure):**
```bicep
{
  name: 'AllowSSH'
  properties: {
    priority: 100
    direction: 'Inbound'
    access: 'Allow'
    protocol: 'Tcp'
    sourceAddressPrefix: '*'
    destinationPortRange: '22'
    destinationAddressPrefix: '*'
    sourcePortRange: '*'
  }
}
```

**After (hardened):**
```bicep
{
  name: 'AllowSSH-BastionOnly'
  properties: {
    priority: 100
    direction: 'Inbound'
    access: 'Allow'
    protocol: 'Tcp'
    sourceAddressPrefix: '10.0.1.0/24'  // Bastion subnet
    destinationPortRange: '22'
    destinationAddressPrefix: 'VirtualNetwork'
    sourcePortRange: '*'
  }
}
```

### Step 6: Offer Remediation

Ask the user if they want fixes applied. If yes, use the Edit tool to replace insecure rules with hardened versions.

## Boundaries

- Do NOT deploy or modify Azure resources directly
- Do NOT make changes without user confirmation
- Do NOT scan running Azure environments (static analysis only)
- Report findings for manual review — do not auto-fix without consent
