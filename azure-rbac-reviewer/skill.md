---
name: azure-rbac-reviewer
description: >
  Reviews Azure RBAC role assignments defined in Bicep, ARM, or Terraform templates
  for least-privilege compliance. Detects overly broad role assignments such as Owner
  or Contributor at subscription scope, wildcard actions in custom role definitions,
  missing conditions, and stale assignments. Recommends scoped-down built-in roles and
  generates compliant replacements. USE FOR: RBAC review, least privilege audit,
  role assignment validation, custom role analysis, identity access management,
  Azure AD role compliance, Entra ID permissions.
allowed-tools: Read, Grep, Glob, Bash, Edit
version: 1.0.0
---

# Azure RBAC Reviewer

Analyze Azure Role-Based Access Control (RBAC) configurations in infrastructure-as-code for least-privilege compliance. This skill identifies overly permissive role assignments, evaluates custom role definitions, and recommends scoped-down alternatives aligned with Azure Security Benchmark and Zero Trust principles.

## When to Use

- Reviewing role assignments in Bicep / ARM / Terraform before deployment
- Auditing existing IaC for RBAC compliance
- Migrating from broad roles (Owner/Contributor) to least-privilege
- Evaluating custom role definitions for excessive permissions
- Preparing for security or compliance audits

## Built-In Roles — Risk Classification

### 🔴 High-Privilege Roles (Require Justification)

| Role | GUID | Risk |
|------|------|------|
| Owner | `8e3af657-a8ff-443c-a75c-2fe8c4bcb635` | Full control including RBAC management |
| Contributor | `b24988ac-6180-42a0-ab88-20f7382dd24c` | Full resource management (no RBAC) |
| User Access Administrator | `18d7d88d-d35e-4fb5-a5c3-7773c20a72d9` | Can assign any role to any identity |

### 🟠 Medium-Privilege Roles (Review Scope)

| Role | GUID | Risk |
|------|------|------|
| Key Vault Administrator | `00482a5a-887f-4fb3-b363-3b7fe8e74483` | Full Key Vault data plane access |
| Storage Blob Data Owner | `b7e6dc6d-f1e8-4753-8033-0f276bb0955b` | Full blob data access including RBAC |
| SQL Server Contributor | `6d8ee4ec-f05a-4a1d-8b00-a9b17e7b93ae` | Full SQL server management |
| Network Contributor | `4d97b98b-1d4f-4787-a291-c67834d212e7` | Full network management |

### ✅ Preferred Least-Privilege Alternatives

| Instead of | Use | When |
|------------|-----|------|
| Contributor | Reader + specific data role | Read access + specific operations |
| Storage Blob Data Owner | Storage Blob Data Reader | Read-only blob access |
| Key Vault Administrator | Key Vault Secrets User | Read secrets only |
| Owner | Contributor + separate RBAC assignment | Need resource management without full RBAC |
| Network Contributor | DNS Zone Contributor | DNS management only |

## Analysis Procedure

### Step 1: Discover Role Assignments

Search for RBAC-related resource declarations:

**Bicep:**
```
resource .* 'Microsoft.Authorization/roleAssignments@.*'
resource .* 'Microsoft.Authorization/roleDefinitions@.*'
```

**ARM JSON:**
```json
"type": "Microsoft.Authorization/roleAssignments"
"type": "Microsoft.Authorization/roleDefinitions"
```

**Terraform:**
```hcl
resource "azurerm_role_assignment"
resource "azurerm_role_definition"
```

Also search for:
- `roleDefinitionId` or `role_definition_id` references
- Inline role GUIDs
- Built-in role name references

### Step 2: Evaluate Role Assignments

For each role assignment, analyze:

#### 2a: Role Breadth
- Flag assignments using 🔴 High-Privilege roles
- Flag assignments using 🟠 Medium-Privilege roles at broad scopes
- Recommend least-privilege alternatives from the table above

#### 2b: Scope Analysis

Evaluate the assignment scope:

| Scope | Risk Level | Guidance |
|-------|-----------|----------|
| Management Group | 🔴 Critical | Almost never appropriate for service identities |
| Subscription | 🟠 High | Justify thoroughly — prefer resource group scope |
| Resource Group | 🟡 Medium | Acceptable for most service scenarios |
| Individual Resource | ✅ Low | Ideal — most restrictive scope |

Flag any assignment scoped higher than Resource Group for review.

#### 2c: Principal Type

Check the principal type of the assignment:

- **Service Principal / Managed Identity** — Must follow least privilege strictly
- **User** — Should use PIM (Privileged Identity Management) for high-privilege roles
- **Group** — Verify group membership is controlled and audited

#### 2d: Conditions

For role assignments at subscription scope or higher, check for ABAC conditions:

```bicep
properties: {
  condition: '...'
  conditionVersion: '2.0'
}
```

Missing conditions on broad assignments is a finding.

### Step 3: Evaluate Custom Role Definitions

For custom roles, check:

1. **Wildcard Actions** — Flag `*` in `actions` or `dataActions` arrays
2. **NotActions Gaps** — Verify `notActions` adequately constrain wildcard permissions
3. **Assignable Scopes** — Should not be `/` (root management group)
4. **Overlap with Built-in** — If a built-in role provides equivalent access, recommend it instead

### Step 4: Cross-Reference Identities

Where possible, trace role assignments back to the identities that use them:

1. Find managed identity resource declarations
2. Map `principalId` references to identity resources
3. Evaluate whether the assigned role matches the workload's actual needs

### Step 5: Generate Report

```markdown
## RBAC Review Report

### Summary

| Metric | Count |
|--------|-------|
| Total role assignments | N |
| 🔴 High-privilege | N |
| 🟠 Over-scoped | N |
| 🟡 Recommendations | N |
| ✅ Compliant | N |

### Findings

#### 🔴 [CRITICAL] Owner role at subscription scope

**File**: `main.bicep:45`
**Assignment**: Service Principal `webAppIdentity` → Owner
**Scope**: Subscription
**Justification Required**: Full control over all resources and RBAC

**Recommendation**: Replace with scoped Contributor + specific data roles

**Before:**
\`\`\`bicep
resource roleAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(subscription().id, webApp.id, ownerRoleId)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '8e3af657-a8ff-443c-a75c-2fe8c4bcb635')
    principalId: webApp.identity.principalId
    principalType: 'ServicePrincipal'
  }
}
\`\`\`

**After:**
\`\`\`bicep
resource roleAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: resourceGroup()
  name: guid(resourceGroup().id, webApp.id, readerRoleId)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'acdd72a7-3385-48ef-bd42-f606fba81ae7')  // Reader
    principalId: webApp.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

resource blobRoleAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: storageAccount
  name: guid(storageAccount.id, webApp.id, blobReaderRoleId)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '2a2b9908-6ea1-4ae2-8e65-a410df84e7d1')  // Storage Blob Data Reader
    principalId: webApp.identity.principalId
    principalType: 'ServicePrincipal'
  }
}
\`\`\`
```

### Step 6: Offer Remediation

Ask the user if they'd like to apply recommended changes. When applying:

1. Replace broad role assignments with scoped alternatives
2. Split single broad assignments into multiple specific ones
3. Add scope restrictions to resource group or resource level
4. Add ABAC conditions where appropriate
5. Replace custom roles with equivalent built-in roles

## Common Built-In Role GUIDs

| Role | GUID |
|------|------|
| Reader | `acdd72a7-3385-48ef-bd42-f606fba81ae7` |
| Contributor | `b24988ac-6180-42a0-ab88-20f7382dd24c` |
| Owner | `8e3af657-a8ff-443c-a75c-2fe8c4bcb635` |
| Storage Blob Data Reader | `2a2b9908-6ea1-4ae2-8e65-a410df84e7d1` |
| Storage Blob Data Contributor | `ba92f5b4-2d11-453d-a403-e96b0029c9fe` |
| Key Vault Secrets User | `4633458b-17de-408a-b874-0445c86b69e6` |
| Key Vault Crypto User | `12338af0-0e69-4776-bea7-57ae8d297424` |
| Monitoring Reader | `43d0d8ad-25c7-4714-9337-8ba259a9fe05` |
| Log Analytics Reader | `73c42c96-874c-492b-b04d-ab87d138a893` |
| AcrPull | `7f951dda-4ed3-4680-a7ca-43fe172d538d` |

## Boundaries

- Do NOT modify Azure RBAC assignments in live environments
- Do NOT access Azure AD / Entra ID to enumerate actual assignments
- Static analysis of IaC templates only
- Offer remediation but do NOT apply without user consent
