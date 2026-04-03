---
name: bicep-deployment-validator
description: >
  Validates Azure Bicep templates for correctness, best practices, and deployment
  readiness. Checks parameter completeness, resource dependencies, API version currency,
  naming conventions, and module structure. Can run 'az bicep build' to catch syntax
  errors and 'az deployment group what-if' to preview changes before deployment.
  USE FOR: Bicep validation, template linting, pre-deployment checks, what-if analysis,
  Bicep build errors, parameter file validation, deployment troubleshooting.
allowed-tools: Read, Grep, Glob, Bash, Edit
version: 1.0.0
---

# Bicep Deployment Validator

Validate Azure Bicep templates for correctness, best practices, and deployment readiness. This skill combines static analysis with optional Azure CLI integration to catch issues before they reach production.

## When to Use

- Before submitting a PR with Bicep changes
- Debugging Bicep compilation or deployment errors
- Validating parameter files match template expectations
- Checking for deprecated API versions or resource properties
- Running what-if analysis before deployment

## Analysis Procedure

### Step 1: Discover Templates

Locate all Bicep files and their associated parameter files:

```
**/*.bicep
**/*.bicepparam
**/parameters*.json
**/params*.json
```

Map each main template to its parameter files by naming convention or directory structure.

### Step 2: Syntax Validation

Run `az bicep build` to catch compilation errors:

```bash
az bicep build --file <template.bicep> --stdout 2>&1
```

If `az` CLI is not available, perform manual syntax checks:
- Balanced braces and brackets
- Valid resource type strings (format: `Provider/resourceType@apiVersion`)
- Proper string interpolation syntax (`'${variable}'`)
- Valid decorator usage (`@description`, `@minLength`, `@allowed`, etc.)
- No duplicate resource symbolic names

### Step 3: Parameter Validation

For each template, verify:

1. **Required parameters** — All parameters without defaults have values in parameter files
2. **Type matching** — Parameter values match declared types (`string`, `int`, `bool`, `array`, `object`)
3. **Allowed values** — Values comply with `@allowed()` decorators
4. **Constraints** — Values satisfy `@minLength`, `@maxLength`, `@minValue`, `@maxValue`
5. **Secure parameters** — Parameters marked `@secure()` are not hardcoded in param files

### Step 4: API Version Check

Verify API versions are current:

| Resource Provider | Recommended Min API Version |
|---|---|
| Microsoft.Storage/storageAccounts | 2023-01-01 |
| Microsoft.Web/sites | 2023-01-01 |
| Microsoft.KeyVault/vaults | 2023-07-01 |
| Microsoft.Network/* | 2023-09-01 |
| Microsoft.Compute/virtualMachines | 2024-03-01 |
| Microsoft.Sql/servers | 2023-05-01-preview |
| Microsoft.ContainerService/managedClusters | 2024-01-01 |
| Microsoft.App/containerApps | 2023-05-01 |

Flag any API version older than 2 years as outdated.

### Step 5: Best Practices Check

Evaluate templates against Bicep best practices:

#### Naming & Structure
- [ ] Parameters have `@description()` decorators
- [ ] Resources use symbolic names (not `name` property for references)
- [ ] Variables are used to reduce repetition
- [ ] Modules are used for reusable components
- [ ] File names follow a consistent convention

#### Dependencies
- [ ] Explicit dependencies use `dependsOn` only when implicit dependencies aren't sufficient
- [ ] No circular dependencies exist
- [ ] Child resources use `parent` property instead of string concatenation
- [ ] Resource references use `.id`, `.name`, `.properties` instead of `resourceId()` function

#### Output Safety
- [ ] Outputs do not expose secrets or connection strings
- [ ] Outputs use `@secure()` decorator when returning sensitive values
- [ ] List* functions are not used in outputs (e.g., `listKeys()`)

#### Module Best Practices
- [ ] Modules use versioned registry references when available
- [ ] Module parameters are passed explicitly (no ambient state)
- [ ] Conditions use ternary expressions properly

### Step 6: What-If Analysis (Optional)

If the user provides Azure context (subscription, resource group), run what-if:

```bash
az deployment group what-if \
  --resource-group <rg-name> \
  --template-file <template.bicep> \
  --parameters <params.json> \
  --no-pretty-print
```

Parse the output and present changes in a readable format:

| Resource | Change Type | Details |
|----------|-------------|---------|
| storageAccount1 | Create | New Standard_LRS storage account |
| appService1 | Modify | SKU: S1 → P1v3 |
| oldResource | Delete | Will be removed |
| vnet1 | NoChange | No modifications |

### Step 7: Generate Report

```markdown
## Bicep Validation Report

### Template: `main.bicep`

**Compilation**: ✅ Passed / ❌ Failed (N errors)
**Parameters**: ✅ Complete / ⚠️ N missing values
**API Versions**: ✅ Current / ⚠️ N outdated
**Best Practices**: ✅ N/N passed / ⚠️ N issues

### Issues Found

| # | Severity | Category | File | Description |
|---|----------|----------|------|-------------|
| 1 | Error | Syntax | main.bicep:42 | Missing closing brace |
| 2 | Warning | API Version | modules/storage.bicep:5 | API version 2021-02-01 is outdated |
| 3 | Info | Best Practice | main.bicep:10 | Parameter 'location' missing @description |
```

### Step 8: Offer Fixes

For each fixable issue, offer to apply corrections:
- Update outdated API versions
- Add missing `@description` decorators
- Fix resource reference patterns
- Correct parameter type mismatches

## Common Bicep Errors Reference

| Error Code | Description | Fix |
|------------|-------------|-----|
| BCP001 | Expected `{` | Check for missing braces in resource blocks |
| BCP018 | Expected `=` | Verify assignment syntax |
| BCP032 | Value type mismatch | Check parameter/variable types |
| BCP035 | Missing required property | Add the required property to the resource |
| BCP036 | Property not expected | Remove invalid property or check API version |
| BCP037 | Not a valid property | Check spelling and API version compatibility |
| BCP081 | Resource type not found | Verify provider namespace and resource type |

## Boundaries

- What-if analysis requires Azure CLI authentication and valid subscription context
- Do NOT deploy resources — validation and preview only
- Do NOT store or log Azure credentials
- Offer fixes but do NOT apply without user consent
