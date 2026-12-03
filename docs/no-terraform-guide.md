# Zero-Terraform Guide: Azure Bicep, PowerShell, Python & GitHub CLI (`gh api`) + JSON

Not every enterprise standardizes on Terraform. Many Microsoft-centric platform teams use **Azure Bicep** for Azure infrastructure and **PowerShell, Python, or `gh api` + JSON** for GitHub Enterprise governance.

## Honest Scope Boundary: What Can Bicep Configure?

| Plane | Native Azure Bicep Support | Recommended Tooling Without Terraform |
|---|---|---|
| **Azure Infrastructure** (Private AKS for ARC, Spoke VNet/Subnets, Key Vault, Private ACR, Event Hubs, Log Analytics, Sentinel, Staging/Prod OIDC Managed Identities & Federated Credentials) | **100% Native** (`bicep/azure-arc-aks/main.bicep`) | `az deployment group what-if / create` |
| **Microsoft Entra ID** (Security Groups, App Registrations, Role Assignments) | **Supported** via Bicep Microsoft Graph Extension (`msgraph-bicep-types`) | Azure Bicep + Microsoft Graph Bicep Extension or Microsoft Graph PowerShell |
| **GitHub Enterprise & Org Settings** (Org privileges, Custom Properties, Rulesets, Actions allowlist, SHA pinning) | **No native ARM/Bicep provider** (GitHub is external SaaS) | **Native PowerShell 7+ (`scripts/powershell-native/`)**, **GitHub CLI `gh api` + JSON (`scripts/gh-cli/`)**, or **Python (`src/gh_governance/`)** |
| **GitHub Copilot AI Controls, GHAS, Metrics & AI Credits** | **No native ARM/Bicep or Terraform v6.13 provider** | **Native PowerShell 7+**, **`gh api` + JSON**, or **Python (`governance` CLI)** |

---

## Choosing Your Operating Pattern

| Option | Azure Side | GitHub Org / Rulesets | Copilot AI Controls / GHAS / Reporting | Best Fit |
|---|---|---|---|---|
| **Pattern 1: Terraform-First** | `terraform/modules/azure-arc-aks/` | `terraform/modules/*` (`integrations/github ~> 6.13.0`) | `src/gh_governance/` (Python REST API) | Teams already operating multi-cloud Terraform state |
| **Pattern 2: Azure Bicep + Native PowerShell (Zero Terraform, Zero Python)** | `bicep/azure-arc-aks/main.bicep` | `scripts/powershell-native/Apply-OrgAndRulesetBaseline.ps1` + JSON | `Apply-CopilotAiGovernance.ps1` & `Export-CopilotAndBillingReports.ps1` | Microsoft/Windows/Azure platform engineering teams |
| **Pattern 3: Azure Bicep + Python CLI (Zero Terraform)** | `bicep/azure-arc-aks/main.bicep` | `src/gh_governance/` (REST `2026-03-10` + GraphQL) | `governance copilot`, `security`, `compliance`, `report` | Platform teams wanting YAML policy validation, compliance scoring & HTML dashboards without Terraform |
| **Pattern 4: `gh api` + Declarative JSON** | `bicep/azure-arc-aks/main.bicep` | `scripts/gh-cli/github-admin-commands.ps1` + `scripts/json-payloads/*.json` | `gh api` one-liners | Fast Day-1 admin walkthroughs & GitHub Actions pipelines |

---

## Quick Verification Commands (No Terraform Required)

### 1. Validate Azure Bicep Landing Zone (ARC on AKS + OIDC + Event Hubs)
```powershell
az bicep build --file bicep/azure-arc-aks/main.bicep --stdout | Out-Null
# Preview against Azure (no changes applied):
# az deployment group what-if --resource-group rg-gh-arc-prod-weu --template-file bicep/azure-arc-aks/main.bicep --parameters bicep/azure-arc-aks/main.bicepparam
```

### 2. Dry-Run Native PowerShell 7+ GitHub REST Automation (Zero Python, Zero Terraform)
```powershell
.\scripts\powershell-native\Apply-OrgAndRulesetBaseline.ps1 -Org "enterprise-core" -DryRun
.\scripts\powershell-native\Apply-CopilotAiGovernance.ps1 -Enterprise "enterprise-platform" -SourceOrgId 42001 -DryRun
.\scripts\powershell-native\Export-CopilotAndBillingReports.ps1 -Enterprise "enterprise-platform" -Org "enterprise-core" -DryRun
```

### 3. Run Python Governance CLI (YAML + REST API + Compliance Engine)
```powershell
.\scripts\Invoke-Governance.ps1 -Command validate
.\scripts\Invoke-Governance.ps1 -Command compliance -Mock
.\scripts\Invoke-Governance.ps1 -Command report -Mock
```
