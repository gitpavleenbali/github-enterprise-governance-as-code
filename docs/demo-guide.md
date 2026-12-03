# Step-by-Step Assessment & Live Demo Execution Guide (`docs/demo-guide.md`)

This guide walks **Enterprise Owners, Organization Owners, Platform Engineers, and Security Architects** through running the **Self-Guiding 6-Stage Initial Assessment Wizard (`Start-GitHubInitialAssessment.ps1`)** against **your own GitHub account, Organization, Enterprise, and Repositories**, followed by step-by-step execution commands for each of the **7 Architecture & Implementation Modules**.

---

## Part 1 — Running the Self-Guiding Initial Assessment on Your Own GitHub Account

The centralized assessment wizard (`.\Start-GitHubInitialAssessment.ps1`) is **100% self-guiding and zero-password**. You never type a password, Personal Access Token (PAT), or hardcoded username into the script.

### Step 1: Clone the Repository & Open PowerShell 7
```powershell
git clone https://github.com/gitpavleenbali/github-enterprise-governance-as-code.git
cd github-enterprise-governance-as-code
```

### Step 2: Launch the Self-Guiding Assessment Wizard for Your Account
```powershell
# Launch the wizard (checks dependencies, opens GitHub Browser Sign-In if needed, and lets you select your Org & Repo)
.\Start-GitHubInitialAssessment.ps1 -InteractiveLogin -OpenHtmlReport
```

*(If you are already signed into `gh` CLI and want to jump straight to the interactive Org/Repo selector without reopening the browser login prompt, simply run:)*
```powershell
.\Start-GitHubInitialAssessment.ps1
```

*(Or, if you want to target a specific Enterprise, Organization, and Repository directly on the command line:)*
```powershell
.\Start-GitHubInitialAssessment.ps1 `
  -Enterprise "<your-enterprise-slug>" `
  -Owner "<your-org-or-username>" `
  -Repo "<your-repository-name>" `
  -OpenHtmlReport
```

---

### What Happens Automatically When You Run `.\Start-GitHubInitialAssessment.ps1`

| Wizard Stage | What Happens in Your Terminal | Live API / Local Verification Performed |
|---|---|---|
| **Stage 0A: Self-Guiding Dependency & Prerequisite Builder** | Checks for `git`, GitHub CLI (`gh`), Python 3.11+, and local `.venv` packages (`PyYAML`, `jsonschema`, `requests`). If any tool or package is missing, prompts **`[Y/n]`** in the terminal and installs/builds it automatically via `winget` / `brew` / `apt` and `python -m venv .venv`. | Verifies tool versions and builds `.venv` in-place. |
| **Stage 0B: Zero-Password GitHub Browser Sign-In & Scope Selector** | Opens the official **GitHub OAuth Browser Sign-In Window** (`gh auth login --web`). Once authorized, queries your live GitHub profile (`GET /user`), lists your **GitHub Organizations** (`GET /user/orgs`), and lists your **Repositories** (`/orgs/{org}/repos` or `/users/{user}/repos`) so you can pick your target Org and Repo by number. | `GET /user`<br>`GET /user/orgs`<br>`GET /orgs/{org}/repos` |
| **Stage 1: Enterprise Overview, Policies, Security & Billing** | Evaluates 7 Enterprise-level controls: GHEC + EMU deployment model, EU Data Residency, single-primary-org topology, Entra ID SAML/SCIM & 2–5 Owners w/ PIM, Custom Roles, Repository/Actions/PAT/Deploy Key policies, IP Allow List & Corporate Proxy SKU segregation, Enterprise Security Configurations (`enterprise_enforced`), and **GitHub AI Credits ($0.01/cr; 1,900/3,900 pooled + ULBs & Cost Centers)**. | `config/enterprise.yaml`<br>`config/identity.yaml`<br>`config/billing-reporting.yaml` |
| **Stage 2: Enterprise AI Controls (`Agents` \| `Copilot` \| `MCP`)** | Evaluates 8 AI Controls: `.github-private` configuration source (`copilot/managed-settings.json` with `disableBypassPermissionsMode: true`), **GitHub Agentic Workflows (`gh-aw`) + APM (`apm-policy.yaml`)**, Partner/Remote Agents (Claude, Codex) & 5 Cloud Agent PR gates, Copilot Access & Content Exclusion, Allowed Models (fail-closed default), Public Code Matching (`block`), **GitHub Spark (`Force Spark repo creation within the organization`)**, and **Azure API Center v0.1 MCP Registry**. | `config/copilot.yaml`<br>`config/ai-models.yaml`<br>`config/agents.yaml`<br>`config/mcp.yaml` |
| **Stage 3: Organization Settings & `.github-private/policies/` GitOps** | Queries your live GitHub Organization (`GET /orgs/{org}`) and evaluates 9 controls: Billing & Plans, Org/Repo Roles & Security Managers, Member Privileges (`default_repository_permission = none`, block public repos/pages/forking), Repository Custom Properties (`repository_tier`) & Layered Branch/Tag/Push Rulesets, Codespaces, Org Copilot (*Access, Policies, Models, Custom Instructions, Custom Model [BYOK], Content Exclusion, Coding Agent*), and the 7-file `.github-private/policies/*.yml` GitOps bundle. | `GET /orgs/{org}`<br>`GET /orgs/{org}/rulesets`<br>`GET /orgs/{org}/properties/schema`<br>`GET /orgs/{org}/copilot/billing` |
| **Stage 4: Live Repository Settings & `.github/` GitOps Policy Service** | Queries your live Repository via GitHub REST API (`2026-03-10`) and Git Tree (`GET /repos/{owner}/{repo}/git/trees/{branch}?recursive=1`) across 23 controls: Visibility, Default Branch (`main`), Squash Merge, `delete_branch_on_merge`, `web_commit_signoff_required`, Wiki surface, `.github/CODEOWNERS`, Active Rulesets, `GITHUB_TOKEN` (`read-only`), Full 40-char SHA Pinning, Protected Environments (`staging`/`production` OIDC), GitHub Models, Webhooks, Secret Scanning, Push Protection, Validity Checks, Non-Provider/AI Secrets, Dependabot, Repo Copilot, and `.github/{acl,compliance,policies}/*.yml`. | `GET /repos/{owner}/{repo}`<br>`GET /repos/{owner}/{repo}/rulesets`<br>`GET /repos/{owner}/{repo}/actions/permissions`<br>`GET /repos/{owner}/{repo}/actions/permissions/workflow`<br>`GET /repos/{owner}/{repo}/environments`<br>`GET /repos/{owner}/{repo}/git/trees/{branch}?recursive=1` |
| **Stage 5: Ephemeral ARC on Private AKS, Agent 365 & Azure SRE Agent** | Evaluates 3 Cloud & Observability controls: Ephemeral ARC runners on Private AKS (Terraform + Native Bicep + Diagnostic Runbook), **Microsoft Agent 365 Observability** (Purview DSPM for AI `AIInvokeAgent`/`AIExecuteTool` + Defender `CloudAppEvents`), and **Azure SRE Agent** (`Review Mode` + BYO GitHub App + MCP + `TraceId` KQL). | `terraform/modules/azure-arc-aks/`<br>`bicep/azure-arc-aks/main.bicep`<br>`scripts/arc-aks/azure-monitor-kql-queries.kql` |

---

### Persistent Assessment Records Created on Every Run
Every time you run `.\Start-GitHubInitialAssessment.ps1`, it prints the color-coded 6-stage terminal report **AND** writes permanent files to disk so your assessment record stays available even after you close the terminal:

1. **Interactive HTML Executive Scorecard:** `docs/assessment/well-architected-assessment.html`
   - Includes Stage 1–5 progress cards, 5-Pillar Well-Architected breakdown, live Verdict/Stage/Pillar search filters, 1-click copyable CLI/IaC remediation commands, CSV/MD/JSON download buttons, and a **Print / Save as PDF** button.
2. **Permanent Markdown Assessment Report:** `docs/assessment/well-architected-assessment.md`
3. **Excel-Ready UTF-8 BOM CSV Spreadsheet:** `docs/assessment/well-architected-assessment.csv`
4. **Structured JSON Output:** `docs/assessment/well-architected-assessment.json`
5. **Timestamped Audit History Copies:** `docs/assessment/history/assessment-<owner>-<repo>-<timestamp>.{html,md}`

---

## Part 2 — Module-by-Module Live Demo Commands (Terraform & Zero-Terraform Options)

### Module 1 & 2 — Validate Policy-as-Code YAML Schemas & Discover Organization Posture
```powershell
# 1. Validate all 15 YAML configuration files against the JSON Schema
.\scripts\Invoke-Governance.ps1 -Command validate

# 2. Run Organization Discovery & Readiness Assessment
.\scripts\Invoke-Governance.ps1 -Command discover -Mock
.\scripts\Invoke-Governance.ps1 -Command assess -Mock
```

### Module 3 & 4 — Apply Organization, Ruleset & Copilot AI Governance (Choose Your Tooling)

#### Option A: Terraform (`integrations/github ~> 6.13.0` + `hashicorp/azurerm ~> 4.0`)
```powershell
terraform -chdir=terraform fmt -check -recursive
terraform -chdir=terraform validate
terraform -chdir=terraform/environments/prod validate
```

#### Option B: Pure PowerShell 7+ REST/GraphQL (`2026-03-10`) + Declarative JSON Payloads (Zero Terraform)
```powershell
# Preview (DryRun) Organization hardening, Actions SHA pinning & Tier 1 Ruleset
.\scripts\powershell-native\Apply-OrgAndRulesetBaseline.ps1 -Org "<your-org>" -DryRun

# Preview (DryRun) Enterprise Copilot Model Policies, Cloud Agent & .github-private source
.\scripts\powershell-native\Apply-CopilotAiGovernance.ps1 -Enterprise "<your-enterprise>" -SourceOrgId 42001 -DryRun
```

#### Option C: GitHub CLI (`gh api`) + Declarative JSON Payloads
```powershell
# Apply Organization settings and Tier 1 Ruleset directly via gh api
gh api -X PATCH -H "X-GitHub-Api-Version: 2026-03-10" /orgs/<your-org> --input scripts/json-payloads/org-settings.json
gh api -X POST  -H "X-GitHub-Api-Version: 2026-03-10" /orgs/<your-org>/rulesets --input scripts/json-payloads/org-ruleset-tier1.json
```

### Module 5 — Reporting, Analytics, 30-Day Seat Reclamation & AI Credits FinOps
```powershell
# Generate Executive Compliance & Drift Reports (JSON, CSV, Markdown, HTML Dashboard)
.\scripts\Invoke-Governance.ps1 -Command compliance -Action scan -Mock
.\scripts\Invoke-Governance.ps1 -Command drift -Mock

# Export Copilot 28d/1d NDJSON Metrics, >30d Inactive Seats & AI Credits by Cost Center
.\scripts\Invoke-Governance.ps1 -Command report -Mock
.\scripts\powershell-native\Export-CopilotAndBillingReports.ps1 -Enterprise "<your-enterprise>" -Org "<your-org>" -DryRun
```

### Module 6 — Ephemeral ARC Runners on Private AKS (Terraform, Bicep & Live Diagnostics)
```powershell
# Validate Native Azure Bicep Template & Parameter File (Zero-Terraform Azure Deployment)
az bicep build --file bicep\azure-arc-aks\main.bicep
az bicep build-params --file bicep\azure-arc-aks\main.bicepparam

# Run the 5-Step ARC on AKS Admin Diagnostic Runbook
.\scripts\arc-aks\Diagnose-ArcRunners.ps1
```

### Module 7 — Copilot Cloud Agent, GitHub Agentic Workflows (`gh-aw`), Agent 365 & Azure SRE Agent
```powershell
# Inspect the Repository Custom Agent & 5-Job Agentic Workflows (gh-aw)
Get-ChildItem .github\agents\, .github\agentic-workflows\

# Inspect the 7 Microsoft Sentinel, Purview Agent 365 & Azure SRE Agent KQL Queries
Get-Content .\scripts\arc-aks\azure-monitor-kql-queries.kql
```
