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
# Launch the wizard (checks dependencies, reuses an existing GitHub CLI session or opens Browser Sign-In if needed, and lets you select your Org & Repo)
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
| **Stage 0B: Zero-Password GitHub Browser Sign-In & Role-Aware Scope Selector** | Reuses a valid `gh` login. If no session exists, opens official Browser OAuth. Detects Enterprise, Organization, and Repository admin scope. Multiple scopes appear as numbered choices; repository selection includes `0 = skip repository assessment`. | GraphQL `viewer.enterprises` (`read:enterprise`)<br>`GET /user/memberships/orgs`<br>`GET /user/repos` |
| **Stage 1: Enterprise Overview, Policies, Security & Billing** | Queries supported read-only Enterprise APIs. Settings without accessible API evidence are `NOT_ASSESSED`; local project files are never substituted. | `GET /enterprises/{enterprise}/organizations`<br>`GET /enterprises/{enterprise}/admins`<br>`GET /enterprises/{enterprise}/actions/permissions`<br>`GET /enterprises/{enterprise}/code-security/configurations`<br>billing usage endpoints |
| **Stage 2: Enterprise AI Controls (`Agents` \| `Copilot` \| `MCP`)** | Queries live Enterprise Copilot model/feature/custom-agent endpoints and the selected Organization's live `.github-private` tree. | `/enterprises/{enterprise}/copilot/*`<br>`GET /repos/{org}/.github-private/git/trees/main?recursive=1` |
| **Stage 3: Organization Settings & `.github-private/policies/` GitOps** | Queries your live GitHub Organization (`GET /orgs/{org}`) and evaluates 9 controls: Billing & Plans, Org/Repo Roles & Security Managers, Member Privileges (`default_repository_permission = none`, block public repos/pages/forking), Repository Custom Properties (`repository_tier`) & Layered Branch/Tag/Push Rulesets, Codespaces, Org Copilot (*Access, Policies, Models, Custom Instructions, Custom Model [BYOK], Content Exclusion, Coding Agent*), and the 7-file `.github-private/policies/*.yml` GitOps bundle. | `GET /orgs/{org}`<br>`GET /orgs/{org}/rulesets`<br>`GET /orgs/{org}/properties/schema`<br>`GET /orgs/{org}/copilot/billing` |
| **Stage 4: Live Repository Settings & `.github/` GitOps Policy Service** | Queries your live Repository via GitHub REST API (`2026-03-10`) and Git Tree (`GET /repos/{owner}/{repo}/git/trees/{branch}?recursive=1`) across 23 controls: Visibility, Default Branch (`main`), Squash Merge, `delete_branch_on_merge`, `web_commit_signoff_required`, Wiki surface, `.github/CODEOWNERS`, Active Rulesets, `GITHUB_TOKEN` (`read-only`), Full 40-char SHA Pinning, Protected Environments (`staging`/`production` OIDC), GitHub Models, Webhooks, Secret Scanning, Push Protection, Validity Checks, Non-Provider/AI Secrets, Dependabot, Repo Copilot, and `.github/{acl,compliance,policies}/*.yml`. | `GET /repos/{owner}/{repo}`<br>`GET /repos/{owner}/{repo}/rulesets`<br>`GET /repos/{owner}/{repo}/actions/permissions`<br>`GET /repos/{owner}/{repo}/actions/permissions/workflow`<br>`GET /repos/{owner}/{repo}/environments`<br>`GET /repos/{owner}/{repo}/git/trees/{branch}?recursive=1` |
| **Stage 5: Ephemeral ARC on Private AKS, Agent 365 & Azure SRE Agent** | `NOT_ASSESSED` in this GitHub-only workflow. Use a separate Azure live assessment for AKS, Agent 365, Purview, Sentinel, and Azure SRE Agent. | Separate Azure evidence required |

---

### Educational Terminal Stage Gates

Before each Stage 1–5 assessment, the wizard pauses so administrators can learn what is about to be checked:

```text
------------------------------------------------------------------------------------------------
>> Stage 3: Customer Organization Governance
  What this stage will check:
    - Review Organization base repository permissions and public-repository creation rights.
    - Inspect repository custom-property schema and active Organization rulesets.
    - Count Organization owners and review Actions defaults.
    - Inspect Organization Copilot and code-security posture.
  Live API / evidence used:
    - GET /orgs/{org}
    - GET /orgs/{org}/rulesets
    - GET /orgs/{org}/properties/schema
    - GET /orgs/{org}/copilot/*
  Code path / file called:
    - Start-GitHubInitialAssessment.ps1
    - src/gh_governance/cli.py
    - src/gh_governance/governance/waf_assessor.py
  How results are handled:
    - Accessible live evidence is evaluated as PASS, WARN, or FAIL.
    - Missing permissions and unsupported APIs become NOT_ASSESSED.
    - Local YAML is never substituted as customer evidence.
  ? Press Enter to continue with Stage 3 [Y/n]
```

Press **Enter** or **Y** to continue. Enter **N** to stop before that stage. For CI or other unattended execution, pass `-AutoApprove`.

---

### Persistent Assessment Records Created on Every Run
Every time you run `.\Start-GitHubInitialAssessment.ps1`, it prints the color-coded 6-stage terminal report **AND** writes permanent files to disk so your assessment record stays available even after you close the terminal:

1. **Interactive HTML Executive Scorecard:** `docs/assessment/well-architected-assessment.html`
   - Includes Stage 1–5 progress cards, 5-Pillar Well-Architected breakdown, live Verdict/Stage/Pillar search filters, 1-click copyable CLI/IaC remediation commands, XLSX/CSV/MD/JSON download buttons, and a **Print / Save as PDF** button.
2. **Permanent Markdown Assessment Report:** `docs/assessment/well-architected-assessment.md`
3. **Prefilled Native Excel Workbook:** `docs/assessment/well-architected-assessment.xlsx`
   - Summary sheet with scope, score, verdict totals, and clickable links.
   - Controls sheet with all evidence and editable `reviewer_notes`, `remediation_owner`, `target_date`, and `review_status` columns.
   - Collection Errors sheet for endpoint-level evidence gaps.
4. **Excel-Ready UTF-8 BOM CSV Spreadsheet:** `docs/assessment/well-architected-assessment.csv`
5. **Structured JSON Output:** `docs/assessment/well-architected-assessment.json`
6. **Timestamped Audit History Copies:** `docs/assessment/history/assessment-<owner>-<repo>-<timestamp>.{html,md}`

At completion, the terminal prints each artifact's absolute local path and a clickable `file:///` link, including the prefilled Excel workbook.

Each row includes an evidence source. The verified score includes only `PASS`, `WARN`, and `FAIL` controls backed by customer GitHub API or customer repository evidence. `NOT_ASSESSED` and `ORG_UPGRADE_REQUIRED` are reported separately. Local files from this assessment project are not customer evidence.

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
