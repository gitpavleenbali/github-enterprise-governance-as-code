# GitHub Enterprise Governance-as-Code

[![Governance CI](https://github.com/gitpavleenbali/github-enterprise-governance-as-code/actions/workflows/terraform-validate.yml/badge.svg)](https://github.com/gitpavleenbali/github-enterprise-governance-as-code/actions/workflows/terraform-validate.yml)
[![Interactive Portal](https://img.shields.io/badge/Interactive%20Portal-GitHub%20Pages-0078d4?logo=github)](https://gitpavleenbali.github.io/github-enterprise-governance-as-code/)
[![Sample Scorecard](https://img.shields.io/badge/Sample%20Scorecard-HTML%20%26%20Excel-6f42c1?logo=github)](https://gitpavleenbali.github.io/github-enterprise-governance-as-code/assessment/well-architected-assessment.html)
[![Executive Brief](https://img.shields.io/badge/Executive%20Brief-PDF-1a7f37?logo=adobeacrobatreader)](docs/brief/GitHub-Enterprise-Governance-Architecture-Brief.pdf)

A production-ready **GitHub Enterprise Governance-as-Code & Live Settings Audit Kit** aligned with the **GitHub Well-Architected Framework** and **Microsoft Zero Trust Reference Architecture**.

Use this repository to:
1. **Audit your current GitHub settings live** across **Enterprise**, **Organization**, and (optional) **Repository** layers in ~5 minutes — read-only, zero passwords, with an interactive HTML dashboard and prefilled Excel workbook (`.xlsx`).
2. **Define governance policies declaratively as code** (`config/*.yaml`, `.github/` GitOps policies, and `.github-private/` AI managed settings).
3. **Deploy guardrails using your preferred stack** — **Terraform**, **Azure Bicep + PowerShell**, **`gh api` + JSON**, or the **Python `governance` CLI**.

> **Guiding Principle:** *Empower developers and Copilot agents inside the engineering loop while enforcing clear, automated guardrails as changes move toward production.*

---

## 1. Quick Start: Run a Live GitHub Settings Audit

Run the self-guiding wizard against **your own GitHub account**. It reuses an active `gh` login (or opens browser OAuth if you are not signed in), detects your Enterprise / Organization / Repository admin roles, walks through **3 interactive stages** via official GitHub REST APIs (`2026-03-10`), and saves permanent reports to `docs/assessment/`.

```powershell
# 1. Clone and enter the repository
git clone https://github.com/gitpavleenbali/github-enterprise-governance-as-code.git
cd github-enterprise-governance-as-code

# 2. Launch the interactive 3-stage Settings Audit Wizard
.\Start-GitHubInitialAssessment.ps1
```

**What the wizard checks (read-only settings only — no source code is scanned):**
- **Stage 1 — Enterprise Settings & AI Controls:** Organizations, admins, Actions permissions, Audit Log Streams, Code Security Configurations, Billing Budgets & AI Credits, and Copilot Allowed Models, Feature Policies, and Custom-Agent Source.
- **Stage 2 — Organization Settings:** Base permissions, public repo restriction, 2FA enforcement, Org & Custom Repo Roles, Billing Budgets, Moderation, Custom Properties, Rulesets, Actions defaults, Codespaces, Code Security & AI Scan, and Copilot Billing, Models, Content Exclusion & Coding Agent.
- **Stage 3 — Optional Repository Settings (`[0]` to skip):** General settings, Collaborators & Teams, Rulesets/Branch Protection, Actions & SHA pinning, Environments, Webhooks TLS, Copilot Cloud Agent, Pages HTTPS, Custom Properties, Secret Scanning, Push Protection, Validity Checks, Dependabot, CodeQL, Code Quality (Preview), Deploy Keys, and Secrets/Variables inventory.

**Outputs created on every run (`docs/assessment/`):**
- **Interactive HTML Scorecard:** [`well-architected-assessment.html`](docs/assessment/well-architected-assessment.html) *(opens automatically in your browser)*
- **Prefilled Excel Workbook:** [`well-architected-assessment.xlsx`](docs/assessment/well-architected-assessment.xlsx) *(Summary, Controls, Collection Errors + editable owner/notes/date tracking columns)*
- **Markdown, CSV & JSON:** [`well-architected-assessment.md`](docs/assessment/well-architected-assessment.md) · [`well-architected-assessment.csv`](docs/assessment/well-architected-assessment.csv) · [`well-architected-assessment.json`](docs/assessment/well-architected-assessment.json)

> *Tip:* For full Organization and Enterprise API coverage on an existing login, grant read/admin scopes once: `gh auth refresh -h github.com -s admin:org,read:enterprise`. Any endpoint without permissions or plan entitlement is transparently reported as `NOT_ASSESSED`.

---

## 2. Where to Go for What

| Goal | Start Here |
|---|---|
| **Explore architecture diagrams & interactive portal** | [Interactive Workshop Portal (GitHub Pages)](https://gitpavleenbali.github.io/github-enterprise-governance-as-code/) · [`docs/diagrams/`](docs/diagrams/) · [Executive Brief (PDF)](docs/brief/GitHub-Enterprise-Governance-Architecture-Brief.pdf) |
| **Run the step-by-step assessment & live demos** | [`docs/demo-guide.md`](docs/demo-guide.md) · [`Start-GitHubInitialAssessment.ps1`](Start-GitHubInitialAssessment.ps1) |
| **Edit declarative governance policies (YAML)** | [`config/`](config/) *(Enterprise, Org, Identity, Rulesets, Security, Actions, Copilot, Models, Agents, MCP, Billing, ARC)* |
| **Configure `.github-private` & repo GitOps policies** | [`templates/github-private/`](templates/github-private/) · [`.github/`](.github/) · [`templates/repository/`](templates/repository/) |
| **Deploy with Terraform (GitHub + Azure)** | [`terraform/`](terraform/) *(9 modules pinned to `integrations/github ~> 6.13.0` + `hashicorp/azurerm ~> 4.0`)* |
| **Deploy without Terraform (Bicep + PowerShell / `gh`)** | [`bicep/azure-arc-aks/`](bicep/azure-arc-aks/) · [`scripts/powershell-native/`](scripts/powershell-native/) · [`scripts/gh-cli/`](scripts/gh-cli/) · [`docs/no-terraform-guide.md`](docs/no-terraform-guide.md) |

---

## 3. Repository Structure at a Glance

```text
├── Start-GitHubInitialAssessment.ps1   # Self-guiding 3-stage live GitHub Settings Audit Wizard
├── config/                             # Declarative YAML governance baselines + JSON schema
├── terraform/                          # Modular IaC for Enterprise, Org, Rulesets, Security, Copilot & ARC on AKS
├── bicep/azure-arc-aks/                # Native Azure Bicep landing zone for Private AKS, ARC, OIDC & Sentinel
├── templates/
│   ├── github-private/                 # Managed Copilot settings (managed-settings.json), APM policy & custom agents
│   ├── repository/                     # Tiered repo templates (CODEOWNERS, dependabot, copilot-setup-steps.yml)
│   └── workflows/                      # Reusable 3-gate Azure OIDC deployment workflow
├── scripts/
│   ├── Invoke-Governance.ps1           # Unified CLI wrapper (validate, discover, plan, compliance, drift, report)
│   ├── powershell-native/              # Zero-Terraform PowerShell 7+ GitHub REST (2026-03-10) automation
│   ├── json-payloads/ & gh-cli/        # Declarative JSON payloads & `gh api` admin cookbook
│   └── arc-aks/                        # ARC Helm values, Diagnose-ArcRunners.ps1 & Sentinel KQL queries
├── src/gh_governance/                  # Python governance CLI & live Well-Architected settings audit engine
├── docs/                               # Portal, architecture diagrams, Executive Brief PDF & admin guides
└── tests/                              # Automated unit, compliance, drift, API & Terraform validation tests
```

---

## 4. Choose Your Governance-as-Code Path

All commands below run in **read-only / dry-run mode** by default:

### Option A — Unified Governance CLI (Validate, Plan, Compliance, Drift & FinOps)
```powershell
.\scripts\Invoke-Governance.ps1 -Command validate
.\scripts\Invoke-Governance.ps1 -Command plan -Environment prod -Mock
.\scripts\Invoke-Governance.ps1 -Command copilot -Action plan -Environment prod -Mock
.\scripts\Invoke-Governance.ps1 -Command compliance -Mock
.\scripts\Invoke-Governance.ps1 -Command report -Mock
```

### Option B — Terraform (`integrations/github` + `hashicorp/azurerm`)
```powershell
terraform -chdir=terraform init -backend=false
terraform -chdir=terraform validate
```

### Option C — Zero-Terraform (Azure Bicep + Native PowerShell / `gh api`)
```powershell
az bicep build --file bicep/azure-arc-aks/main.bicep
.\scripts\powershell-native\Apply-OrgAndRulesetBaseline.ps1 -Org "<your-org>" -DryRun
.\scripts\powershell-native\Apply-CopilotAiGovernance.ps1 -Enterprise "<your-enterprise>" -SourceOrgId 42001 -DryRun
```

---

## 5. Documentation Library

### Start Here
- [`docs/demo-guide.md`](docs/demo-guide.md) — Step-by-step live settings audit and module walkthrough guide
- [`docs/deployment-guide.md`](docs/deployment-guide.md) — Greenfield and brownfield enterprise rollout playbook
- [`docs/no-terraform-guide.md`](docs/no-terraform-guide.md) — Zero-Terraform adoption using Azure Bicep, PowerShell, and `gh api`

### Architecture & Governance
- [`docs/architecture.md`](docs/architecture.md) — Layered Enterprise → Organization → Repository architecture & ADRs
- [`docs/authentication.md`](docs/authentication.md) — Entra ID EMU/SCIM, GitHub Apps, and Azure OIDC workload identity
- [`docs/copilot-ai-governance.md`](docs/copilot-ai-governance.md) — Enterprise AI Controls, model policies, `managed-settings.json`, and MCP
- [`docs/agentic-workflows-and-cloud-agents.md`](docs/agentic-workflows-and-cloud-agents.md) — Copilot Cloud Agent, `gh-aw` + APM, and Azure SRE Agent boundaries
- [`docs/governance-controls.md`](docs/governance-controls.md) & [`docs/well-architected-checklist.md`](docs/well-architected-checklist.md) — Full control catalog & checklist

### Operations & Reference
- [`docs/arc-aks-runners.md`](docs/arc-aks-runners.md) — Ephemeral ARC runners on Private AKS & diagnostics
- [`docs/reporting-analytics.md`](docs/reporting-analytics.md) — Copilot usage NDJSON APIs, AI Credits FinOps budgets, and Sentinel KQL
- [`docs/api-coverage.md`](docs/api-coverage.md) & [`docs/permissions-matrix.md`](docs/permissions-matrix.md) — REST API (`2026-03-10`) vs Terraform vs Portal matrix & minimum scopes
- [`docs/troubleshooting.md`](docs/troubleshooting.md) & [`docs/limitations.md`](docs/limitations.md) — Diagnostics, preview features, and manual-only portal controls
