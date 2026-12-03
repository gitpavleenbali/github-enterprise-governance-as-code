# GitHub Enterprise & Copilot Governance-as-Code Platform

[![Governance CI](https://github.com/gitpavleenbali/github-enterprise-governance-as-code/actions/workflows/terraform-validate.yml/badge.svg)](https://github.com/gitpavleenbali/github-enterprise-governance-as-code/actions/workflows/terraform-validate.yml)
[![Workshop Portal (GitHub Pages)](https://img.shields.io/badge/Interactive%20Workshop%20Portal-GitHub%20Pages-0078d4?logo=github)](https://gitpavleenbali.github.io/github-enterprise-governance-as-code/)

> **Governing Principle:** *An agent may propose. Automation may validate. A human remains accountable. Production authority is explicit, narrow, short-lived, and independently auditable.*

A reusable, modular, production-grade **GitHub Enterprise & GitHub Copilot Enterprise Governance-as-Code Platform** aligned with the **GitHub Well-Architected Framework**, **Microsoft Azure Well-Architected Framework (WAF)**, and **Zero Trust Architecture**.

---

## Interactive Workshop Portal & Executive Deliverables

- **Live GitHub Pages Interactive Workshop Portal:** [`https://gitpavleenbali.github.io/github-enterprise-governance-as-code/`](https://gitpavleenbali.github.io/github-enterprise-governance-as-code/)
  - 4 lossless inline vector **Microsoft Architecture Center** style SVG diagrams with **Zoom/Pan** and **clickable component deep-dives** (every service block opens its Terraform module, REST API endpoint, YAML policy file, and verification command).
  - **One-Slide-at-a-Time Workshop Demo Guide** (12 slides covering Morning *Govern* + Afternoon *Operate & Measure* with `Next`/`Previous` navigation, what to prepare, exact files to show, 1-click copyable CLI commands, and speaker notes).
  - Live **Compliance, Reporting & AI Credits FinOps Explorer** + **Permissions Matrix** + **24-Term Q&A Glossary**.
- **Customer-Facing Executive Architecture Brief (PDF):** [`docs/brief/GitHub-Enterprise-Governance-Architecture-Brief.pdf`](docs/brief/GitHub-Enterprise-Governance-Architecture-Brief.pdf)
- **Editable Architecture Diagrams (`SVG` + `2x PNG` + `.excalidraw`):** [`docs/diagrams/`](docs/diagrams/)

---

## Target Architecture Overview

![Enterprise GitHub Governance & Three-Gate Agentic Control Plane](docs/diagrams/enterprise-governance-control-plane.png)

### Additional Reference Architecture Diagrams
| Diagram | Focus Area | Formats |
|---|---|---|
| **Enterprise Governance & 3-Gate Control Plane** | Entra EMU/SCIM, Terraform IaC, REST API 2026-03-10, Tier 1–4 Rulesets, OIDC Gates | [SVG](docs/diagrams/enterprise-governance-control-plane.svg) · [PNG](docs/diagrams/enterprise-governance-control-plane.png) · [Excalidraw](docs/diagrams/enterprise-governance-control-plane.excalidraw) |
| **ARC Ephemeral Runners on Private AKS** | Private AKS, Azure CNI Overlay + Cilium IMDS Block, Scale-to-Zero CI, Isolated Prod Pool, Key Vault CSI, Hub Firewall | [SVG](docs/diagrams/arc-aks-runner-architecture.svg) · [PNG](docs/diagrams/arc-aks-runner-architecture.png) · [Excalidraw](docs/diagrams/arc-aks-runner-architecture.excalidraw) |
| **Copilot Enterprise AI Governance & Data Flow** | Top-Down Policy Cascade, `.github-private/copilot/managed-settings.json`, Model Safety Pipeline, Azure API Center MCP Registry | [SVG](docs/diagrams/copilot-ai-governance-dataflow.svg) · [PNG](docs/diagrams/copilot-ai-governance-dataflow.png) · [Excalidraw](docs/diagrams/copilot-ai-governance-dataflow.excalidraw) |
| **Observability, Reporting & AI Credits FinOps** | Event Hubs -> Log Analytics / Sentinel, Copilot 28d/1d NDJSON API, AI Credits ($0.01/cr; 1,900/3,900 pooled), 30d Inactive Seats | [SVG](docs/diagrams/observability-reporting-cost-plane.svg) · [PNG](docs/diagrams/observability-reporting-cost-plane.png) · [Excalidraw](docs/diagrams/observability-reporting-cost-plane.excalidraw) |

---

## 5-Minute MVP Walkthrough (Offline / Demo Safe)

Every command defaults to **read-only or dry-run** and supports `--mock` so you can demonstrate the complete Enterprise Governance-as-Code lifecycle safely during a workshop without mutating production.

### Windows (PowerShell 7+)
```powershell
# 1. Validate all 14 YAML policies & templates/github-private/copilot/managed-settings.json
.\scripts\Invoke-Governance.ps1 -Command validate

# 2. Read-only enterprise discovery (exports JSON + flattened CSV)
.\scripts\Invoke-Governance.ps1 -Command discover -Mock

# 3. Gap assessment, breaking-change risk register & manual administrative checklist
.\scripts\Invoke-Governance.ps1 -Command assess -Mock

# 4. Plan Enterprise Copilot AI Controls, dynamic model policies & Cloud Agent boundaries
.\scripts\Invoke-Governance.ps1 -Command copilot -Action plan -Environment prod -Mock

# 5. Continuous Desired-vs-Actual compliance scan (JSON + CSV + Markdown + HTML Dashboard)
.\scripts\Invoke-Governance.ps1 -Command compliance -Mock

# 6. Configuration drift detection (routes Terraform vs REST API remediation)
.\scripts\Invoke-Governance.ps1 -Command drift -Mock

# 7. Copilot adoption, 30-day inactive seats, AI Credits FinOps & ARC telemetry snapshot
.\scripts\Invoke-Governance.ps1 -Command report -Mock

# 8. Inspect verified GitHub REST API (2026-03-10) minimum permissions matrix
.\scripts\Invoke-Governance.ps1 -Command permissions
```

### Cross-Platform Python CLI (`governance`)
```bash
pip install -e ".[dev]"
governance validate
governance discover --mock --out-dir out/discovery
governance assess --mock
governance plan --environment prod --mock
governance copilot plan --environment prod --mock
governance security plan --mock
governance compliance scan --mock --out-dir out/compliance
governance drift --mock
governance report --mock --out-file out/analytics-report.json
pytest -v
```

### Terraform Validation (`integrations/github ~> 6.13.0` + `hashicorp/azurerm ~> 4.0`)
```bash
terraform fmt -check -recursive terraform/
terraform -chdir=terraform init -backend=false
terraform -chdir=terraform validate
```

### Zero-Terraform Option (Azure Bicep + Native PowerShell / `gh api` + JSON / Python)
Organizations that do not use Terraform can deploy the Azure landing zone with **native Azure Bicep** and govern GitHub SaaS settings with **pure PowerShell 7+**, **`gh api` + JSON**, or **Python** — see [`docs/no-terraform-guide.md`](docs/no-terraform-guide.md):
```powershell
# 1. Validate native Azure Bicep template (Private AKS + ARC + OIDC + Event Hubs + Log Analytics)
az bicep build --file bicep/azure-arc-aks/main.bicep

# 2. Pure PowerShell 7+ GitHub REST 2026-03-10 automation (zero Terraform, zero Python)
.\scripts\powershell-native\Apply-OrgAndRulesetBaseline.ps1 -Org "enterprise-core" -DryRun
.\scripts\powershell-native\Apply-CopilotAiGovernance.ps1 -Enterprise "enterprise-platform" -SourceOrgId 42001 -DryRun
.\scripts\powershell-native\Export-CopilotAndBillingReports.ps1 -Enterprise "enterprise-platform" -Org "enterprise-core" -DryRun
```

---

## Repository Structure

```text
├── config/                         # 14 declarative YAML baselines (Enterprise, Orgs, Identity, Tiers 1–4, Rulesets, GHAS, Actions, Copilot, Models, Agents, MCP, Billing, ARC/AKS, Exceptions)
├── terraform/                      # Pinned Terraform modules (enterprise, organization, teams, rulesets, repository, actions-governance, security, copilot-governance, azure-arc-aks)
│   ├── environments/{dev,test,prod}/
│   └── examples/brownfield-import/ # Native Terraform 1.5+ import {} blocks for existing orgs & repos
├── src/gh_governance/              # Python governance engine & CLI (auth, REST 2026-03-10/GraphQL client, discovery, assessment, compliance, drift, security, copilot, reporting)
├── scripts/                        # Cross-platform PowerShell 7+ wrappers, ARC on AKS Helm values, diagnostic runbook & Sentinel/Azure Monitor KQL queries
├── templates/
│   ├── github-private/             # Turnkey .github-private source repo (copilot/managed-settings.json, custom agents, CODEOWNERS)
│   ├── repository/                 # Tier 1–3 repo templates (CODEOWNERS, PR template, dependabot.yml, SECURITY.md)
│   └── workflows/                  # Paved-road reusable 3-gate Azure OIDC deployment workflow
├── .github/workflows/              # 9 SHA-pinned GitOps workflows (validate, discovery, plan, deploy, ai-policy, security, compliance, drift, pages-deploy)
├── docs/                           # GitHub Pages Interactive Workshop Portal, 4 SVG/PNG/Excalidraw diagrams, Executive Brief PDF & 11 architecture guides
└── tests/                          # Unit, mocked REST API, compliance/drift, Terraform structure & opt-in non-prod integration tests
```

---

## Documentation Index

| Guide | Purpose |
|---|---|
| [`docs/architecture.md`](docs/architecture.md) | 6-layer governance architecture, 3 independent gates, and ADRs |
| [`docs/api-coverage.md`](docs/api-coverage.md) | Verified Terraform (`v6.13.0`) vs GitHub REST API (`2026-03-10`) vs Manual matrix |
| [`docs/permissions-matrix.md`](docs/permissions-matrix.md) | Least-privilege GitHub App / Custom Role / PAT permissions per API operation |
| [`docs/authentication.md`](docs/authentication.md) | Microsoft Entra ID EMU/SCIM, Team Sync, GitHub Apps & Azure OIDC federation |
| [`docs/governance-controls.md`](docs/governance-controls.md) | Full catalog of continuously evaluated controls (`ORG-*`, `IAM-*`, `ACT-*`, `SEC-*`, `AI-*`, `OBS-*`) |
| [`docs/copilot-ai-governance.md`](docs/copilot-ai-governance.md) | Enterprise AI Controls, Open/Guarded/Locked-down stances, 5 Cloud Agent gates, `managed-settings.json` client matrix & MCP |
| [`docs/arc-aks-runners.md`](docs/arc-aks-runners.md) | Actions Runner Controller on Private AKS architecture & 5-step admin troubleshooting runbook |
| [`docs/reporting-analytics.md`](docs/reporting-analytics.md) | Native dashboards vs exports vs NDJSON Metrics API, GitHub AI Credits (June 2026), and Azure Monitor / Sentinel KQL |
| [`docs/deployment-guide.md`](docs/deployment-guide.md) | Greenfield and brownfield adoption playbooks |
| [`docs/troubleshooting.md`](docs/troubleshooting.md) | Copilot client proxy/TLS, Cloud Agent, ARC runner, and API diagnostic playbooks |
| [`docs/limitations.md`](docs/limitations.md) | Transparent matrix of manual-only settings, public preview feature flags, and platform caveats |
| [`docs/no-terraform-guide.md`](docs/no-terraform-guide.md) | Zero-Terraform options: native Azure Bicep (`bicep/azure-arc-aks/`), pure PowerShell 7+ REST/GraphQL, `gh api` + JSON payloads, and Python |

---

## Safety & Verification

- **Read-Only Discovery & Dry-Run Defaults:** `governance discover`, `assess`, `plan`, `compliance`, and `drift` never mutate GitHub state. Production `apply` requires explicit `--confirm-prod` confirmation and protected GitHub Environment approval.
- **Zero Hardcoded Secrets:** Automated unit tests scan all YAML, Terraform, and JSON files for embedded tokens; all workflows declare least-privilege `permissions: contents: read`, `persist-credentials: false`, and full 40-char commit SHA pinning.
- **Preview API Feature Flags:** Public preview endpoints are explicitly gated in `config/copilot.yaml`.
