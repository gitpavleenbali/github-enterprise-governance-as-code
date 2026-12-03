# GitHub Enterprise & Copilot Governance-as-Code Platform
### Master Workshop Navigator & Enterprise Reference Architecture (`Enterprise` → `Organization` → `Repository` → `AI Controls & Agents` → `ARC on AKS, Observability & FinOps`)

[![Governance CI](https://github.com/gitpavleenbali/github-enterprise-governance-as-code/actions/workflows/terraform-validate.yml/badge.svg)](https://github.com/gitpavleenbali/github-enterprise-governance-as-code/actions/workflows/terraform-validate.yml)
[![Cloud Agent WAF Assessment](https://github.com/gitpavleenbali/github-enterprise-governance-as-code/actions/workflows/cloud-agent-governance-assessment.yml/badge.svg)](https://github.com/gitpavleenbali/github-enterprise-governance-as-code/actions/workflows/cloud-agent-governance-assessment.yml)
[![Workshop Portal (GitHub Pages)](https://img.shields.io/badge/Live%20Workshop%20Portal-GitHub%20Pages-0078d4?logo=github)](https://gitpavleenbali.github.io/github-enterprise-governance-as-code/)
[![Live WAF Assessment Scorecard](https://img.shields.io/badge/Live%20WAF%20Assessment-Scorecard%20%26%20CSV-6f42c1?logo=github)](https://gitpavleenbali.github.io/github-enterprise-governance-as-code/assessment/well-architected-assessment.html)
[![Executive Architecture Brief (PDF)](https://img.shields.io/badge/Executive%20Architecture%20Brief-PDF-1a7f37?logo=adobeacrobatreader)](docs/brief/GitHub-Enterprise-Governance-Architecture-Brief.pdf)

> **Core Governing Principle (Microsoft & GitHub Reference Architecture):**
> *Autonomy increases inside the engineering loop, but authority decreases as changes move toward production. An AI agent may propose. Automation may validate. A named human remains accountable for intent and merge. Production requires independent authorization and short-lived workload identity.*

---

## Compass: How to Start & Walk Through This Enterprise Governance Delivery Kit

This repository is structured as a **repeatable Enterprise Governance Delivery Kit and Master Navigator** for Enterprise Owners, Organization Owners, Platform Engineers, Security Architects, and FinOps Leads.

### 1. How to Start & Use This Delivery Kit
1. **Open Two Views Side-by-Side:**
   - **View A — Live Interactive Architecture & Governance Portal (GitHub Pages):** **[`https://gitpavleenbali.github.io/github-enterprise-governance-as-code/`](https://gitpavleenbali.github.io/github-enterprise-governance-as-code/)**
     *(Use **Tab 1** to zoom/click into the 4 vector architecture diagrams, **Tab 2** for the Layered Enterprise → Org → Repo → AI Navigator & GitOps Policy Service Matrix, **Tab 3** for Cloud Agents, Remote Agents & Agentic Workflows (`gh-aw`), and **Tab 4** for the 12-Module Reference Walkthrough).*
   - **View B — This GitHub Repository Root (`README.md`):** Use the **7-Module Architecture & Implementation Roadmap** below to inspect the declarative YAML configs, `.github/` GitOps policy files, Terraform/Bicep modules, `.github-private` templates, and REST API scripts.
2. **Understand the Two Core Delivery Pillars:**
   - **Pillar I (`Phase 1 · Govern — Decide & Configure`):** Structure **Enterprise → Organization → Repository → Copilot AI Controls & Agent Boundaries** so policies cascade top-down via tighten-only inheritance without blocking developer velocity.
   - **Pillar II (`Phase 2 · Operate & Measure`):** Run and measure those decisions in production — **Reporting & Analytics (NDJSON APIs, 30-day inactive seat reclamation, AI Credits FinOps)**, **Ephemeral ARC Runners on Private AKS**, and **Real-Time Audit Streaming to Microsoft Sentinel, Agent 365 & Azure SRE Agent**.
3. **Step-by-Step Execution & Live Demo Guide:**
   - When you are ready to execute the live assessment or run any module demo against your own environment, follow **[`docs/demo-guide.md`](docs/demo-guide.md)** (*Step-by-Step Assessment & Live Demo Execution Guide*).

#### How GitHub Cloud Agent, Remote Agents, Custom Agents & Agentic Workflows (`gh-aw`) Fit Together
*(Note on GitHub Portal Menus: In the GitHub Web UI, `AI Controls → Agents` and `Organization Settings → Copilot → Coding agent` are Enterprise/Organization-level menus. On a personal account (`owner.type = User`), GitHub hides those sidebar tabs, while repository-level Custom Agents (`.github/agents/*.md`), `copilot-setup-steps.yml`, and GitHub Agentic Workflows (`gh-aw`) run directly inside the repository.)*

| Agent Surface | What It Is | Where It Lives in This Repo | Security & Governance Boundary |
|---|---|---|---|
| **1. Copilot Cloud Agent** *(formerly Coding Agent)* | Asynchronous background agent assigned to Issues/PRs; runs in an ephemeral GitHub Actions container. | [`.github/workflows/copilot-setup-steps.yml`](.github/workflows/copilot-setup-steps.yml) · [`config/agents.yaml`](config/agents.yaml) | Pushes only to `copilot/*` branches; opens **Draft PRs only**; 5 mandatory human/CI merge gates. |
| **2. Remote / Partner Third-Party Agents** *(Claude, OpenAI Codex)* | Partner cloud agents and remote MCP-backed agents governed under `Enterprise → AI Controls → Agents`. | [`config/agents.yaml`](config/agents.yaml) · [`config/mcp.yaml`](config/mcp.yaml) | Disabled by default in `Locked-Down` / `Guarded` stances unless explicitly enabled per org. |
| **3. Custom Agents** | Specialized Markdown agent profiles with custom instructions and scoped tools for Cloud Agent, VS Code, or CLI. | [`.github/agents/governance-assessment-agent.md`](.github/agents/governance-assessment-agent.md) · [`templates/github-private/agents/`](templates/github-private/agents/) | Read-only Well-Architected & Zero Trust assessment agent; posts structured `PASS/WARN/FAIL` scorecards. |
| **4. GitHub Agentic Workflows (`gh-aw` + `APM`)** | Markdown playbooks (`.agentic.md`) compiled into a **5-job capability-separated GitHub Actions pipeline**. | [`.github/agentic-workflows/`](.github/agentic-workflows/) · [`.github/workflows/agentic-platform-ops.yml`](.github/workflows/agentic-platform-ops.yml) · [`apm-policy.yaml`](templates/github-private/policies/apm-policy.yaml) | `activation → agent (0 write tokens) → detection → safe_outputs → conclusion` + SHA-pinned APM skills. |
| **5. Microsoft Agent 365 & Azure SRE Agent** | Enterprise observability & incident response plane across Purview DSPM for AI, Defender XDR, and Azure Monitor. | [`config/agents.yaml`](config/agents.yaml) · [`scripts/arc-aks/azure-monitor-kql-queries.kql`](scripts/arc-aks/azure-monitor-kql-queries.kql) | Purview `AIInvokeAgent`/`AIExecuteTool` audit + Azure SRE Agent in **Review Mode** (`TraceId` ↔ GitHub PRs). |

---

### 2. Understanding the 6-Stage Initial Assessment Architecture (`Start-GitHubInitialAssessment.ps1`)

Once you have reviewed the governance layers above, any administrator can run the **Self-Guiding 6-Stage Initial Assessment Wizard (`.\Start-GitHubInitialAssessment.ps1`)** against **their own GitHub account, Organization, Enterprise, and Repository** (see **[`docs/demo-guide.md`](docs/demo-guide.md)** for full step-by-step execution instructions):

- **Stage 0 — Self-Guiding Dependency Builder & Zero-Password Browser Sign-In:**
  - **Stage 0A (Auto-Dependencies):** Checks for `git`, GitHub CLI (`gh`), Python 3.11+, and local `.venv` packages (`PyYAML`, `jsonschema`, `requests`). If anything is missing, it asks `[Y/n]` in the terminal and installs/builds it automatically.
  - **Stage 0B (Browser OAuth & Role-Aware Customer Scope Selector):** Reuses the active `gh` session. Only when no valid session exists, it opens official **GitHub Browser Sign-In**. It detects Enterprise Admin (`viewer.enterprises`, when `read:enterprise` is available), Organization Admin (active membership role), or Repository Admin (`permissions.admin`), then presents numbered Enterprise and Organization choices. Repository assessment is optional: choose `0` to skip or select a numbered repository.
- **Stage 1 — Enterprise Top-Nav (`Overview` | `Organizations` | `People` | `Policies` | `GitHub Connect` | `Security` | `Billing and licensing`):** Queries supported read-only Enterprise APIs for organizations, administrators, Actions permissions, code-security configurations, billing usage, and AI-credit usage. Permission-denied or unsupported settings are **`NOT_ASSESSED`**, never inferred from this repository.
- **Stage 2 — Enterprise AI Controls Left-Nav (`Agents` | `Copilot` | `MCP`):** Queries live Enterprise Copilot model policies, feature policies, and custom-agent source plus the customer Organization's live `.github-private` repository tree. Unsupported policy surfaces are `NOT_ASSESSED`.
- **Stage 3 — Organization Settings Left-Nav (`Access` | `Code, planning, and automation` | `Copilot`) & `.github-private/policies/` GitOps:** Queries your live GitHub Organization REST API (`/orgs/{org}`, `/orgs/{org}/rulesets`, `/orgs/{org}/properties/schema`, `/orgs/{org}/copilot/billing`) for Billing & Plans, Org/Repo Roles & Security Managers, Member Privileges (`Base permissions: No permission`, block public repos/pages/forking), Repository Custom Properties (`repository_tier`), Layered Branch/Tag/Push Rulesets, Codespaces, Organization Copilot, and the 7-file `.github-private/policies/*.yml` GitOps bundle.
- **Stage 4 — Live Repository Settings Left-Nav (`General` | `Access` | `Code and automation` | `Security` | `Copilot`) & `.github/` GitOps:** Queries your live Repository via GitHub REST API (`2026-03-10`) and Git Tree (`/repos/{owner}/{repo}/git/trees/{branch}?recursive=1`) across 23 controls: Visibility, Default Branch (`main`), Squash Merge, `delete_branch_on_merge`, `web_commit_signoff_required`, Wiki surface, `.github/CODEOWNERS`, Active Rulesets, `GITHUB_TOKEN` (`read-only`), Full Commit SHA Pinning, Protected Environments (`staging`/`production` OIDC), GitHub Models, Webhooks, Secret Scanning, Push Protection, Validity Checks, Non-Provider/AI Secrets, Dependabot, Repository Copilot, and `.github/{acl,compliance,policies}/*.yml`.
- **Stage 5 — Ephemeral ARC on Private AKS, Microsoft Agent 365 Observability & Azure SRE Agent:** Reported as **`NOT_ASSESSED`** by this GitHub-only workflow. A separate Azure assessment is required for live AKS, Agent 365, Purview, Sentinel, and Azure SRE Agent evidence.

Every live control includes an `evidence_source`. Only customer GitHub API and customer repository-tree evidence produce scored `PASS`/`WARN`/`FAIL` verdicts. This checkout's YAML/IaC files are not used as customer evidence. Unavailable evidence produces `NOT_ASSESSED`.

Before each Stage 1–5 execution, the terminal explains what will be assessed and which live evidence will be used, then asks `Continue with Stage N? [Y/n]`. Use `-AutoApprove` only for unattended automation.

#### How Customers Run the Assessment on Their Own GitHub Account (Full Details in [`docs/demo-guide.md`](docs/demo-guide.md)):
```powershell
# 1. Clone this repository and open PowerShell 7 in the repo root
git clone https://github.com/gitpavleenbali/github-enterprise-governance-as-code.git
cd github-enterprise-governance-as-code

# 2. Run the wizard. It reuses valid authentication or opens OAuth, then prompts for customer scope.
.\Start-GitHubInitialAssessment.ps1 -InteractiveLogin -OpenHtmlReport

# 3. Or pass the customer Enterprise, Organization, and Repository directly:
.\Start-GitHubInitialAssessment.ps1 -Enterprise "<your-enterprise>" -Owner "<your-org>" -Repo "<your-repo>" -OpenHtmlReport

# 4. Run only Enterprise + Organization assessment:
.\Start-GitHubInitialAssessment.ps1 -Enterprise "<your-enterprise>" -Owner "<your-org>" -SkipRepositoryAssessment -OpenHtmlReport
```

The authenticated identity needs repository access and `read:org`. Automatic Enterprise detection requires `read:enterprise`; if that scope is absent, the wizard does not reopen login and continues at the highest Organization/Repository admin scope it can prove. GitHub returns permission gaps as `NOT_ASSESSED`.

#### Persistent Assessment Records Generated on Every Run:
- **Interactive HTML Assessment Scorecard:** [`docs/assessment/well-architected-assessment.html`](https://gitpavleenbali.github.io/github-enterprise-governance-as-code/assessment/well-architected-assessment.html) *(persists locally in `docs/assessment/` and `docs/assessment/history/` even after the terminal closes)*
- **Prefilled Excel Assessment Workbook:** [`docs/assessment/well-architected-assessment.xlsx`](docs/assessment/well-architected-assessment.xlsx) *(Summary, Controls, Collection Errors, hyperlinks, filters, and editable reviewer columns)*
- **Downloadable Excel-Ready CSV in Repo:** [`docs/assessment/well-architected-assessment.csv`](https://gitpavleenbali.github.io/github-enterprise-governance-as-code/assessment/well-architected-assessment.csv)
- **Markdown & JSON Assessment Reports in Repo:** [`docs/assessment/well-architected-assessment.md`](docs/assessment/well-architected-assessment.md) · [`docs/assessment/well-architected-assessment.json`](docs/assessment/well-architected-assessment.json)

---

## 7-Module Architecture & Implementation Roadmap

| Module & Phase | Focus Layer | 1. Open These Files in This Repo | 2. Target GitHub / Azure Portal Surface | 3. Key Architectural Standard | 4. Verification Command |
|---|---|---|---|---|---|
| **Module 1**<br>*Phase 1 · Govern* | **Layer 1: Enterprise Governance & Identity (EMU)** | • [`config/enterprise.yaml`](config/enterprise.yaml)<br>• [`config/identity.yaml`](config/identity.yaml)<br>• [`terraform/modules/enterprise/main.tf`](terraform/modules/enterprise/main.tf)<br>• [`docs/authentication.md`](docs/authentication.md) | **Enterprise → Settings →** Authentication (SAML/SCIM), Policies (Repositories, Actions), Audit Log Streaming | Keep the **Enterprise baseline minimal & non-negotiable**: Entra ID EMU + SCIM JML, EU Data Residency (immutable at creation), 2–5 Enterprise Owners with PIM break-glass, Custom Enterprise Roles (`read/write_enterprise_ai_controls`), block public repo creation & visibility changes, restrict classic PATs, and prefer **GitHub Apps (60m tokens)** and **Azure OIDC (15m JWTs)**. | `.\scripts\Invoke-Governance.ps1 -Command validate` |
| **Module 2**<br>*Phase 1 · Govern* | **Layer 2: Organization Governance, Custom Properties & Rulesets** | • [`config/organizations.yaml`](config/organizations.yaml)<br>• [`config/rulesets.yaml`](config/rulesets.yaml)<br>• [`config/push-rulesets.yaml`](config/push-rulesets.yaml)<br>• [`terraform/modules/organization/main.tf`](terraform/modules/organization/main.tf)<br>• [`terraform/modules/rulesets/main.tf`](terraform/modules/rulesets/main.tf) | **Org → Settings →** Member privileges (`Base permissions: No permission`), Custom properties, Repository → Rulesets & Rule Insights | **Minimize organization sprawl** (one primary `enterprise-core` org + isolated `enterprise-sandbox`). Set base permission to `none` with Entra-synced teams. Define **Custom Properties** (`repository_tier`, `data_classification`, `cost_center`, `ai_agent_eligible`) to dynamically target **Branch, Tag (`v*`), and Fork-Network Push Rulesets**. Roll out rulesets in 4 phases: **Test → Pilot → Expand → Enforce** using **`evaluate` mode** first (with 180-day ruleset version history). | `.\scripts\Invoke-Governance.ps1 -Command discover -Mock`<br>`.\scripts\Invoke-Governance.ps1 -Command assess -Mock` |
| **Module 3**<br>*Phase 1 · Govern* | **Layer 3: Repository Tiers (1–4), GitOps `.github/` Policies, CODEOWNERS & 3 Gates** | • [`config/repositories.yaml`](config/repositories.yaml)<br>• [`.github/acl/access.yml`](.github/acl/access.yml)<br>• [`.github/compliance/inventory.yml`](.github/compliance/inventory.yml)<br>• [`.github/policies/`](.github/policies/) (`branch-protection`, `jit`, `pop`, `triage`)<br>• [`templates/repository/.github/CODEOWNERS`](templates/repository/.github/CODEOWNERS) | **Repo → Settings →** Rules, Environments (`staging`, `production`), Code security & analysis | Apply **proportional governance by tier** (Tier 1 Critical Prod vs Tier 2 Standard vs Tier 3 Sandbox vs Tier 4 Archived). Enforce **3 Independent Gates**: **Gate 1** (PR + self-protecting `CODEOWNERS` + Rulesets + PoP MFA), **Gate 2** (Trusted CI build on `main` recording immutable digest), **Gate 3** (Protected Environment with `prevent_self_review = true` + claim-bound OIDC). *Note: GitHub Environment required reviewers require only 1 of up to 6 listed teams/users to approve — use sequential gates when strict two-party approval is mandated.* | `terraform -chdir=terraform validate` |
| **Module 4**<br>*Phase 1 · Govern* | **Layer 4: Copilot AI Controls, Models, Cloud Agent, `.github-private` & MCP** | • [`config/copilot.yaml`](config/copilot.yaml)<br>• [`config/ai-models.yaml`](config/ai-models.yaml)<br>• [`config/agents.yaml`](config/agents.yaml)<br>• [`config/mcp.yaml`](config/mcp.yaml)<br>• [`templates/github-private/copilot/managed-settings.json`](templates/github-private/copilot/managed-settings.json)<br>• [`templates/github-private/policies/apm-policy.yaml`](templates/github-private/policies/apm-policy.yaml)<br>• [`.github/workflows/copilot-setup-steps.yml`](.github/workflows/copilot-setup-steps.yml) | **Enterprise → AI Controls →** Agents, Copilot (Features & Models), MCP Registry | **Enterprise wins on conflict.** Adopt a **Guarded** default stance: fail-closed (`disabled`) on unreviewed new models/features; dynamic live catalog validation before `PATCH /copilot/model-policies`; **5 Safety Gates for Copilot Cloud Agent** (isolated `copilot/*` branch, Draft PR, human CI approval, CODEOWNERS, org-enforced Agent Firewall allowlist + automatic commit signing); **`.github-private/copilot/managed-settings.json`** (`disableBypassPermissionsMode: true`); **Azure API Center v0.1 MCP Registry**; and **`gh-aw` + APM** skill SHA pinning. | `.\scripts\Invoke-Governance.ps1 -Command copilot -Action plan -Environment prod -Mock` |
| **Module 5**<br>*Phase 2 · Operate & Measure* | **Layer 5A: Reporting, Analytics & AI Credits FinOps (June 2026)** | • [`config/billing-reporting.yaml`](config/billing-reporting.yaml)<br>• [`src/gh_governance/reporting/analytics.py`](src/gh_governance/reporting/analytics.py)<br>• [`src/gh_governance/copilot/policies.py`](src/gh_governance/copilot/policies.py)<br>• [`docs/reporting-analytics.md`](docs/reporting-analytics.md) | **Enterprise → Insights →** Copilot Usage & **Billing →** AI Credits, Budgets, Cost Centers | Combine **Native Dashboards + CSV/NDJSON Exports + REST APIs** (`enterprise-28-day/latest`, `users-28-day/latest`, `repos-1-day`, `ai_credit/usage`). Govern **GitHub AI Credits** ($0.01/credit; 1,900 Business / 3,900 Enterprise pooled monthly) using **4 Concurrent Budget Scopes**: **User-Level Budgets (ULB)** for fair access during the *Included Phase*, and **Cost Center / Org / Enterprise budgets** for financial control during the *Metered Phase*. Reclaim seats inactive >30 days via `/copilot/billing/seats`. | `.\scripts\Invoke-Governance.ps1 -Command report -Mock` |
| **Module 6**<br>*Phase 2 · Operate & Measure* | **Layer 5B: GitHub Actions & ARC Ephemeral Runners on Private AKS** | • [`config/arc-aks.yaml`](config/arc-aks.yaml)<br>• [`terraform/modules/azure-arc-aks/main.tf`](terraform/modules/azure-arc-aks/main.tf)<br>• [`scripts/arc-aks/values-controller.yaml`](scripts/arc-aks/values-controller.yaml)<br>• [`scripts/arc-aks/values-runner-scale-set.yaml`](scripts/arc-aks/values-runner-scale-set.yaml)<br>• [`scripts/arc-aks/Diagnose-ArcRunners.ps1`](scripts/arc-aks/Diagnose-ArcRunners.ps1)<br>• [`docs/arc-aks-runners.md`](docs/arc-aks-runners.md) | **Org → Settings → Actions →** Runner groups & **Azure Portal →** Private AKS / Container Insights | Follow **GitHub Well-Architected ARC Guidance**: Dedicated AKS cluster for ARC only, **zero inbound ports** (outbound HTTPS long-poll), **Kubernetes `containerMode`** (no privileged DinD), **no Spot VMs** (ARC jobs cannot be preempted), custom runner image with **Actions Archive Cache & Tool Cache** (<=30 days version age), **single label per scale set**, **Cilium IMDS `169.254.169.254` block**, **Key Vault CSI** for GitHub App key, **Private ACR**, and **CronJob pre-scaling**. | `.\scripts\arc-aks\Diagnose-ArcRunners.ps1` |
| **Module 7**<br>*Phase 2 · Operate & Measure* | **Layer 5C: Security Observability (Sentinel + Agent 365 + Azure SRE Agent), Live WAF Assessment & Zero-Terraform Options** | • [`Start-GitHubInitialAssessment.ps1`](Start-GitHubInitialAssessment.ps1)<br>• [`docs/demo-guide.md`](docs/demo-guide.md)<br>• [`.github/agents/governance-assessment-agent.md`](.github/agents/governance-assessment-agent.md)<br>• [`docs/assessment/well-architected-assessment.md`](docs/assessment/well-architected-assessment.md)<br>• [`scripts/arc-aks/azure-monitor-kql-queries.kql`](scripts/arc-aks/azure-monitor-kql-queries.kql)<br>• [`bicep/azure-arc-aks/main.bicep`](bicep/azure-arc-aks/main.bicep)<br>• [`scripts/powershell-native/`](scripts/powershell-native/) | **Microsoft Sentinel / Purview DSPM for AI / Azure SRE Agent** & **Live WAF Scorecard** (`docs/assessment/well-architected-assessment.html`) | Stream Audit Logs (`actor_is_agent`, `agent_session_id`) to **Event Hubs → Sentinel** and **Microsoft Agent 365 / Purview DSPM for AI** (`AIInvokeAgent`, `AIExecuteTool`, Defender `CloudAppEvents`). Connect **Azure SRE Agent** (`Review Mode` + BYO GitHub App + MCP) for incident-to-PR correlation. Run `.\Start-GitHubInitialAssessment.ps1` or assign the **Cloud Agent** to get instant verdicts & remediation feedback. | `.\Start-GitHubInitialAssessment.ps1 -InteractiveLogin -OpenHtmlReport` |

---

## GitOps Policy-as-Code Structure (`.github/` Repository Policies & `.github-private/policies/` Organization Policies)

In addition to centralized `config/*.yaml` baselines, this kit implements the **GitOps Policy Service** pattern inside `.github/` (repository scope) and `templates/github-private/policies/` (organization scope with tighten-only inheritance):

### Repository-Level Policy Structure (`.github/` & `templates/repository/.github/`)
```text
.github/
├── acl/
│   └── access.yml                  # Access Control Policy (Entra ID Security Groups -> Repo Roles)
├── compliance/
│   └── inventory.yml               # Inventory, CMDB, Tier Classification & Regulatory Frameworks
├── policies/
│   ├── branch-protection.yml       # Branch & Tag Protection Policy
│   ├── jit.yml                     # Just-in-Time (JIT) Admin Elevation Policy (<=60m, ticket + peer approval)
│   ├── pop.yml                     # Proof of Presence (PoP) Policy (Interactive FIDO2/Passkey MFA on PR merge)
│   └── triage.yml                  # Automated Issue & Pull Request Resource Management / Triage Policy
├── agents/
│   └── governance-assessment-agent.md
├── agentic-workflows/
│   ├── estate-health-governance-check.agentic.md
│   ├── security-scanning-triage.agentic.md
│   └── incident-and-ci-triage.agentic.md
└── workflows/                      # 12 SHA-pinned GitOps & Agentic CI/CD workflows
```

### Organization-Level Policy Structure (`templates/github-private/policies/`)
```text
templates/github-private/
├── copilot/
│   └── managed-settings.json       # Non-bypassable Copilot client permissions, sandbox & MCP allow/deny lists
├── agents/                         # Enterprise custom agent profiles (security, code, platform, architecture, WAF assessment)
└── policies/
    ├── actions.yml                 # Organization-level Actions allowlist & SHA pinning policy
    ├── advancedsecurity.yml        # Organization-level GHAS & Secret Protection policy (enterprise_enforced)
    ├── apm-policy.yaml             # Agent Package Manager (APM) SHA-pinned skill & Unicode scan policy
    ├── branchprotection.yml        # Organization-level branch & tag protection policy by repository_tier
    ├── cla.yml                     # Organization-level Contributor License Agreement & DCO signoff policy
    ├── mandatory-files.yml         # Organization-level Mandatory Files policy (README, SECURITY.md, CODEOWNERS, inventory.yml)
    ├── platformcontext.yml         # Policy Service Control, Constraints & Tighten-Only Inheritance Matrix
    └── pop.yml                     # Organization-level Proof of Presence (MFA on PR merge) policy
```

### Supported GitOps Policies & Environments Matrix

| Policy Name | Config File | Scope | GHEC EMU | GHEC Open Source / Standard |
|---|---|---|---|---|
| **Access Control** | [`.github/acl/access.yml`](.github/acl/access.yml) | Repository | Installed | Team-Based RBAC |
| **Actions Governance** | [`templates/github-private/policies/actions.yml`](templates/github-private/policies/actions.yml) | Enterprise, Org | Installed | Installed |
| **Advanced Security (GHAS)** | [`templates/github-private/policies/advancedsecurity.yml`](templates/github-private/policies/advancedsecurity.yml) | Enterprise, Org, Repo | Installed (`enterprise_enforced`) | Installed |
| **Branch & Tag Protection** | [`.github/policies/branch-protection.yml`](.github/policies/branch-protection.yml) | Org, Repository | Installed | Installed |
| **CLA & DCO Signoff** | [`templates/github-private/policies/cla.yml`](templates/github-private/policies/cla.yml) | Organization | DCO Signoff | Installed (CLA + DCO) |
| **Resource Management (Triage)** | [`.github/policies/triage.yml`](.github/policies/triage.yml) | Repository | Installed | Installed |
| **Inventory & Classification** | [`.github/compliance/inventory.yml`](.github/compliance/inventory.yml) | Repository | Installed (Custom Props + CMDB) | Custom Properties |
| **Just-in-Time (JIT) Access** | [`.github/policies/jit.yml`](.github/policies/jit.yml) | Repository, Org | Installed (Entra PIM / JIT) | Custom Role Elevation |
| **Mandatory Files** | [`templates/github-private/policies/mandatory-files.yml`](templates/github-private/policies/mandatory-files.yml) | Organization | Installed | Installed |
| **PAT Expiration & Approval** | [`config/identity.yaml`](config/identity.yaml) | Enterprise, Org | Installed (<=90d fine-grained) | Installed |
| **Proof of Presence (PoP)** | [`.github/policies/pop.yml`](.github/policies/pop.yml) | Org, Repository | Installed (FIDO2/Passkey MFA) | Available |

---

## Live Well-Architected Assessment & Copilot Cloud Agent Execution (See [`docs/demo-guide.md`](docs/demo-guide.md))

You can assess your live GitHub account/organization and repository settings against the **GitHub Well-Architected Framework** (5 Pillars) and **Microsoft Zero Trust Reference Architecture** in three ways (full walkthrough in **[`docs/demo-guide.md`](docs/demo-guide.md)**):

### Way 1: Run the Self-Guiding Initial Assessment Wizard in Your Terminal
Binds directly to your authenticated GitHub account via Browser OAuth (`gh auth login --web`), queries the live GitHub REST API (`2026-03-10`) across **50 controls**, prints a color-coded terminal table of **Verdicts (`PASS`, `WARN`, `FAIL`, `ORG_UPGRADE_REQUIRED`)**, **What Is Missing**, and **Actionable Feedback**, and writes the permanent assessment package into [`docs/assessment/`](docs/assessment/):

```powershell
# PowerShell 7+ (Self-guiding: checks/builds dependencies, opens GitHub Browser Sign-In, and lets you select YOUR Org & Repo)
.\Start-GitHubInitialAssessment.ps1 -InteractiveLogin -OpenHtmlReport

# Or target a specific Organization and Repository directly:
.\Start-GitHubInitialAssessment.ps1 -Enterprise "<your-enterprise>" -Owner "<your-org>" -Repo "<your-repo>" -OpenHtmlReport
```

**Generated Customer-Shareable Assessment Artifacts in [`docs/assessment/`](docs/assessment/):**
- [`docs/assessment/well-architected-assessment.html`](docs/assessment/well-architected-assessment.html) — Standalone interactive HTML Scorecard (also live on GitHub Pages)
- [`docs/assessment/well-architected-assessment.md`](docs/assessment/well-architected-assessment.md) — Executive Verdict Summary & 50-Control Matrix
- [`docs/assessment/well-architected-assessment.xlsx`](docs/assessment/well-architected-assessment.xlsx) — Prefilled native Excel workbook with editable remediation tracking columns
- [`docs/assessment/well-architected-assessment.csv`](docs/assessment/well-architected-assessment.csv) — UTF-8 BOM CSV spreadsheet ready to open in Microsoft Excel
- [`docs/assessment/well-architected-assessment.json`](docs/assessment/well-architected-assessment.json) — Machine-readable JSON payload

### Way 2: Run via Copilot Cloud Agent & Automated GitHub Actions Workflow
1. **Repository Custom Agent (`.github/agents/governance-assessment-agent.md`):** Invokable as `@governance-assessment-agent` in Copilot Cloud Agent, Copilot CLI, or VS Code.
2. **Standardized Cloud Agent Environment (`.github/workflows/copilot-setup-steps.yml`):** Pre-installs Python 3.12, Terraform 1.17.1, and the `governance` CLI in the `copilot-setup-steps` job with least-privilege `contents: read`.
3. **One-Click Issue Form (`.github/ISSUE_TEMPLATE/cloud-agent-governance-scan.yml`):** Open **Issues → New Issue → "Cloud Agent: Well-Architected Org & Repo Governance Assessment"** and assign `@copilot`.
4. **Scheduled / On-Demand Workflow (`.github/workflows/cloud-agent-governance-assessment.yml`):** Runs `governance waf-assess` in GitHub Actions and publishes the full Markdown verdict & remediation table directly into the **GitHub Actions Job Summary**.

### Way 3: GitHub Agentic Workflows (`gh-aw`) vs Copilot Cloud Agent vs Azure SRE Agent (3rd-Party MCP Connectivity)
See [`docs/agentic-workflows-and-cloud-agents.md`](docs/agentic-workflows-and-cloud-agents.md) for the complete architecture guide:

| Capability | 1. GitHub Agentic Workflows (`gh-aw` + `APM`) | 2. Copilot Cloud Agent (`@copilot` / Custom Agents) | 3. Azure SRE Agent (Microsoft Azure) |
|---|---|---|---|
| **Best Use Case for Platform Admins** | **Scheduled / event-driven ops:** Security scanning & GHAS triage, daily estate health checks, CI/ARC failure diagnosis | **Issue-assigned or interactive engineering:** Fixing CVEs, refactoring Terraform/Bicep, opening Draft PRs | **Live Azure & AKS incident response:** Correlating App Insights/Monitor alerts with GitHub commits & proposing mitigations |
| **Files in This Repo** | • [`.github/agentic-workflows/security-scanning-triage.agentic.md`](.github/agentic-workflows/security-scanning-triage.agentic.md)<br>• [`.github/agentic-workflows/estate-health-governance-check.agentic.md`](.github/agentic-workflows/estate-health-governance-check.agentic.md)<br>• [`.github/agentic-workflows/incident-and-ci-triage.agentic.md`](.github/agentic-workflows/incident-and-ci-triage.agentic.md)<br>• [`.github/workflows/agentic-platform-ops.yml`](.github/workflows/agentic-platform-ops.yml) (5-job compiled pipeline) | • [`.github/agents/governance-assessment-agent.md`](.github/agents/governance-assessment-agent.md)<br>• [`.github/workflows/copilot-setup-steps.yml`](.github/workflows/copilot-setup-steps.yml)<br>• [`.github/ISSUE_TEMPLATE/cloud-agent-governance-scan.yml`](.github/ISSUE_TEMPLATE/cloud-agent-governance-scan.yml) | • [`config/agents.yaml`](config/agents.yaml) (`azure_sre_agent`)<br>• [`scripts/arc-aks/azure-monitor-kql-queries.kql`](scripts/arc-aks/azure-monitor-kql-queries.kql) (`gen_ai.agent.id`, `TraceId`) |
| **Security & Capability Separation** | **5-Job Pipeline:** `activation` (read) &rarr; `agent` (read-only inside **AWF Docker firewall**, **zero write tokens**) &rarr; `detection` (read gate) &rarr; `safe_outputs` (scoped write) &rarr; `conclusion` + **APM** SHA-pinned skills | Isolated `copilot/*` branch, Draft PR, human approval before CI runs, `CODEOWNERS`, org-enforced Agent Firewall, automatic commit signing | **Reader Mode** or **Review Mode** (human SRE Admin approves mitigations/PRs before execution) + Agent Hooks |
| **How It Connects to 3rd-Party Systems** | Allowlisted **MCP servers** in workflow frontmatter + AWF egress allowlist + ephemeral `copilot-requests: write` | **Azure API Center v0.1 MCP Registry** (`allowedMcpServers` in `managed-settings.json`) + `copilot` environment secrets + **ARC on Private AKS** for internal VNet tools | **BYO GitHub App** (*Code Access, GitHub Connector, GitHub MCP*) + Azure Monitor/ADX + ServiceNow/PagerDuty + Datadog/Splunk/Dynatrace MCP connectors |

---

## Deep-Dive: How Every Governance Layer Works in This Repository

### 1. Enterprise Level (`config/enterprise.yaml` + `terraform/modules/enterprise/` + REST API)
![Enterprise GitHub Governance & Three-Gate Agentic Control Plane](docs/diagrams/enterprise-governance-control-plane.png)

- **Identity & Access Foundation (`config/identity.yaml`):**
  - **Enterprise Managed Users (EMU)** backed by **Microsoft Entra ID** SAML 2.0 / OIDC and **SCIM 2.0** automated Joiner/Mover/Leaver provisioning.
  - **Minimal Privileged Roles:** Cap Enterprise Owners at 2–5 named accounts with Entra PIM just-in-time elevation and Sentinel login alerts. Never grant Enterprise Owner to automation bots; delegate via **Custom Enterprise Roles** (`read_enterprise_ai_controls`, `write_enterprise_ai_controls`, `view_enterprise_copilot_metrics`).
  - **Eliminate Long-Lived Credentials:** Restrict classic PATs, enforce admin approval and <=90-day expiry on fine-grained PATs, disable repository deploy keys, and standardize on **GitHub App installation tokens (60m)** and **Azure OIDC federated tokens (15m)**.
- **Enterprise-Wide Guardrails (`config/enterprise.yaml`):**
  - Block public repository creation, restrict repository visibility changes/deletions/transfers to owners, prevent non-owners from inviting outside collaborators, and restrict public GitHub Pages and public Codespaces port forwarding.
  - **Enterprise Actions Allowlist:** Allow GitHub-owned actions and explicitly vetted patterns (`azure/login@*`, `hashicorp/setup-terraform@*`, `github/codeql-action/*@*`); keep broad Marketplace *Verified Creators* disabled by default so unreviewed third-party actions cannot execute.
  - **Enterprise Security Configurations (`src/gh_governance/security/configurations.py`):** Enforce Secret Scanning, Push Protection (including validity checks, custom regex patterns, and public preview AI-detected secrets push protection), Public Monitoring, Dependabot alerts/security updates/reachability, and CodeQL default setup with **`enterprise_enforced`** (*Enforce for repository and organization owners*) and **delegated bypass** restricted to Security Engineering.

---

### 2. Organization Level (`config/organizations.yaml` + `config/rulesets.yaml` + `config/push-rulesets.yaml`)
- **Single Primary Organization Strategy:** Minimize organization count (`enterprise-core` for production/internal engineering + `enterprise-sandbox` for time-bound innovation) to avoid cross-org team, `CODEOWNERS`, reusable workflow, and reporting silos.
- **Zero-Trust Base Permission:** Set `default_repository_permission = "none"` (`github_organization_settings`); grant repository access strictly via Entra-synced nested teams (`terraform/modules/teams/`).
- **Custom Properties Schema (`terraform/modules/organization/main.tf`):**
  - Defines structured metadata at repository creation (`repository_tier`, `data_classification`, `cost_center`, `ai_agent_eligible`) — scaling ruleset and Copilot Cloud Agent targeting across hundreds of repositories without manual lists.
- **Layered Branch, Tag & Push Rulesets (`terraform/modules/rulesets/main.tf`):**
  - **Branch Rulesets:** Target `~DEFAULT_BRANCH` and `refs/heads/release/*` by `repository_tier`. Block deletion and force-push, require linear history, require signed commits on Tier 1, dismiss stale reviews on push, require `CODEOWNERS` and approval of the most recent reviewable push, and gate merge on CI + Dependency Review + CodeQL.
  - **Tag Rulesets:** Make release tags (`refs/tags/v*`) immutable.
  - **Fork-Network Push Rulesets (`config/push-rulesets.yaml`):** Apply across a private/internal repository's **entire fork network** to block `.pem`, `.key`, `.pfx`, `.tfstate`, oversized files (>50 MB), and unauthorized workflow path pushes at every entry point.
  - **Safe 4-Phase Rollout:** Deploy new rulesets in **`evaluate` mode** first (*Test → Pilot → Expand → Enforce*), inspect **Rule Insights** for false blocks, and rely on **180-day ruleset version history** for one-click rollback.

---

### 3. Repository Level (`config/repositories.yaml` + `terraform/modules/repository/` + `templates/repository/`)
- **Proportional 4-Tier Classification:**
  - **Tier 1 (`tier-1-critical`):** Business-critical production services, IaC, and governance repos — 2 approvals, `CODEOWNERS`, signed commits, CodeQL gate, and protected `staging` + `production` environments.
  - **Tier 2 (`tier-2-standard`):** Standard internal applications & shared libraries — 1 approval, `CODEOWNERS`, CI status checks, Push Protection, and Dependabot.
  - **Tier 3 (`tier-3-sandbox`):** Experimental prototypes & workshops — secret push protection active, relaxed PR approval count, zero access to staging/production OIDC identities.
  - **Tier 4 (`tier-4-archived`):** Read-only historical repositories preserved for auditability.
- **Self-Protecting `.github/CODEOWNERS` (`templates/repository/.github/CODEOWNERS`):**
  - Routes application code to the service owner, `.github/workflows/**` to Platform Automation + Security, `infrastructure/terraform/iam/**` to Identity + Security, and `.github/CODEOWNERS` to Platform Governance + Security.
- **GitHub Actions Security Boundary (`config/actions.yaml`):**
  - Default `GITHUB_TOKEN` set to `read`; workflows declare explicit job-level permissions and `persist-credentials: false`.
  - Mitigates script injection (uses intermediate `env:` variables rather than inline `${{ github.event.* }}`) and blocks unsafe `pull_request_target` untrusted checkouts ("pwn requests").
  - Supports **GitHub Actions Workflow Dependency Lockfiles** and enforces **full 40-character commit SHA pinning** on all actions.

---

### 4. Copilot Enterprise AI Controls, Agents, `.github-private` & MCP Plane (`config/{copilot,ai-models,agents,mcp}.yaml`)
![GitHub Copilot Enterprise AI Governance, Managed Settings & Data Flow](docs/diagrams/copilot-ai-governance-dataflow.png)

- **Top-Down Policy Hierarchy & Conflict Resolution:**
  - Hierarchy: **Enterprise AI Controls → Organization Settings → Repository Settings → `.github-private/copilot/managed-settings.json`**.
  - When a user belongs to multiple organizations with delegated policies, GitHub applies **Most Restrictive** for sensitive controls (*Copilot Metrics API, Suggestions Matching Public Code, Semantic Indexing for non-GitHub repos, Unlicensed Code Review*) and **Least Restrictive** for feature enablement (*IDE Chat, Agent Mode, CLI, Cloud Agent, MCP*).
- **Dynamic Model Governance (`src/gh_governance/copilot/models.py`):**
  - Sets `default_availability = "disabled"` (fail-closed) so newly launched models require security/legal review and a Ring 1 team pilot before broad enablement.
  - Queries live enterprise model catalogs (`GET /enterprises/{ent}/copilot/{model-policies,apps/model-policies,fusion/model-policies}`) before applying `PATCH`.
- **Copilot Cloud Agent & Agentic Workflows (`gh-aw` + `APM`):**
  - **5 Mandatory PR Gates:** (1) Isolated `copilot/*` branch, (2) Draft PR with no self-merge, (3) Human maintainer approval before CI workflows run, (4) `CODEOWNERS` review on privileged paths, (5) Org-enforced **Cloud Agent Firewall** allowlist (with repository custom rules disabled and zero production secrets). Note: Copilot Cloud Agent signs its commits automatically.
  - **Standardized Agent Environment:** [`templates/repository/.github/workflows/copilot-setup-steps.yml`](templates/repository/.github/workflows/copilot-setup-steps.yml) pre-installs deterministic build/test dependencies with `contents: read`.
  - **GitHub Agentic Workflows (`gh-aw`) & Agent Package Manager (`APM`):** Compiles markdown automations into a 5-job capability-separated pipeline (`activation → agent [AWF Docker sandbox] → detection → safe_outputs → conclusion` using ephemeral `copilot-requests: write`), paired with [`templates/github-private/policies/apm-policy.yaml`](templates/github-private/policies/apm-policy.yaml) for SHA-pinned skills, Unicode/homoglyph injection scanning, and isolated skill execution.
- **Enterprise Managed Settings & MCP Governance (`templates/github-private/copilot/managed-settings.json`):**
  - Enforces `permissions.disableBypassPermissionsMode: true`, `defaultMode: "ask"`, `forceRemoteSettingsRefresh: true`, `sandbox.enabled: true`, and explicit `allowedMcpServers` / `deniedMcpServers` backed by an **Azure API Center v0.1 MCP Registry** over Private Link.

---

### 5. GitHub Actions & ARC Ephemeral Runners on Private AKS (`config/arc-aks.yaml` + `terraform/modules/azure-arc-aks/` + `bicep/azure-arc-aks/`)
![GitHub Actions Runner Controller (ARC) on Private AKS](docs/diagrams/arc-aks-runner-architecture.png)

- **GitHub Well-Architected ARC Design:**
  - **Dedicated Private AKS Cluster:** ARC is the sole workload on the cluster; zero inbound internet ports (the `RunnerScaleSetListener` establishes outbound HTTPS long-poll via Hub Azure Firewall).
  - **Kubernetes `containerMode` (No Privileged DinD):** Runs each job in an isolated non-root pod (`runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `seccompProfile: RuntimeDefault`, `automountServiceAccountToken: false`).
  - **No Spot Instances:** Uses on-demand/reserved VMs (`Standard_D4ds_v5`) because ARC jobs are stateful and non-preemptible.
  - **Custom Runner Image & Private ACR:** Caches the **Actions Archive Cache** and **Tool Cache** in private `acrgharcprodweu.azurecr.io` (avoiding Docker Hub rate limits and keeping runner binaries within the mandatory **<=30-day GHEC version window**).
  - **Single Scale-Set Label & Segregated Pools:** Scale-to-zero `arcci` pool (`min=0, max=30`, taint `workload=github-ci:NoSchedule`) and isolated `arcprod` pool (`min=1, max=4`, taint `workload=github-prod:NoSchedule`, restricted by GitHub Runner Groups to Tier 1 reusable deploy workflows).
  - **Network & Credential Isolation:** **Cilium Network Policy** blocks pod access to Azure IMDS (`169.254.169.254`); **Azure Key Vault CSI Driver** mounts the ARC GitHub App private key in memory; deployment jobs use **GitHub OIDC -> Entra Managed Identity** (never node/pod identity).

---

### 6. Observability, Reporting, Analytics & AI Credits FinOps Plane (`config/billing-reporting.yaml` + `src/gh_governance/reporting/`)
![Observability, Reporting, Analytics & AI Credits FinOps Control Plane](docs/diagrams/observability-reporting-cost-plane.png)

- **FinOps Framework for GitHub AI Credits (Effective June 1, 2026):**
  - **$0.01 / AI Credit**; **Copilot Business = 1,900 credits/seat/mo**, **Copilot Enterprise = 3,900 credits/seat/mo** pooled at the Enterprise account level (IDE completions & Next Edit Suggestions remain unlimited/included).
  - **4 Concurrent Budget Scopes (Guardrails, Not Top-Down Allocation):**
    1. **User-Level Budget (ULB):** Caps individual consumption across *both* the **Included Phase** (ensuring fair access to the shared pool) and the **Metered Phase**.
    2. **Cost Center, Organization & Enterprise Budgets:** Govern **metered overage spend** after the shared enterprise pool is exhausted (configured with 50% / 75% / 90% / 100% alerts; keep enterprise-wide hard-stop off initially to preserve business continuity while enforcing hard stops on sandbox cost centers).
- **Reporting & Analytics Triangulation:**
  - **Copilot Usage Metrics REST API (`2026-03-10`):** Daily automated harvest of `enterprise-28-day/latest`, `enterprise-1-day`, `users-28-day/latest`, `repos-1-day` (CCA & CCR PR metrics), and `user-teams-1-day` NDJSON reports (up to 1 year history, ~2-day finalization lag).
  - **Seat Utilization & Reclamation:** Queries `GET /orgs/{org}/copilot/billing/seats` (`last_activity_at`) to reclaim seats inactive >30 days.
- **Audit Log Streaming, Microsoft Agent 365 Observability & Azure SRE Agent (`config/agents.yaml` + `scripts/arc-aks/azure-monitor-kql-queries.kql`):**
  - **Microsoft Sentinel & Log Analytics (365d):** Streams Enterprise Audit Logs via **Azure Event Hubs** and correlates human and agent actions using dedicated **Agentic Audit Log fields** (`actor`, `actor_is_agent`, `user` / `user_id`, `agent_session_id`, `agent_session.task`).
  - **Microsoft Agent 365 Observability (`learn.microsoft.com/microsoft-agent-365/`):** Unified oversight across M365 Admin Center (Agent Registry & Agent Map), **Microsoft Entra** (Agent Access Packages), **Microsoft Purview** (DSPM for AI, sensitivity label inheritance, DLP for agent interactions, eDiscovery, and audit record types `AIInvokeAgent`, `AIExecuteTool`, `AIInferenceCall`), and **Microsoft Defender XDR** (`CloudAppEvents` hunting for `InvokeAgent`, `InferenceCall`, `ExecuteToolBySDK`).
  - **Azure SRE Agent (`learn.microsoft.com/azure/sre-agent/`):** Connects to Azure Monitor, Application Insights, Log Analytics, AKS, ServiceNow/PagerDuty, and **GitHub Enterprise Cloud** (via **BYO GitHub App** in 3 modes: *Code Access*, *GitHub Connector*, and *GitHub MCP*). Operates in **Reader** or **Review Mode** (human SRE Administrator approves mitigations and remediation PRs before execution), traced end-to-end via OpenTelemetry fields (`gen_ai.agent.id`, `gen_ai.agent.name`, `TraceId`, `SpanId`, `ThreadId`, `CorrelationId`).

---

## Multi-Tooling Execution: Terraform, Azure Bicep, PowerShell 7+, Python & `gh api` + JSON

Whether your platform team standardizes on **Terraform**, **Azure Bicep**, **PowerShell**, **Python**, or **GitHub CLI (`gh api`) + JSON**, every workflow in this repository is ready to run in read-only / dry-run mode:

### A. Unified Governance CLI (PowerShell Wrapper or Python `governance` CLI)
```powershell
.\scripts\Invoke-Governance.ps1 -Command validate
.\scripts\Invoke-Governance.ps1 -Command discover -Mock
.\scripts\Invoke-Governance.ps1 -Command assess -Mock
.\scripts\Invoke-Governance.ps1 -Command plan -Environment prod -Mock
.\scripts\Invoke-Governance.ps1 -Command copilot -Action plan -Environment prod -Mock
.\scripts\Invoke-Governance.ps1 -Command security -Action plan -Mock
.\scripts\Invoke-Governance.ps1 -Command compliance -Mock
.\scripts\Invoke-Governance.ps1 -Command drift -Mock
.\scripts\Invoke-Governance.ps1 -Command report -Mock
.\scripts\Invoke-Governance.ps1 -Command permissions
```

### B. Terraform (`integrations/github ~> 6.13.0` + `hashicorp/azurerm ~> 4.0`)
```powershell
terraform fmt -check -recursive terraform/
terraform -chdir=terraform init -backend=false
terraform -chdir=terraform validate
```

### C. Zero-Terraform Option: Native Azure Bicep + Pure PowerShell 7+ REST/GraphQL + JSON
See [`docs/no-terraform-guide.md`](docs/no-terraform-guide.md) for the architectural boundary (Bicep natively deploys Azure AKS/ARC/OIDC/Event Hubs/Log Analytics; PowerShell/`gh api`/Python govern GitHub SaaS):
```powershell
# 1. Compile & validate native Azure Bicep template and parameters
az bicep build --file bicep/azure-arc-aks/main.bicep
az bicep build-params --file bicep/azure-arc-aks/main.bicepparam

# 2. Pure PowerShell 7+ GitHub REST 2026-03-10 automation (zero Terraform, zero Python)
.\scripts\powershell-native\Apply-OrgAndRulesetBaseline.ps1 -Org "enterprise-core" -DryRun
.\scripts\powershell-native\Apply-CopilotAiGovernance.ps1 -Enterprise "enterprise-platform" -SourceOrgId 42001 -DryRun
.\scripts\powershell-native\Export-CopilotAndBillingReports.ps1 -Enterprise "enterprise-platform" -Org "enterprise-core" -DryRun
```

---

## Repository Directory Map

```text
├── config/                         # 15 declarative YAML baselines (enterprise, organizations, identity, repositories, rulesets, push-rulesets, security, actions, copilot, ai-models, agents, mcp, billing-reporting, arc-aks, exceptions) + JSON schema
├── terraform/                      # 9 validated Terraform modules (enterprise, organization, teams, rulesets, repository, actions-governance, security, copilot-governance, azure-arc-aks) + dev/test/prod envs + brownfield imports
├── bicep/azure-arc-aks/            # Native Azure Bicep template (main.bicep + main.bicepparam) for Private AKS, ARC node pools, OIDC Federated Credentials, Key Vault, ACR, Event Hubs & Log Analytics
├── src/gh_governance/              # Python governance package & CLI (auth priority, REST 2026-03-10/GraphQL client, discovery, assessment, compliance, drift, security, copilot, reporting)
├── scripts/
│   ├── Invoke-Governance.ps1       # Cross-platform PowerShell CLI runner
│   ├── powershell-native/          # Zero-Terraform, zero-Python PowerShell 7+ REST/GraphQL module & apply/report scripts
│   ├── json-payloads/              # Declarative REST API JSON payloads (org-settings, org-ruleset-tier1, actions-permissions, copilot-model-policies, code-security-tier1)
│   ├── gh-cli/                     # Zero-install `gh api` admin command cookbook
│   └── arc-aks/                    # Hardened ARC Helm values, Diagnose-ArcRunners.ps1 runbook & 5 Sentinel/Azure Monitor KQL queries
├── templates/
│   ├── github-private/             # Turnkey .github-private repo (copilot/managed-settings.json, custom agents, policies/apm-policy.yaml, CODEOWNERS)
│   ├── repository/                 # Tier 1–3 repo templates (CODEOWNERS, PR template, dependabot.yml, SECURITY.md, copilot-setup-steps.yml)
│   └── workflows/                  # Paved-road reusable 3-gate Azure OIDC deployment workflow
├── .github/workflows/              # 9 SHA-pinned GitOps workflows (terraform-validate, discovery, terraform-plan, governance-deploy, ai-policy-deploy, security-baseline, compliance-scan, drift-detection, pages-deploy)
├── docs/                           # Interactive GitHub Pages Workshop Portal (index.html), 4 SVG/2x PNG/Excalidraw diagrams, 8-page Executive Brief PDF & 12 architecture guides
└── tests/                          # 26 automated pytest unit, mocked API, compliance/drift, Terraform/Bicep & security tests
```

---

## Complete Documentation Library

| Document | Scope |
|---|---|
| [`docs/demo-guide.md`](docs/demo-guide.md) | **Step-by-Step Self-Service Assessment (`Start-GitHubInitialAssessment.ps1`) & Live Demo Execution Guide** for your own GitHub account, Organization, Enterprise, and Repositories |
| [`docs/architecture.md`](docs/architecture.md) | 6-layer reference architecture, 3 delivery gates, and Architectural Decision Records (ADRs) |
| [`docs/api-coverage.md`](docs/api-coverage.md) | Verified Terraform (`v6.13.0`) vs GitHub REST API (`2026-03-10`) vs Manual UI matrix |
| [`docs/permissions-matrix.md`](docs/permissions-matrix.md) | Minimum GitHub App / Custom Enterprise Role / Fine-Grained & Classic PAT permissions |
| [`docs/authentication.md`](docs/authentication.md) | Entra ID EMU/SCIM, Team Sync, GitHub App tokens, and Azure OIDC workload identity |
| [`docs/governance-controls.md`](docs/governance-controls.md) | Full catalog of evaluated compliance controls and risk severities |
| [`docs/copilot-ai-governance.md`](docs/copilot-ai-governance.md) | Enterprise AI Controls, Multi-Org conflict rules, 5 Cloud Agent gates, `managed-settings.json`, `gh-aw`/`APM`, and MCP |
| [`docs/arc-aks-runners.md`](docs/arc-aks-runners.md) | ARC on Private AKS architecture, custom runner image & 5-step troubleshooting guide |
| [`docs/reporting-analytics.md`](docs/reporting-analytics.md) | Copilot NDJSON Metrics APIs, AI Credits FinOps (ULB vs Cost Center budgets), and Sentinel KQL |
| [`docs/no-terraform-guide.md`](docs/no-terraform-guide.md) | Zero-Terraform guide: Azure Bicep, Native PowerShell 7+ REST/GraphQL, `gh api` + JSON, and Python |
| [`docs/deployment-guide.md`](docs/deployment-guide.md) | Greenfield and brownfield adoption playbooks |
| [`docs/troubleshooting.md`](docs/troubleshooting.md) | Admin diagnostic steps for Copilot proxy/TLS, Cloud Agent, ARC runners, and REST APIs |
| [`docs/limitations.md`](docs/limitations.md) | Transparent matrix of manual-only settings, public preview feature flags, and platform caveats |
| [`docs/agentic-workflows-and-cloud-agents.md`](docs/agentic-workflows-and-cloud-agents.md) | Deep-dive comparison of **GitHub Agentic Workflows (`gh-aw`)**, **Copilot Cloud Agent**, and **Azure SRE Agent** + 3rd-party MCP connectivity |
| [`docs/well-architected-checklist.md`](docs/well-architected-checklist.md) | Master **GitHub Well-Architected**, **Microsoft Zero Trust Reference Architecture**, and **GitOps Policy Service** checklist |
