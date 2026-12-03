# GitHub Agentic Workflows (`gh-aw`), Copilot Cloud Agent & Azure SRE Agent — Platform Owner Guide

Platform Technical Owners and Enterprise Administrators now have **three complementary agentic capabilities** across the Microsoft & GitHub stack. Understanding how they differ — and how they connect to third-party systems — is essential for mature enterprise governance.

---

## 1. Executive Comparison: Which Agentic Capability Should Admins Use?

| Dimension | 1. GitHub Agentic Workflows (`gh-aw` + `APM`) | 2. GitHub Copilot Cloud Agent (`@copilot` & Custom Agents) | 3. Azure SRE Agent (Microsoft Azure) |
|---|---|---|---|
| **Primary Purpose** | **Scheduled or event-driven repository & estate automation** (security alert triage, daily estate health checks, CI failure diagnosis, doc/test hygiene). | **Interactive or issue-assigned software engineering** (implementing features, fixing bugs/CVEs, refactoring IaC, opening Draft PRs). | **Production incident investigation, root-cause correlation & live cloud ops** across Azure resources, AKS, and GitHub deployments. |
| **How It Is Defined** | Natural-language Markdown in `.github/workflows/*.md` (or `.github/agentic-workflows/*.agentic.md`) compiled into a deterministic **5-job `.lock.yml` Actions workflow**. | Repository custom agents in `.github/agents/*.md` or enterprise `.github-private/agents/*.md`, plus `.github/workflows/copilot-setup-steps.yml`. | Azure resource (`Microsoft.App`) configured in Azure Portal with **Skills, Custom Agents, Python Tools, MCP Connectors, and Agent Hooks**. |
| **Runtime & Capability Separation** | **5-Job Pipeline:** `activation` (read) &rarr; `agent` (read-only inside **AWF Docker firewall**, **zero write tokens**) &rarr; `detection` (read gate) &rarr; `safe_outputs` (scoped write) &rarr; `conclusion` (read). | Ephemeral Actions-backed sandbox working exclusively on an isolated **`copilot/*` branch**; opens a **Draft PR** and signs every commit automatically. | Managed Azure runtime operating in **Reader Mode** (read-only) or **Review Mode** (human SRE Admin approves mitigations/PRs before execution). |
| **How It Connects to 3rd-Party & Enterprise Tools** | • Allowlisted **MCP Servers** declared in workflow frontmatter<br>• **AWF network allowlist**<br>• Ephemeral `copilot-requests: write` token (preferred) or `COPILOT_GITHUB_TOKEN`. | • **Enterprise MCP Registry (Azure API Center v0.1)** + `allowedMcpServers` in `managed-settings.json`<br>• Secrets/variables in the repository **`copilot` environment**<br>• Org-enforced **Cloud Agent Firewall** allowlist (or self-hosted **ARC on Private AKS** for private-network tools). | • **BYO GitHub App** (*Code Access*, *GitHub Connector*, *GitHub MCP*)<br>• Built-in connectors for **Azure Monitor, App Insights, Log Analytics, ADX/Kusto, ServiceNow, PagerDuty, Teams/Outlook**<br>• External **MCP connectors** (Datadog, Splunk, Dynatrace, New Relic) & managed SaaS connectors (SharePoint, Confluence). |
| **Supply-Chain & Skill Governance** | **Agent Package Manager (`APM`):** `apm.lock.yaml` SHA-pins every skill, scans for Unicode/homoglyph prompt injection, and enforces org-wide `apm-policy.yaml` in **isolated mode**. | Protected `.github-private` repo ruleset + `CODEOWNERS` on `.github/agents/**` and `.github/workflows/copilot-setup-steps.yml`. | Azure RBAC (`Monitoring Reader`, `Log Analytics Reader`) + **Agent Hooks** policy checkpoints + OpenTelemetry `TraceId` audit logs. |
| **Audit & Observability Plane** | Standard GitHub Actions run logs + Enterprise Audit Log + **Microsoft Agent 365** (`AIInvokeAgent`, `AIExecuteTool`). | GitHub Audit Log (`actor_is_agent: true`, `agent_session_id`, `agent_session.task`) streamed via Event Hubs to **Sentinel & Purview DSPM for AI**. | Azure Activity Log + Application Insights `AppEvents` (`gen_ai.agent.id`, `gen_ai.agent.name`, `TraceId`, `SpanId`, `ThreadId`, `CorrelationId`). |

---

## 2. How Copilot Cloud Agent & Agentic Workflows Connect Safely to Third-Party Systems

Platform owners frequently ask: *"Can Copilot Cloud Agent and Agentic Workflows connect to our internal/third-party tools (ServiceNow, Jira, Azure Monitor, Datadog, SonarQube, Artifactory)?"*

**Yes — through four governed patterns:**

1. **Model Context Protocol (MCP) Servers (`config/mcp.yaml` + `managed-settings.json`):**
   - Register vetted third-party and internal MCP servers in **Azure API Center** (v0.1 MCP Registry behind Private Link) and list them in `.github-private/copilot/managed-settings.json` under `allowedMcpServers`.
   - Both **Copilot Cloud Agent** and **GitHub Agentic Workflows (`gh-aw`)** can invoke allowlisted MCP tools (e.g., querying Azure Monitor KQL, reading ServiceNow/Jira tickets, or fetching internal runbooks) using read-only tool scopes.
2. **Scoped Credentials via the `copilot` Repository Environment:**
   - Never hardcode third-party API keys in prompts or repo files. Store third-party tokens or OAuth client IDs in the dedicated **`copilot` environment** (`Repository -> Settings -> Environments -> copilot`), which only the Cloud Agent environment can read.
3. **Network Egress Control (Cloud Agent Firewall vs ARC on Private AKS):**
   - **On GitHub-Hosted Runners:** Keep the organization-wide **Copilot Cloud Agent Firewall** enabled and add only required third-party FQDNs to the enterprise allowlist.
   - **For Private Internal Tools (Behind Corporate VNet):** Point `runs-on:` in `.github/workflows/copilot-setup-steps.yml` to your ephemeral **ARC scale set on Private AKS** (`arc-aks-ci-standard`), disable the built-in cloud firewall (as required by GitHub docs for self-hosted runners), and enforce egress via **Cilium Network Policies + Hub Azure Firewall FQDN rules**.
4. **Corporate Artifact Proxy (`PROXY_REGISTRY_ONLY=1`):**
   - For air-gapped or regulated orgs, route all `APM` skill and package fetches through your corporate JFrog Artifactory / Azure Artifacts proxy so no agent pulls unvetted dependencies directly from the public internet.

---

## 3. Ready-to-Run Agentic Workflows Included in This Repository

| Playbook File | Admin Use Case | How to Trigger |
|---|---|---|
| [`.github/agentic-workflows/estate-health-governance-check.agentic.md`](../.github/agentic-workflows/estate-health-governance-check.agentic.md) | Daily/Weekly **Estate Health & Governance Check** (Org settings, Rulesets, ARC queues, AI Credits) | Run workflow **`.github/workflows/agentic-platform-ops.yml`** with `playbook = estate-health-governance-check` |
| [`.github/agentic-workflows/security-scanning-triage.agentic.md`](../.github/agentic-workflows/security-scanning-triage.agentic.md) | **Security Scanning & GHAS Triage** (CodeQL, Secret Scanning validity checks, Dependabot reachability) | Run workflow **`.github/workflows/agentic-platform-ops.yml`** with `playbook = security-scanning-triage` |
| [`.github/agentic-workflows/incident-and-ci-triage.agentic.md`](../.github/agentic-workflows/incident-and-ci-triage.agentic.md) | **Incident Management & CI / ARC Runner Failure Triage** with 3rd-party MCP correlation | Run workflow **`.github/workflows/agentic-platform-ops.yml`** with `playbook = incident-and-ci-triage` |
