# Authentication & Minimum Permissions Matrix

Verified against GitHub REST API (`X-GitHub-Api-Version: 2026-03-10`).

## Authentication Priority (Zero Trust)

1. **GitHub App Installation Token (`GITHUB_APP_INSTALLATION_TOKEN`)** — Preferred for organization/repository governance, Actions Runner Controller, billing, and metrics automation.
2. **GitHub App User Access Token (`GITHUB_APP_USER_TOKEN`)** — Required where GitHub Enterprise AI Controls endpoints require an authorized enterprise custom-role actor (`read_enterprise_ai_controls` / `write_enterprise_ai_controls`).
3. **Fine-Grained PAT (`GITHUB_FINE_GRAINED_TOKEN`)** — Approved time-bound exception only (<= 90 days).
4. **Classic PAT (`GITHUB_CLASSIC_TOKEN`)** — Legacy fallback strictly for endpoints that GitHub documents as classic-PAT only (e.g., Enterprise Audit Log REST API). Store in Azure Key Vault with <= 30-day rotation.

> **Never grant Enterprise Owner to a general automation identity.** Use Enterprise Custom Roles (`read_enterprise_ai_controls`, `write_enterprise_ai_controls`, `view_enterprise_copilot_metrics`) wherever GitHub supports them.

## API Operations Permissions Matrix

| Operation | Endpoint | Scope | Preferred Auth | Minimum App / Custom Role Permission | Classic PAT Scope | Maturity |
|---|---|---|---|---|---|---|
| Read Enterprise Model Policies | `GET /enterprises/{enterprise}/copilot/model-policies` | Enterprise | App User Token | `read_enterprise_ai_controls` | `read:enterprise` | GA |
| Update Enterprise Model Policies | `PATCH /enterprises/{enterprise}/copilot/model-policies` | Enterprise | App User Token | `write_enterprise_ai_controls` | `admin:enterprise` | GA |
| Enterprise Agent Apps & Fusion Models | `GET/PATCH /enterprises/{enterprise}/copilot/{apps,fusion}/model-policies` | Enterprise | App User Token | `read/write_enterprise_ai_controls` | `read/admin:enterprise` | GA |
| Enterprise Feature Policies | `GET/PATCH /enterprises/{enterprise}/copilot/feature-policies` | Enterprise | App User Token | `read/write_enterprise_ai_controls` | `read/admin:enterprise` | Public Preview |
| Org Model Policies | `GET/PATCH /orgs/{org}/copilot/model-policies` | Org | GitHub App | Org administration: write | `admin:org` or `repo` | GA |
| Enterprise Cloud Agent Policy | `PUT /enterprises/{enterprise}/copilot/policies/coding_agent` | Enterprise | App User Token | Enterprise Owner | `manage_billing:copilot` or `admin:enterprise` | GA |
| Org Cloud Agent Repo Scoping | `GET/PUT /orgs/{org}/copilot/coding-agent/permissions` | Org | GitHub App | Org Copilot cloud agent settings: write | `read:org` / `admin:org` | Public Preview |
| Enterprise Custom Agents Source (`.github-private`) | `GET/PUT/DELETE /enterprises/{enterprise}/copilot/custom-agents/source` | Enterprise | App User Token | Enterprise Owner + AI Controls write | `admin:enterprise` | GA |
| Org Copilot Seats | `GET /orgs/{org}/copilot/billing/seats` | Org | GitHub App | Org Copilot Business: read/write | `manage_billing:copilot` or `read:org` | Public Preview |
| Copilot Usage Metrics Reports (NDJSON) | `GET /enterprises/{enterprise}/copilot/metrics/reports/enterprise-28-day/latest` | Enterprise | GitHub App | View Enterprise Copilot Metrics | `manage_billing:copilot` or `read:enterprise` | GA |
| Enterprise AI Credits & Billing Usage | `GET /enterprises/{enterprise}/settings/billing/ai_credit/usage` | Enterprise | GitHub App | Enterprise billing: read | `read:enterprise` | GA |
| Code Security Configurations | `GET/POST/PATCH /enterprises/{enterprise}/code-security/configurations` | Enterprise | GitHub App | Enterprise code security: write | `admin:enterprise` | GA |
| Enterprise Audit Log & Event Hubs Stream | `GET /enterprises/{enterprise}/audit-log`; `POST .../streams` | Enterprise | Classic PAT | Classic PAT required by GitHub API | `read:audit_log` / `admin:enterprise` | GA |
