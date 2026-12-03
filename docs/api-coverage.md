# Terraform vs GitHub API vs Manual Coverage Matrix

Verified against `integrations/terraform-provider-github` **`v6.13.0`** and GitHub REST API **`2026-03-10`**.

| Governance Capability | Scope | Terraform (`v6.13.0`) | REST / GraphQL API | Manual UI Action | Notes |
|---|---|---|---|---|---|
| Enterprise Actions Permissions & Workflow Defaults | Enterprise | `github_enterprise_actions_permissions`, `github_enterprise_actions_workflow_permissions` | Supported | Optional | Managed in `terraform/modules/enterprise` |
| Enterprise Security Analysis Defaults | Enterprise | `github_enterprise_security_analysis_settings` | Supported | Optional | Requires GHAS license for advanced security |
| Enterprise IP Allow List Entries | Enterprise | `github_enterprise_ip_allow_list_entry` (`enterprise_slug`, `ip`) | Supported | Optional | Include AKS NAT Gateway / Firewall egress IPs |
| Organization Settings & Custom Properties | Organization | `github_organization_settings`, `github_organization_custom_properties` | Supported | Optional | Drives Tier 1–4 ruleset targeting |
| Teams & Nested Team Hierarchy | Organization | `github_team`, `github_team_sync_group_mapping` | Supported | Optional | Pair with Entra ID SCIM / Team Sync |
| Organization & Repository Rulesets | Org / Repo | `github_organization_ruleset`, `github_repository_ruleset` | Supported | Optional | Enforces branch, PR, CODEOWNERS, CodeQL & tag rules |
| Repository Environments & Reviewers | Repository | `github_repository_environment` | Supported | Optional | Enforces `prevent_self_review` and protected branches |
| Actions Allowlist, SHA Pinning & OIDC Claims | Organization | `github_actions_organization_permissions`, `github_actions_organization_oidc_subject_claim_customization_template` | Supported | Optional | Zero Trust supply-chain boundary |
| `.github-private` Repo & `managed-settings.json` | Org / Repo | `github_repository`, `github_repository_file`, `github_repository_ruleset` | Supported | Optional | Provisioned by `terraform/modules/copilot-governance` |
| Code Security Configurations (Enterprise/Org) | Ent / Org | **Not in v6.13.0** | `POST/PATCH /code-security/configurations` | Optional | Managed by `src/gh_governance/security/configurations.py` |
| Copilot Model Policies (Enterprise/Org/Apps/Fusion) | Ent / Org | **Not in v6.13.0** | `GET/PATCH .../copilot/model-policies` | Optional | Managed by `src/gh_governance/copilot/models.py` |
| Copilot Feature Default Availability | Enterprise | **Not in v6.13.0** | `GET/PATCH .../copilot/feature-policies` (Preview) | Optional | Guarded by feature flag in `config/copilot.yaml` |
| Copilot Cloud Agent Policy & Org Repo Scope | Ent / Org | **Not in v6.13.0** | `PUT .../coding_agent`; `PUT .../coding-agent/permissions` (Preview) | Optional | Managed by `src/gh_governance/copilot/agents.py` |
| Enterprise Custom Agents Source Binding | Enterprise | **Not in v6.13.0** | `PUT /enterprises/{ent}/copilot/custom-agents/source` | Optional | Links `.github-private` + auto-creates protection ruleset |
| Copilot Seat Lifecycle & Inactive Seat Audit | Organization | **Not in v6.13.0** | `GET/POST/DELETE /orgs/{org}/copilot/billing/*` (Preview) | Optional | Managed by `src/gh_governance/copilot/policies.py` |
| Copilot Usage Metrics (28d & Daily NDJSON) | Ent / Org | **Not in v6.13.0** | `GET .../copilot/metrics/reports/*` | Dashboard | Managed by `src/gh_governance/reporting/analytics.py` |
| AI Credits & Enhanced Billing Reports | Ent / Org | **Not in v6.13.0** | `GET .../settings/billing/ai_credit/usage` | Dashboard | Cost-center & model burn attribution |
| Audit Log Streaming to Azure Event Hubs / Blob | Enterprise | **Not in v6.13.0** | `POST /enterprises/{ent}/audit-log/streams` | Optional | Encrypts creds with `/audit-log/stream-key` |
| Enterprise Data Residency Region (EU/US/AU/JP) | Enterprise | Unsupported | Unsupported | **Required** | Immutable at GHEC enterprise creation |
| Entra ID SAML SSO & SCIM EMU Setup | Enterprise | Unsupported | Partial | **Required** | Configured via Entra Enterprise App + GitHub UI |
| Microsoft Purview / Agent 365 Audit Stream | Enterprise | Unsupported | UI OAuth Only | **Required** | Documented as Entra UI-only in GitHub Audit API docs |
