# Governance Controls Catalog

Every control is declared in `config/*.yaml`, enforced by Terraform or the API automation layer, and continuously verified by `governance compliance scan`.

| Control ID | Domain | Expected State | Severity | Automated Remediation |
|---|---|---|---|---|
| `ORG-001` | Organization Governance | `default_repository_permission = "none"` | High | Terraform (`github_organization_settings`) |
| `ORG-002` | Organization Governance | `members_can_create_public_repositories = false` | Critical | Terraform (`github_organization_settings`) |
| `IAM-001` | Identity & Access | `two_factor_requirement_enabled = true` + Entra MFA | Critical | Manual / Entra Conditional Access |
| `ACT-001` | Actions Supply Chain | `default_workflow_permissions = "read"` | High | Terraform (`github_actions_organization_workflow_permissions`) |
| `ACT-002` | Actions Supply Chain | `sha_pinning_required = true` | High | Terraform (`github_actions_organization_permissions`) |
| `REPO-001` | Repository Governance | Active repos are `internal` or `private` (no unmanaged public) | Critical | Terraform (`github_repository`) |
| `SEC-001` | GitHub Advanced Security | Secret Scanning Push Protection `enabled` | Critical (Tier 1) / High | API (`Code Security Configurations`) |
| `SEC-004` | Repository Governance | Tier 1 signed commits enforced (`required_signatures = true`) | Medium | Terraform (`github_organization_ruleset`) |
| `AI-001` | Copilot AI Governance | Enterprise model `default_availability = "disabled"` (fail-closed) | High | API (`PATCH /copilot/model-policies`) |
| `AI-002` | Copilot AI Governance | Prohibited / unvetted models set to `disabled` | High | API (`PATCH /copilot/model-policies`) |
| `AI-003` | Copilot AI Governance | Enterprise custom agents source bound to `.github-private` | Medium | API (`PUT /copilot/custom-agents/source`) |
| `OBS-001` | Security & Observability | Enterprise Audit Log Streaming active to Azure Event Hubs / Blob | Critical | API (`POST /audit-log/streams`) |
| `GOV-WAIVER-EXP` | Governance Waivers | Zero expired active exceptions in `config/exceptions.yaml` | High | Governance review / remediation |
