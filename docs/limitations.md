# Known Platform Limitations & Manual Administrative Actions

Transparency is critical for enterprise governance. The following capabilities are either unsupported via API/Terraform or remain in public preview as of December 2026:

## 1. Manual-Only Enterprise Settings (No Mutation API)

| ID | Capability | Why Manual Action Is Required | Recommended Mitigation |
|---|---|---|---|
| `ENT-MAN-001` | Enterprise Data Residency Region (EU/US/AU/JP) | Selected once at GitHub Enterprise Cloud provisioning and immutable thereafter | Verify target residency region in procurement/onboarding checklist |
| `ENT-MAN-002` | Microsoft Entra ID SAML SSO & SCIM EMU Binding | Requires Entra Enterprise App registration, SAML signing cert exchange, and SCIM bearer token entry in GitHub Enterprise UI | Documented runbook + quarterly verification in discovery |
| `ENT-MAN-003` | Microsoft Purview & Agent 365 Audit Streams | GitHub Audit Log API explicitly documents Entra-authorized Purview/Agent 365 streams cannot be created via REST | Configure via Enterprise Settings -> Audit Log Streaming UI; supplement with Azure Event Hubs stream via API |
| `ENT-MAN-004` | Enterprise Cost Center & Budget Cap Creation | Certain Enhanced Billing budget enforcement toggles remain UI-driven | Reconcile monthly against `GET /enterprises/{ent}/settings/billing/ai_credit/usage` |

## 2. Public Preview APIs (Feature-Flagged in `config/copilot.yaml`)

- `GET/PATCH /enterprises/{enterprise}/copilot/feature-policies` (`enable_enterprise_feature_policies_preview_api`)
- `GET/PUT /orgs/{org}/copilot/coding-agent/permissions` (`enable_coding_agent_org_permissions_preview_api`)
- `GET/POST/DELETE /orgs/{org}/copilot/billing/seats` & `selected_teams` (`enable_copilot_billing_seats_preview_api`)

## 3. Cross-Client Managed Settings Caveats

- `copilot/managed-settings.json` governs licensed enterprise users in supported clients (Copilot CLI, VS Code, Copilot App, Cloud Agent Sandbox).
- Keys such as `features.computerUse`, `permissions.defaultMode`, and `sandbox` have varying client support across JetBrains IDEs and Actions-backed cloud sessions. Always pair managed settings with network proxy SKU segregation and MDM policies.

## 4. Environment Reviewers Multi-Party Note

GitHub Environment required reviewers permit up to 6 listed users/teams, but **any single listed reviewer** satisfies approval. Listing both Security and Operations in one environment does not enforce dual-team sign-off; use separate approval gates or custom deployment protection rules (public preview) when strict two-party production sign-off is required.
