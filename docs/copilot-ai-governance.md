# GitHub Copilot Enterprise & AI Governance Guide

## Policy Hierarchy & Governance Stances

GitHub evaluates Copilot governance top-down:

**Enterprise AI Controls → Organization Settings → Repository Settings → Client Managed Settings**

Enterprise policies always win on conflict; an organization cannot relax a restriction enforced at the enterprise layer.

| Stance | Intended Audience | New Models / Features | Cloud Agent | MCP Servers |
|---|---|---|---|---|
| **Open** | Tier 3 Innovation Sandbox | Enabled or delegated to org | Allowed on sandbox repos | Allowlist with rapid review |
| **Guarded (Recommended Default)** | Primary Engineering Org | Fail-closed (`disabled`) until reviewed | Selected repos + 5 mandatory PR gates | Curated Azure API Center MCP Registry + `managed-settings.json` |
| **Locked-Down** | Regulated / Critical Workloads | Explicit enterprise allowlist only | Disabled or strictly isolated repos | Strict allowlist + `disableAssistedPermissionsMode` + MDM |

## Five Mandatory Guardrails for Copilot Cloud Agent PRs

1. **Isolated Branch Execution:** Agent operates solely on `copilot/*` branches; direct push to `main` is blocked by rulesets.
2. **Draft PR & No Self-Merge:** Agent opens draft PRs and cannot approve or merge its own work.
3. **Human Approval Before CI Workflows:** Maintainer review is required before workflows execute on agent-generated PRs.
4. **Privileged Path Protection (`CODEOWNERS`):** Edits to `.github/workflows/**`, `CODEOWNERS`, IAM/Terraform, or production config require Platform + Security sign-off.
5. **Zero Production Secrets & Firewall Allowlist:** Agent environments never hold production cloud credentials; egress is restricted to allowlisted package registries.

## Enterprise Managed Settings (`copilot/managed-settings.json`) Client Matrix

| Setting Key | Copilot CLI | VS Code | GitHub Copilot App | Cloud Agent Sandbox | JetBrains IDEs |
|---|---|---|---|---|---|
| `permissions.disableBypassPermissionsMode` | Supported | Supported | Supported | Supported | Supported |
| `permissions.deny` / `ask` / `allow` | Supported | Supported | Supported | Supported | Verify client version |
| `permissions.defaultMode` | Supported | Supported | Supported | N/A | N/A |
| `features.computerUse` | Supported | N/A | Supported | N/A | N/A |
| `allowedMcpServers` / `deniedMcpServers` | Supported | Supported | Supported | Supported | Verify client version |
| `sandbox` | Supported | Supported | Supported | Built-in | N/A |

> **Important:** `managed-settings.json` in `.github-private` applies to licensed enterprise Copilot users on supported clients. Pair it with **corporate network SKU segregation** (blocking personal Copilot endpoints on corporate proxies) and **MDM device policy** for full defense-in-depth.

## Data Privacy & Residency

- **Zero Training Guarantee:** GitHub Copilot Business and Enterprise prompts and code suggestions are never used to train foundation models.
- **Retention:** IDE completions and IDE chat prompts/suggestions are not retained; GitHub.com/non-IDE chat retains prompts for 28 days for operational integrity; engagement telemetry is retained up to 2 years.
- **Compliance Certifications:** SOC 1/2/3, ISO 27001, and ISO/IEC 42001:2023 (reference the GitHub Trust Center).
- **Content Exclusions:** Configured at organization and repository scope (`config/copilot.yaml`) to prevent `.env*`, private keys, and sensitive directories from entering Copilot context.
