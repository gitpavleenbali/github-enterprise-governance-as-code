# Enterprise `.github-private` AI Governance Repository

This repository serves as the single enterprise configuration source bound via:
`PUT /enterprises/{enterprise}/copilot/custom-agents/source`

## Consumed Paths (Verified against GitHub Docs)
- `copilot/managed-settings.json` — Enterprise-managed Copilot client settings (permissions, MCP allow/deny lists, sandbox, OpenTelemetry export).
- `agents/*.md` — Enterprise custom agent profiles available across Copilot clients.
- `.github/CODEOWNERS` — Mandatory Platform Governance & Security Engineering review for all changes.

## Non-Consumed Reference Policy Files
- `policies/*.yaml` — Human-readable governance intent synced into CI policy validation (not natively parsed by GitHub Copilot clients).
