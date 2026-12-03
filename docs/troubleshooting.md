# Enterprise Admin Troubleshooting Guide

## 1. Copilot Client Connectivity & Policy Issues

1. **Check GitHub Status:** Verify `githubstatus.com` before diagnosing local policies.
2. **Verify Account & License:** Confirm the user is signed into their enterprise/EMU account with an active Copilot seat (`GET /orgs/{org}/copilot/billing/seats`).
3. **Check Network Proxy & TLS Inspection:** GitHub Copilot supports HTTP proxies (`HTTPS_PROXY` / `HTTP_PROXY`); `https://` proxy URLs are unsupported. Corporate SSL inspection requires trusted enterprise root certificates on the workstation.
4. **Verify Content Exclusions & Managed Settings:** Confirm the file path is not excluded in Org/Repo Content Exclusions and check `.github-private/copilot/managed-settings.json` (`forceRemoteSettingsRefresh: true`).
5. **Collect Diagnostics:** In VS Code, open `Output -> GitHub Copilot` and run `GitHub Copilot: Collect Diagnostics` to capture request IDs.

## 2. Copilot Cloud Agent & Ruleset Friction

- **Workflow did not run on Agent PR:** Expected safety behavior — a human maintainer must approve workflows on agent PRs.
- **Agent cannot push to `main`:** Expected — Cloud Agent works solely on `copilot/*` branches and opens Draft PRs.
- **MCP tool denied:** Check `allowedMcpServers` / `deniedMcpServers` in `.github-private/copilot/managed-settings.json` and the Enterprise MCP Registry URL.

## 3. GitHub Actions & ARC on AKS Runners

Run `.\scripts\arc-aks\Diagnose-ArcRunners.ps1` and consult `docs/arc-aks-runners.md` for listener connectivity, pod scheduling, ACR private DNS, and OIDC federated identity claim checks.

## 4. API Automation Errors

- **HTTP 401/403 on Enterprise AI Controls:** Verify the token belongs to an Enterprise Owner or custom role holding `read_enterprise_ai_controls` / `write_enterprise_ai_controls` (an organization token cannot mutate enterprise settings).
- **HTTP 422 on Model Policy PATCH:** Never hardcode stale model slugs; run `governance copilot plan` to query live available `model_name` identifiers first.
- **HTTP 429 Rate Limit:** The API client automatically performs exponential backoff respecting `Retry-After` and `X-RateLimit-Remaining`.
