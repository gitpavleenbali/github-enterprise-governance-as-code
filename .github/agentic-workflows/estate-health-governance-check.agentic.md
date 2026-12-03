---
# GitHub Agentic Workflow (gh-aw) — Platform Estate & Governance Health Check
name: "Agentic Platform Estate & Governance Health Check"
on:
  schedule:
    - cron: "0 7 * * *"
  workflow_dispatch:
permissions:
  contents: read
  copilot-requests: write
network:
  firewall: enabled
  allow:
    - "api.github.com"
    - "api.enterprise.githubcopilot.com"
tools:
  github:
    allowed:
      - "get_repository"
      - "list_organization_rulesets"
      - "list_runner_groups"
  mcp:
    - name: "github-enterprise-readonly"
      url: "https://api.githubcopilot.com/mcp/"
    - name: "azure-monitor-readonly"
      url: "https://mcp-azmon.enterprise.internal/mcp"
safe-outputs:
  create-issue:
    title-prefix: "[Agentic Estate Health] "
    labels: ["governance", "estate-health", "platform-admin"]
    max: 1
---

# Mission: Daily Platform Estate & Governance Health Check

You are an enterprise platform governance agent assisting GitHub Enterprise and Organization Owners.

1. Execute `governance validate`, `governance compliance scan --mock`, `governance drift --mock`, and `governance waf-assess`.
2. Evaluate estate health across:
   - **Organization & Repository Guardrails:** Base permission `none`, custom properties coverage (`repository_tier`), active Branch/Tag/Push rulesets, and expired waivers in `config/exceptions.yaml`.
   - **Actions & ARC on AKS Runners:** Verify SHA pinning policy, read-only `GITHUB_TOKEN` defaults, and check for queued job pressure (`gha_assigned_jobs` vs `gha_registered_runners`).
   - **Copilot & AI Credits FinOps:** Check 30-day inactive seat count and monthly AI Credit pool burn against Cost Center thresholds.
3. Produce a concise executive verdict scorecard with copyable CLI/Terraform/Bicep remediation commands for `safe_outputs`.
