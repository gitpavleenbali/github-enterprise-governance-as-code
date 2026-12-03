---
# GitHub Agentic Workflow (gh-aw) — Security Scanning & GHAS Alert Triage
# Compiles via `gh aw compile` into a 5-job capability-separated workflow:
#   activation (read) -> agent (read, AWF sandbox) -> detection (read gate) -> safe_outputs (scoped write) -> conclusion (read)
name: "Agentic Security Scanning & GHAS Triage"
on:
  schedule:
    - cron: "0 6 * * 1-5"
  workflow_dispatch:
permissions:
  contents: read
  security-events: read
  copilot-requests: write
network:
  firewall: enabled
  allow:
    - "api.github.com"
    - "api.enterprise.githubcopilot.com"
tools:
  github:
    allowed:
      - "list_code_scanning_alerts"
      - "list_secret_scanning_alerts"
      - "list_dependabot_alerts"
      - "get_repository_ruleset"
  mcp:
    - name: "microsoft-learn-docs"
      url: "https://learn.microsoft.com/api/mcp"
safe-outputs:
  create-issue:
    title-prefix: "[Agentic Security Triage] "
    labels: ["security", "ghas-triage", "human-review-required"]
    max: 1
---

# Mission: Platform Security Scanning & GHAS Alert Triage

You are a read-only security triage agent running inside the Agentic Workflows Firewall (AWF) sandbox with zero write tokens.

1. Inspect open CodeQL code scanning alerts, Dependabot reachability alerts, and Secret Scanning validity-checked alerts across the repository.
2. Run `governance waf-assess --owner gitpavleenbali --repo github-enterprise-governance-as-code --out-dir out/assessment` to check if any repository or organization security guardrails (`REPO-WAF-08` through `REPO-WAF-14`) have drifted.
3. Prioritize findings by exploitability (reachable CVEs, active validity-checked secrets, unpinned third-party Actions).
4. Emit a structured JSON/Markdown summary for the `detection` and `safe_outputs` jobs so a human Security Engineer can review and approve remediation. Never output raw secrets or unredacted tokens.
