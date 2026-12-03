---
# GitHub Agentic Workflow (gh-aw) — Incident Management & CI / ARC Runner Triage
name: "Agentic Incident & CI/ARC Runner Triage"
on:
  workflow_run:
    workflows: ["Enterprise Governance Validation & CI"]
    types: [completed]
  workflow_dispatch:
permissions:
  contents: read
  actions: read
  copilot-requests: write
network:
  firewall: enabled
  allow:
    - "api.github.com"
    - "api.enterprise.githubcopilot.com"
tools:
  github:
    allowed:
      - "get_workflow_run"
      - "get_workflow_run_logs"
      - "list_commits"
  mcp:
    - name: "azure-monitor-readonly"
      url: "https://mcp-azmon.enterprise.internal/mcp"
    - name: "servicenow-incidents-readonly"
      url: "https://mcp-itil.enterprise.internal/mcp"
safe-outputs:
  add-comment:
    max: 1
  create-pull-request:
    draft: true
    branch-prefix: "copilot/fix-"
    labels: ["agentic-remediation", "human-approval-required"]
---

# Mission: Automated Incident Management & CI / ARC Runner Failure Triage

You operate inside the read-only `agent` job of a GitHub Agentic Workflow (`gh-aw`), connected to read-only enterprise MCP servers (Azure Monitor KQL, ServiceNow/Jira incident context, and GitHub Actions logs).

1. Correlate failed workflow runs or ARC runner pod warnings (`ImagePullBackOff`, `OOMKilled`, Azure Firewall FQDN blocks, or OIDC subject claim mismatches) with recent commits.
2. Formulate a root-cause hypothesis and a minimal, deterministic fix.
3. Hand off the proposed patch or triage summary to `detection` (which verifies no `.github/workflows/**`, `CODEOWNERS`, or IAM files were altered) and `safe_outputs` (which opens a **Draft PR** requiring human CODEOWNER approval).
