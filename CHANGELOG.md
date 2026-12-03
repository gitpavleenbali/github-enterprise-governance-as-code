# Changelog

All notable changes to the GitHub Enterprise Governance-as-Code platform are documented here.

## [1.0.0] - 2026-12-03

### Added
- Declarative YAML governance baselines covering Enterprise, Organizations, Identity/EMU, Repository Tiers 1–4, Rulesets, GHAS Security Configurations, GitHub Actions/OIDC, Copilot AI Controls, Dynamic Model Policies, Cloud/Custom Agents, MCP Governance, AI Credits Billing & Reporting, ARC on AKS Runners, and Time-Bound Exceptions.
- Modular Terraform implementation pinned to `integrations/github` (`~> 6.13.0`) and `hashicorp/azurerm` (`~> 4.0`) across `dev`, `test`, and `prod` environments with brownfield import examples.
- Python `governance` CLI and GitHub REST (`X-GitHub-Api-Version: 2026-03-10`) / GraphQL automation layer with GitHub App authentication priority, pagination, exponential backoff, dry-run planning, and token redaction.
- Read-only discovery engine, gap assessment, manual-actions checklist, and continuous compliance & drift detection with JSON, CSV, Markdown, and HTML dashboard outputs.
- Prefilled native Excel assessment workbook with summary, evidence, editable remediation tracking, and clickable artifact links.
- Turnkey `.github-private` AI governance template (`copilot/managed-settings.json`, enterprise custom agents, CODEOWNERS, ruleset policy) and reusable GitHub Actions workflows.
- Cross-platform PowerShell 7+ operational wrappers, ARC on AKS Helm values & troubleshooting scripts, and Azure Monitor / Microsoft Sentinel KQL queries.
- Production-grade Microsoft Architecture Center style SVG, 2x PNG, and editable Excalidraw architecture diagrams, interactive GitHub Pages workshop portal with one-slide-at-a-time demo guide, and Executive Architecture Brief PDF.
