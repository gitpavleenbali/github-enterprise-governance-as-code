# Enterprise GitHub Governance & Agentic Development Reference Architecture

## Architectural Principles

This platform translates the **GitHub Well-Architected Framework** (Productivity, Collaboration, Application Security, Governance, Architecture) and **Microsoft Azure Well-Architected Framework** (Reliability, Security, Cost Optimization, Operational Excellence, Performance Efficiency) into declarative code.

### Core Governing Model

> **An agent may propose. Automation may validate. A human remains accountable. Production authority is explicit, narrow, short-lived, and independently auditable.**

### Three Independent Delivery Gates

1. **Gate 1 — Change Acceptance (Pull Request & Rulesets):** Proves intent, domain ownership via `CODEOWNERS`, automated CI/security checks, conversation resolution, and signed commits on Tier 1 branches.
2. **Gate 2 — Artifact Creation (Trusted CI on Ephemeral ARC Runners):** Builds from the protected `main` ref on ephemeral Kubernetes-mode pods in private AKS and records an immutable container image digest and build provenance attestation.
3. **Gate 3 — Production Authorization (Environment Gate & Azure OIDC):** Independent reviewer approval (with `prevent_self_review = true`) triggers a claim-bound, short-lived Microsoft Entra ID OIDC token scoped exclusively to the production environment.

## Six Governance Layers

| Layer | Scope | Primary Engine | Key Controls |
|---|---|---|---|
| **Layer 1: Discovery** | Enterprise & Org | Python API (`governance discover`) | Read-only inventory (JSON/CSV), gap report, breaking-change risk flags, manual-action checklist |
| **Layer 2: Identity & Access** | Enterprise & IdP | Microsoft Entra ID (EMU/SCIM) + Terraform | SAML/SCIM, Team Sync, base permission `none`, GitHub Apps over PATs, custom roles |
| **Layer 3: Organization Governance** | Organization | Terraform (`integrations/github ~> 6.13.0`) | Org settings, custom properties (`repository_tier`), teams, security managers |
| **Layer 4: Repository & Rulesets** | Tier 1–4 Repos | Terraform (`modules/repository`, `modules/rulesets`) | Tiered branch/tag protection, CODEOWNERS, PR gates, protected environments |
| **Layer 5: GHAS Security** | Enterprise & Org | Code Security Configurations REST API + Terraform | Secret scanning, push protection, custom patterns, CodeQL, Dependabot reachability |
| **Layer 6: Actions, ARC on AKS & AI Controls** | Enterprise, Org, Azure | Terraform (`azurerm` + `github`) + AI Controls REST API + `.github-private` | SHA pinning, read-only `GITHUB_TOKEN`, OIDC, ephemeral ARC runners, Copilot models/agents/MCP, Event Hubs -> Sentinel |

## Architectural Diagrams

All production-grade diagrams (built from a single deterministic topology model using official Microsoft Azure Public Service Icons v25) are available in SVG, 2x PNG, and editable Excalidraw formats under `docs/diagrams/`:

- `docs/diagrams/enterprise-governance-control-plane.{svg,png,excalidraw}`
- `docs/diagrams/arc-aks-runner-architecture.{svg,png,excalidraw}`
- `docs/diagrams/copilot-ai-governance-dataflow.{svg,png,excalidraw}`
- `docs/diagrams/observability-reporting-cost-plane.{svg,png,excalidraw}`

## Architectural Decisions (ADRs)

1. **Terraform-first, API-second:** Never fabricate Terraform resources for unsupported GitHub AI Controls or Code Security Configuration endpoints; reconcile them via an idempotent GET-before-PATCH REST client.
2. **Single Primary Organization Recommended:** Prefer one primary organization using custom properties (`repository_tier`) and Entra-synced teams unless regulatory or legal isolation demands separate organizations.
3. **Preview API Isolation:** Public preview endpoints (`/copilot/feature-policies`, `/orgs/{org}/copilot/coding-agent/permissions`, `/orgs/{org}/copilot/billing/seats`) are isolated behind explicit feature flags in `config/copilot.yaml`.
4. **Proportional Repository Tiering:** Tier 1 production repos enforce dual approvals, signed commits, CodeQL, and OIDC environment gates without stifling Tier 3 innovation sandboxes.
