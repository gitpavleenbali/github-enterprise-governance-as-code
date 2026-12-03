# GitHub Well-Architected & Microsoft Zero Trust Architecture Master Checklist

This checklist consolidates the **GitHub Well-Architected Framework** ([learn.github.com/well-architected](https://learn.github.com/well-architected/architecture/checklist)), the **Microsoft Enterprise GitHub Governance & Agentic Development Reference Architecture**, and the **GitOps Policy Service** into one auditable reference. Every control below is evaluated by `.\Start-GitHubInitialAssessment.ps1`.

---

## 1. Architecture Pillar Checklist (Scalability, Resiliency, Efficiency)

| Control Area | Requirement | Repo Artifact / Verification |
|---|---|---|
| **Repository Structure & Naming** | Standardize naming conventions, descriptions, and default branch (`main`); segment repositories to avoid unnecessary monoliths. | `config/repositories.yaml`, `REPO-02` |
| **Custom Properties at Scale** | Define `repository_tier`, `data_classification`, `cost_center`, and `ai_agent_eligible` across >=90% of active repositories. | `terraform/modules/organization/main.tf`, `ORG-WAF-03` |
| **Ephemeral Compute (ARC on AKS)** | Recreate build/deploy runners on demand via Kubernetes `containerMode` (`minRunners: 0` CI, `minRunners: 1` Prod); never use Spot VMs for ARC. | `bicep/azure-arc-aks/main.bicep`, `terraform/modules/azure-arc-aks/`, `ARC-WAF-01` |
| **High Availability & Drift Elimination** | Eliminate configuration drift via scheduled Desired-vs-Actual scans (`governance drift`); maintain multi-AZ AKS node pools and tested rollback artifacts. | `.github/workflows/drift-detection.yml`, `src/gh_governance/governance/drift.py` |
| **Performance & Tool Caching** | Cache Actions Archive and platform toolchains in a private Azure Container Registry (`acrgharcprodweu`) within <=30 days of latest runner release. | `scripts/arc-aks/values-runner-scale-set.yaml`, `docs/arc-aks-runners.md` |

---

## 2. Governance Pillar Checklist (Auditability, Accountability, Adaptability, Control)

| Control Area | Requirement | Repo Artifact / Verification |
|---|---|---|
| **Identity & Access Context (EMU)** | Centralize identity with Microsoft Entra ID SAML/SCIM (EMU), hardware MFA/passkeys, <=5 Enterprise Owners, and Org base permission = `none`. | `config/identity.yaml`, `.github/acl/access.yml`, `ENT-WAF-03`, `ORG-WAF-01` |
| **Just-in-Time (JIT) & Proof of Presence (PoP)** | Eliminate standing repository admin roles (`jit.yml`, <=60m elevation) and require interactive MFA Proof of Presence (`pop.yml`) on Tier 1 merges. | `.github/policies/jit.yml`, `.github/policies/pop.yml` |
| **Layered Branch, Tag & Push Rulesets** | Protect `main` and `release/*`, enforce immutable `v*` tags, and block `.pem`/`.key`/`.tfstate` pushes across the entire fork network (`push-rulesets.yaml`). | `config/rulesets.yaml`, `config/push-rulesets.yaml`, `.github/policies/branch-protection.yml` |
| **Self-Protecting CODEOWNERS** | Route `.github/workflows/**`, `.github/CODEOWNERS`, IAM, and prod config to specialist Platform & Security teams. | `.github/CODEOWNERS`, `templates/repository/.github/CODEOWNERS`, `REPO-WAF-16` |
| **Inventory, Mandatory Files & Legal/CLA** | Enforce `README.md`, `SECURITY.md`, `CODEOWNERS`, and `.github/compliance/inventory.yml` across repositories. | `.github/compliance/inventory.yml`, `templates/github-private/policies/mandatory-files.yml` |
| **Audit Streaming & Agentic Traceability** | Stream Enterprise Audit Logs (`actor_is_agent`, `agent_session_id`) to Azure Event Hubs -> Sentinel (365d) and Microsoft Agent 365 / Purview DSPM for AI. | `scripts/arc-aks/azure-monitor-kql-queries.kql`, `OBS-WAF-01`, `OBS-WAF-02` |

---

## 3. Application Security Pillar Checklist (Security, Compliance, Proactivity)

| Control Area | Requirement | Repo Artifact / Verification |
|---|---|---|
| **Enforced Security Configurations** | Enable Secret Scanning, Push Protection, Validity Checks, Non-Provider/AI Secrets, Dependabot Reachability, and CodeQL (`enterprise_enforced`). | `config/security.yaml`, `templates/github-private/policies/advancedsecurity.yml`, `ENT-WAF-06` |
| **Actions Supply-Chain Boundary** | Default `GITHUB_TOKEN` to `read`, block workflow PR approvals, enforce 40-char commit SHA pinning / Workflow Lockfiles, and block unsafe `pull_request_target`. | `config/actions.yaml`, `templates/github-private/policies/actions.yml`, `REPO-WAF-13`, `REPO-WAF-14` |
| **Zero Long-Lived Cloud Secrets (OIDC)** | Replace static Azure SP secrets with claim-bound GitHub OIDC -> Entra Managed Identity (`repo:<org>/<repo>:environment:production`) after Gate 3 approval. | `templates/workflows/reusable-azure-oidc-deploy.yml`, `bicep/azure-arc-aks/main.bicep` |
| **Bounded AI Agents & Skill Supply Chain** | Enforce `.github-private/copilot/managed-settings.json` (`disableBypassPermissionsMode: true`), 5 Cloud Agent PR gates, 5-job `gh-aw` separation, and `apm-policy.yaml`. | `templates/github-private/copilot/managed-settings.json`, `templates/github-private/policies/apm-policy.yaml` |
