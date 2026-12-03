# Deployment Guide (Greenfield & Brownfield)

## Prerequisites

- **Terraform** `>= 1.9.0` (validated on `v1.17.1` with `integrations/github ~> 6.13.0` and `hashicorp/azurerm ~> 4.0`).
- **Python** `>= 3.11` (or **PowerShell 7+** via `scripts/Invoke-Governance.ps1`).
- **Authentication:** A least-privilege GitHub App (organization & repository scope) and an Enterprise Custom Role (`read_enterprise_ai_controls` / `write_enterprise_ai_controls`) for AI Controls APIs.

## Greenfield Deployment Sequence

1. **Validate local policies:**
   ```bash
   governance validate
   terraform fmt -check -recursive terraform/
   ```
2. **Initialize Terraform remote state** (Azure Storage with Entra RBAC locking — never commit `.tfstate`):
   ```bash
   cd terraform/environments/prod
   terraform init -backend-config="resource_group_name=rg-tfstate" -backend-config="storage_account_name=stghtfstate" -backend-config="container_name=tfstate" -backend-config="key=gh-governance-prod.tfstate"
   terraform plan -out=tfplan
   ```
3. **Apply Terraform foundation** after Governance & Security CODEOWNER approval.
4. **Preview & apply API-managed layers** (Code Security Configurations, Copilot AI Controls, Model Policies, Cloud Agent, Custom Agents Source):
   ```bash
   governance security plan
   governance copilot plan --environment prod
   # After change approval:
   governance copilot apply --environment prod --confirm-prod
   ```
5. **Verify convergence & generate baseline dashboard:**
   ```bash
   governance compliance scan --out-dir out/compliance
   ```

## Brownfield Adoption (Existing Enterprise / Organizations)

1. Run **read-only discovery** first — zero mutations:
   ```bash
   governance discover --out-dir out/discovery
   governance assess --inventory out/discovery/discovery-inventory.json
   ```
2. Review the `breaking_change_risks` and `manual_actions` sections before touching production.
3. Populate Terraform 1.5+ declarative `import {}` blocks in `terraform/examples/brownfield-import/imports.tf` and confirm zero destructive actions in `terraform plan`.
4. Roll out organization rulesets in **`evaluate`** mode first, monitor audit logs for 7–14 days, then transition to **`active`**.
