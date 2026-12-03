# Brownfield Adoption Example: Terraform 1.5+ Native Import Blocks
# Safely bring existing GitHub Enterprise & Organization resources under IaC without recreating them.
#
# Usage:
#   1. Run `governance discover --org <your-org> --output out/discovery.json`
#   2. Populate IDs below from the discovery inventory
#   3. Run `terraform plan -generate-config-out=generated_import.tf`
#   4. Review plan carefully: zero destroy/replace actions before `terraform apply`

import {
  to = module.organization.github_organization_settings.this
  id = "12345678" # Numeric GitHub Organization ID from discovery
}

import {
  to = module.actions_governance.github_actions_organization_workflow_permissions.this
  id = "enterprise-core" # Organization slug
}

import {
  to = module.repositories.github_repository.this["platform-payments-service"]
  id = "platform-payments-service"
}

import {
  to = module.rulesets.github_organization_ruleset.tier1_main_protection
  id = "987654" # Existing Ruleset ID from GET /orgs/{org}/rulesets
}
