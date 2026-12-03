# Test / Pilot Governance Environment (Guarded Stance)
module "governance" {
  source = "../.."

  environment               = "test"
  enterprise_slug           = "enterprise-platform-test"
  enterprise_id             = "E_test_placeholder"
  organization_slug         = "enterprise-pilot"
  organization_display_name = "Enterprise Governance Pilot"
  billing_email             = "github-billing@example.com"
  governance_stance         = "guarded"
  enable_enterprise_module  = false
  enable_azure_arc_aks      = true
  azure_location            = "westeurope"

  repositories = {
    "pilot-payments-service" = {
      description           = "Pilot Tier 1 workload validating rulesets, CODEOWNERS, and OIDC gates"
      tier                  = "tier-1-critical"
      visibility            = "internal"
      ai_agent_eligible     = "true"
      topics                = ["tier-1", "pilot", "oidc"]
      enable_staging_env    = true
      enable_production_env = true
    }
  }
}
