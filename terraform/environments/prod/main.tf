# Production Enterprise Governance Environment (Guarded / Locked-Down Stance)
module "governance" {
  source = "../.."

  environment                 = "prod"
  enterprise_slug             = "enterprise-platform"
  enterprise_id               = "E_prod_placeholder"
  organization_slug           = "enterprise-core"
  organization_display_name   = "Enterprise Core Platform"
  billing_email               = "github-billing@example.com"
  governance_stance           = "guarded"
  enable_enterprise_module    = true
  enable_codeql_required_rule = true
  enable_azure_arc_aks        = true
  azure_location              = "westeurope"

  repositories = {
    "platform-payments-service" = {
      description           = "Tier 1 reference workload with OIDC production gate and CODEOWNERS"
      tier                  = "tier-1-critical"
      visibility            = "internal"
      cost_center           = "cc-payments"
      data_classification   = "confidential"
      ai_agent_eligible     = "true"
      topics                = ["tier-1", "oidc", "governance-managed"]
      enable_staging_env    = true
      enable_production_env = true
    }
    "platform-shared-libraries" = {
      description           = "Tier 2 standard internal packages"
      tier                  = "tier-2-standard"
      visibility            = "internal"
      cost_center           = "cc-platform-core"
      data_classification   = "internal"
      ai_agent_eligible     = "true"
      topics                = ["tier-2", "shared-libs"]
      enable_staging_env    = false
      enable_production_env = true
    }
  }
}
