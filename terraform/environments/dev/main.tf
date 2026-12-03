# Development / Sandbox Governance Environment (Open / Evaluate Stance)
module "governance" {
  source = "../.."

  environment               = "dev"
  enterprise_slug           = "enterprise-platform-dev"
  enterprise_id             = "E_dev_placeholder"
  organization_slug         = "enterprise-sandbox"
  organization_display_name = "Enterprise Innovation Sandbox"
  billing_email             = "github-billing@example.com"
  governance_stance         = "open"
  enable_enterprise_module  = false
  enable_azure_arc_aks      = false

  repositories = {
    "ai-governance-sandbox" = {
      description           = "Tier 3 sandbox for evaluating Copilot custom agents and MCP controls"
      tier                  = "tier-3-sandbox"
      visibility            = "private"
      ai_agent_eligible     = "true"
      topics                = ["tier-3", "sandbox", "copilot"]
      enable_staging_env    = false
      enable_production_env = false
    }
  }
}
