locals {
  default_teams = {
    platform_governance = {
      name        = "Platform Governance"
      description = "GitHub Enterprise and organization governance engineers"
      privacy     = "closed"
      parent_key  = null
    }
    security_engineering = {
      name        = "Security Engineering"
      description = "Application security, GHAS, and AI guardrail reviewers"
      privacy     = "closed"
      parent_key  = null
    }
    identity_engineering = {
      name        = "Identity Engineering"
      description = "Microsoft Entra ID, OIDC federation, and IAM/RBAC owners"
      privacy     = "closed"
      parent_key  = null
    }
    platform_automation = {
      name        = "Platform Automation"
      description = "GitHub Actions, reusable workflows, and ARC on AKS owners"
      privacy     = "closed"
      parent_key  = null
    }
    app_engineering = {
      name        = "Application Engineering"
      description = "Product development squads"
      privacy     = "closed"
      parent_key  = null
    }
  }

  managed_settings_payload = jsonencode({
    permissions = {
      disableBypassPermissionsMode   = true
      disableAssistedPermissionsMode = var.governance_stance == "locked-down"
      defaultMode                    = "ask"
      deny = [
        "shell(rm -rf *)",
        "shell(curl * | bash)",
        "shell(az ad *)",
        "write(.github/workflows/*)",
        "write(.github/CODEOWNERS)"
      ]
      ask = [
        "shell(terraform apply*)",
        "shell(kubectl apply*)",
        "shell(gh api -X POST*)",
        "shell(gh api -X PATCH*)",
        "shell(gh api -X DELETE*)"
      ]
    }
    features = {
      computerUse = false
      browserUse  = false
    }
    forceRemoteSettingsRefresh = true
    allowedMcpServers = [
      {
        name = "github-enterprise-readonly"
        url  = "https://api.githubcopilot.com/mcp/"
      },
      {
        name = "microsoft-learn-docs"
        url  = "https://learn.microsoft.com/api/mcp"
      }
    ]
    deniedMcpServers = [
      {
        name = "unvetted-filesystem-shell-*"
      }
    ]
    sandbox = {
      enabled = true
    }
  })

  github_private_codeowners = <<-EOT
    *                             @${var.organization_slug}/platform-governance @${var.organization_slug}/security-engineering
    /copilot/managed-settings.json @${var.organization_slug}/security-engineering @${var.organization_slug}/platform-governance
    /agents/                       @${var.organization_slug}/platform-governance @${var.organization_slug}/security-engineering
    /.github/CODEOWNERS            @${var.organization_slug}/platform-governance @${var.organization_slug}/security-engineering
  EOT

  enriched_repositories = {
    for k, v in var.repositories : k => merge(v, {
      reviewer_team_ids = [
        module.teams.team_ids["platform_governance"],
        module.teams.team_ids["security_engineering"]
      ]
    })
  }
}

module "enterprise" {
  count           = var.enable_enterprise_module ? 1 : 0
  source          = "./modules/enterprise"
  enterprise_slug = var.enterprise_slug
  enterprise_id   = var.enterprise_id
}

module "organization" {
  source                                   = "./modules/organization"
  billing_email                            = var.billing_email
  display_name                             = var.organization_display_name
  default_repository_permission            = "none"
  members_can_create_repositories          = var.governance_stance == "open"
  members_can_create_public_repositories   = false
  members_can_create_internal_repositories = true
  web_commit_signoff_required              = var.governance_stance != "open"
}

module "teams" {
  source                     = "./modules/teams"
  teams                      = local.default_teams
  security_manager_team_keys = ["security_engineering"]
}

module "rulesets" {
  source                      = "./modules/rulesets"
  tier1_ruleset_enforcement   = var.governance_stance == "open" ? "evaluate" : "active"
  tier2_ruleset_enforcement   = var.governance_stance == "open" ? "evaluate" : "active"
  enable_codeql_required_rule = var.enable_codeql_required_rule
}

module "repositories" {
  source       = "./modules/repository"
  repositories = local.enriched_repositories
  depends_on   = [module.organization, module.teams]
}

module "actions_governance" {
  source               = "./modules/actions-governance"
  organization_slug    = var.organization_slug
  sha_pinning_required = var.governance_stance != "open"
  prod_runner_repository_ids = [
    for k, v in var.repositories : module.repositories.repository_ids[k]
    if v.tier == "tier-1-critical"
  ]
}

module "security" {
  source            = "./modules/security"
  organization_slug = var.organization_slug
  repository_names  = keys(var.repositories)
  depends_on        = [module.repositories]
}

module "copilot_governance" {
  source                = "./modules/copilot-governance"
  organization_slug     = var.organization_slug
  managed_settings_json = local.managed_settings_payload
  codeowners_content    = local.github_private_codeowners
  depends_on            = [module.teams]
}

module "azure_arc_aks" {
  count               = var.enable_azure_arc_aks ? 1 : 0
  source              = "./modules/azure-arc-aks"
  location            = var.azure_location
  environment         = var.environment
  github_organization = var.organization_slug
  tenant_id           = var.azure_tenant_id
}
