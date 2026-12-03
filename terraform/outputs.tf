output "organization_custom_properties" {
  description = "Custom properties registered for tiered repository rulesets"
  value       = module.organization.custom_property_names
}

output "team_ids" {
  description = "Provisioned governance team IDs"
  value       = module.teams.team_ids
}

output "ruleset_ids" {
  description = "Organization ruleset IDs"
  value       = module.rulesets.ruleset_ids
}

output "repository_ids" {
  description = "Managed repository numeric IDs"
  value       = module.repositories.repository_ids
}

output "actions_runner_groups" {
  description = "ARC runner group IDs"
  value = {
    ci   = module.actions_governance.ci_runner_group_id
    prod = module.actions_governance.prod_runner_group_id
  }
}

output "api_automation_handoff" {
  description = "Outputs consumed by the Python/PowerShell API automation layer for non-Terraform capabilities"
  value = {
    security = module.security.api_security_handoff
    copilot  = module.copilot_governance.api_copilot_handoff
  }
}

output "azure_arc_aks" {
  description = "Azure ARC on AKS and observability outputs when Azure landing zone is enabled"
  value = length(module.azure_arc_aks) > 0 ? {
    aks_cluster_name          = module.azure_arc_aks[0].aks_cluster_name
    log_analytics_workspace   = module.azure_arc_aks[0].log_analytics_workspace_id
    audit_eventhub_name       = module.azure_arc_aks[0].audit_eventhub_name
    oidc_staging_client_id    = module.azure_arc_aks[0].oidc_staging_client_id
    oidc_production_client_id = module.azure_arc_aks[0].oidc_production_client_id
  } : null
}
