# Organization Governance Terraform Module
# Configures least-privilege org settings, repository custom properties for tiering, and custom roles.

terraform {
  required_version = ">= 1.9.0"
  required_providers {
    github = {
      source  = "integrations/github"
      version = "~> 6.13.0"
    }
  }
}

variable "billing_email" {
  description = "Organization billing email address"
  type        = string
}

variable "display_name" {
  description = "Organization display name"
  type        = string
}

variable "description" {
  description = "Organization description"
  type        = string
  default     = "Managed by GitHub Enterprise Governance-as-Code"
}

variable "default_repository_permission" {
  description = "Base permission for all organization members (none recommended for Zero Trust)"
  type        = string
  default     = "none"
  validation {
    condition     = contains(["none", "read", "write", "admin"], var.default_repository_permission)
    error_message = "default_repository_permission must be one of: none, read, write, admin."
  }
}

variable "members_can_create_repositories" {
  type    = bool
  default = false
}

variable "members_can_create_public_repositories" {
  type    = bool
  default = false
}

variable "members_can_create_private_repositories" {
  type    = bool
  default = false
}

variable "members_can_create_internal_repositories" {
  type    = bool
  default = true
}

variable "members_can_fork_private_repositories" {
  type    = bool
  default = false
}

variable "members_can_create_public_pages" {
  type    = bool
  default = false
}

variable "members_can_create_private_pages" {
  type    = bool
  default = true
}

variable "web_commit_signoff_required" {
  type    = bool
  default = true
}

variable "advanced_security_for_new_repos" {
  type    = bool
  default = false
}

variable "secret_scanning_for_new_repos" {
  type    = bool
  default = true
}

variable "push_protection_for_new_repos" {
  type    = bool
  default = true
}

variable "custom_properties" {
  description = "Organization custom properties used for repository tier targeting in rulesets"
  type = map(object({
    value_type     = string
    required       = bool
    default_value  = string
    description    = string
    allowed_values = optional(list(string), [])
  }))
  default = {
    repository_tier = {
      value_type     = "single_select"
      required       = true
      default_value  = "tier-2-standard"
      description    = "Governance classification tier (Tier 1 Critical to Tier 4 Archived)"
      allowed_values = ["tier-1-critical", "tier-2-standard", "tier-3-sandbox", "tier-4-archived"]
    }
    data_classification = {
      value_type     = "single_select"
      required       = true
      default_value  = "internal"
      description    = "Information security classification"
      allowed_values = ["public", "internal", "confidential", "restricted"]
    }
    ai_agent_eligible = {
      value_type     = "single_select"
      required       = true
      default_value  = "false"
      description    = "Controls whether Copilot Cloud Agent may operate on the repository"
      allowed_values = ["true", "false"]
    }
  }
}

resource "github_organization_settings" "this" {
  billing_email                                                = var.billing_email
  name                                                         = var.display_name
  description                                                  = var.description
  default_repository_permission                                = var.default_repository_permission
  members_can_create_repositories                              = var.members_can_create_repositories
  members_can_create_public_repositories                       = var.members_can_create_public_repositories
  members_can_create_private_repositories                      = var.members_can_create_private_repositories
  members_can_create_internal_repositories                     = var.members_can_create_internal_repositories
  members_can_fork_private_repositories                        = var.members_can_fork_private_repositories
  members_can_create_pages                                     = var.members_can_create_public_pages || var.members_can_create_private_pages
  members_can_create_public_pages                              = var.members_can_create_public_pages
  members_can_create_private_pages                             = var.members_can_create_private_pages
  web_commit_signoff_required                                  = var.web_commit_signoff_required
  has_organization_projects                                    = true
  has_repository_projects                                      = true
  advanced_security_enabled_for_new_repositories               = var.advanced_security_for_new_repos
  dependency_graph_enabled_for_new_repositories                = true
  dependabot_alerts_enabled_for_new_repositories               = true
  dependabot_security_updates_enabled_for_new_repositories     = true
  secret_scanning_enabled_for_new_repositories                 = var.secret_scanning_for_new_repos
  secret_scanning_push_protection_enabled_for_new_repositories = var.push_protection_for_new_repos

  lifecycle {
    prevent_destroy = true
  }
}

resource "github_organization_custom_properties" "this" {
  for_each       = var.custom_properties
  property_name  = each.key
  value_type     = each.value.value_type
  required       = each.value.required
  default_value  = each.value.default_value
  description    = each.value.description
  allowed_values = length(each.value.allowed_values) > 0 ? each.value.allowed_values : null
}

output "organization_settings_id" {
  value = github_organization_settings.this.id
}

output "custom_property_names" {
  value = keys(github_organization_custom_properties.this)
}
