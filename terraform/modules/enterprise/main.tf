# Enterprise Governance Terraform Module
# Uses verified integrations/github v6.13.0 resources.
# Note: Enterprise AI Controls, Copilot Model Policies, Audit Log Streaming, and Code Security
# Configurations are not supported by integrations/github v6.13.0 and are managed by the API layer.

terraform {
  required_version = ">= 1.9.0"
  required_providers {
    github = {
      source  = "integrations/github"
      version = "~> 6.13.0"
    }
  }
}

variable "enterprise_slug" {
  description = "GitHub Enterprise slug"
  type        = string
}

variable "enterprise_id" {
  description = "GitHub Enterprise GraphQL node ID (used by runner groups and IP allow list)"
  type        = string
}

variable "enable_actions_permissions" {
  description = "Manage enterprise-level GitHub Actions permissions"
  type        = bool
  default     = true
}

variable "enabled_organizations" {
  description = "Policy for organizations enabled for Actions: all, none, or selected"
  type        = string
  default     = "selected"
  validation {
    condition     = contains(["all", "none", "selected"], var.enabled_organizations)
    error_message = "enabled_organizations must be one of: all, none, selected."
  }
}

variable "enabled_organization_ids" {
  description = "Organization database IDs enabled for Actions when enabled_organizations = selected"
  type        = list(number)
  default     = []
}

variable "allowed_actions" {
  description = "Policy for allowed Actions: all, local_only, or selected"
  type        = string
  default     = "selected"
  validation {
    condition     = contains(["all", "local_only", "selected"], var.allowed_actions)
    error_message = "allowed_actions must be one of: all, local_only, selected."
  }
}

variable "github_owned_allowed" {
  description = "Allow GitHub-owned actions"
  type        = bool
  default     = true
}

variable "verified_allowed" {
  description = "Allow Marketplace verified creator actions (false recommended for strict supply-chain governance)"
  type        = bool
  default     = false
}

variable "patterns_allowed" {
  description = "Explicit action allowlist patterns"
  type        = list(string)
  default = [
    "actions/checkout@*",
    "actions/setup-python@*",
    "actions/setup-node@*",
    "azure/login@*",
    "hashicorp/setup-terraform@*",
    "github/codeql-action/*@*"
  ]
}

variable "default_workflow_permissions" {
  description = "Default GITHUB_TOKEN permission across the enterprise (read recommended)"
  type        = string
  default     = "read"
  validation {
    condition     = contains(["read", "write"], var.default_workflow_permissions)
    error_message = "default_workflow_permissions must be read or write."
  }
}

variable "can_approve_pull_request_reviews" {
  description = "Allow GitHub Actions workflows to approve pull request reviews (false recommended)"
  type        = bool
  default     = false
}

variable "security_analysis" {
  description = "Enterprise-wide security analysis defaults for new repositories"
  type = object({
    advanced_security_enabled_for_new_repositories               = bool
    secret_scanning_enabled_for_new_repositories                 = bool
    secret_scanning_push_protection_enabled_for_new_repositories = bool
    secret_scanning_validity_checks_enabled                      = bool
    secret_scanning_push_protection_custom_link                  = string
  })
  default = {
    advanced_security_enabled_for_new_repositories               = false
    secret_scanning_enabled_for_new_repositories                 = true
    secret_scanning_push_protection_enabled_for_new_repositories = true
    secret_scanning_validity_checks_enabled                      = true
    secret_scanning_push_protection_custom_link                  = "https://internal.docs.example.com/security/secret-push-protection"
  }
}

variable "ip_allow_list_entries" {
  description = "Optional map of enterprise IP allow list CIDR entries"
  type = map(object({
    allow_list_value = string
    name             = string
    is_active        = bool
  }))
  default = {}
}

resource "github_enterprise_actions_permissions" "this" {
  count                 = var.enable_actions_permissions ? 1 : 0
  enterprise_slug       = var.enterprise_slug
  enabled_organizations = var.enabled_organizations
  allowed_actions       = var.allowed_actions

  dynamic "allowed_actions_config" {
    for_each = var.allowed_actions == "selected" ? [1] : []
    content {
      github_owned_allowed = var.github_owned_allowed
      verified_allowed     = var.verified_allowed
      patterns_allowed     = var.patterns_allowed
    }
  }

  dynamic "enabled_organizations_config" {
    for_each = var.enabled_organizations == "selected" && length(var.enabled_organization_ids) > 0 ? [1] : []
    content {
      organization_ids = var.enabled_organization_ids
    }
  }
}

resource "github_enterprise_actions_workflow_permissions" "this" {
  count                            = var.enable_actions_permissions ? 1 : 0
  enterprise_slug                  = var.enterprise_slug
  default_workflow_permissions     = var.default_workflow_permissions
  can_approve_pull_request_reviews = var.can_approve_pull_request_reviews
}

resource "github_enterprise_security_analysis_settings" "this" {
  enterprise_slug                                              = var.enterprise_slug
  advanced_security_enabled_for_new_repositories               = var.security_analysis.advanced_security_enabled_for_new_repositories
  secret_scanning_enabled_for_new_repositories                 = var.security_analysis.secret_scanning_enabled_for_new_repositories
  secret_scanning_push_protection_enabled_for_new_repositories = var.security_analysis.secret_scanning_push_protection_enabled_for_new_repositories
  secret_scanning_validity_checks_enabled                      = var.security_analysis.secret_scanning_validity_checks_enabled
  secret_scanning_push_protection_custom_link                  = var.security_analysis.secret_scanning_push_protection_custom_link
}

resource "github_enterprise_ip_allow_list_entry" "entries" {
  for_each        = var.ip_allow_list_entries
  enterprise_slug = var.enterprise_slug
  ip              = each.value.allow_list_value
  name            = each.value.name
  is_active       = each.value.is_active
}

output "enterprise_slug" {
  description = "Configured GitHub Enterprise slug"
  value       = var.enterprise_slug
}

output "security_analysis_id" {
  description = "Enterprise security analysis settings ID"
  value       = github_enterprise_security_analysis_settings.this.id
}

output "ip_allow_list_entry_ids" {
  description = "Managed IP allow list entry IDs"
  value       = { for k, v in github_enterprise_ip_allow_list_entry.entries : k => v.id }
}
