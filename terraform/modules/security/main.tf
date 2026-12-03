# Security Governance Terraform Module
# Handles Terraform-supported repository vulnerability alerts and Dependabot security updates.
# Centralized Enterprise & Organization Code Security Configurations (Secret Scanning, Push Protection,
# CodeQL default setup, Dependabot reachability) are converged by src/gh_governance/security/configurations.py
# via the GitHub Code Security Configurations REST API (/code-security/configurations).

terraform {
  required_version = ">= 1.9.0"
  required_providers {
    github = {
      source  = "integrations/github"
      version = "~> 6.13.0"
    }
  }
}

variable "organization_slug" {
  type = string
}

variable "repository_names" {
  description = "List of existing repository names to enable vulnerability alerts on"
  type        = list(string)
  default     = []
}

variable "enable_dependabot_security_updates" {
  type    = bool
  default = true
}

resource "github_repository_vulnerability_alerts" "this" {
  for_each   = toset(var.repository_names)
  repository = each.value
}

resource "github_repository_dependabot_security_updates" "this" {
  for_each   = var.enable_dependabot_security_updates ? toset(var.repository_names) : toset([])
  repository = each.value
  enabled    = true
}

output "api_security_handoff" {
  description = "Metadata passed to the GitHub REST API layer for Code Security Configuration attachment"
  value = {
    organization_slug = var.organization_slug
    managed_repos     = var.repository_names
    api_endpoint      = "/orgs/${var.organization_slug}/code-security/configurations"
  }
}
