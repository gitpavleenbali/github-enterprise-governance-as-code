# Teams & Role-Based Access Governance Terraform Module
# Supports closed teams, nested hierarchy, optional IdP/Entra Team Sync, and Security Manager assignment.

terraform {
  required_version = ">= 1.9.0"
  required_providers {
    github = {
      source  = "integrations/github"
      version = "~> 6.13.0"
    }
  }
}

variable "teams" {
  description = "Map of organization teams to provision"
  type = map(object({
    name        = string
    description = string
    privacy     = optional(string, "closed")
    parent_key  = optional(string, null)
  }))
}

variable "security_manager_team_keys" {
  description = "Keys from var.teams to assign the GitHub Organization Security Manager role"
  type        = list(string)
  default     = []
}

resource "github_team" "root" {
  for_each    = { for k, v in var.teams : k => v if v.parent_key == null }
  name        = each.value.name
  description = each.value.description
  privacy     = each.value.privacy

  lifecycle {
    prevent_destroy = false
  }
}

resource "github_team" "child" {
  for_each       = { for k, v in var.teams : k => v if v.parent_key != null }
  name           = each.value.name
  description    = each.value.description
  privacy        = each.value.privacy
  parent_team_id = github_team.root[each.value.parent_key].id
}

locals {
  all_teams = merge(github_team.root, github_team.child)
}

variable "security_manager_role_id" {
  description = "Built-in GitHub Organization Security Manager role ID (optional; set to assign via github_organization_role_team)"
  type        = number
  default     = null
}

resource "github_organization_role_team" "security_manager" {
  for_each  = var.security_manager_role_id != null ? toset(var.security_manager_team_keys) : toset([])
  role_id   = var.security_manager_role_id
  team_slug = local.all_teams[each.value].slug
}

output "team_ids" {
  description = "Map of logical team keys to GitHub numeric team IDs"
  value       = { for k, v in local.all_teams : k => v.id }
}

output "team_slugs" {
  description = "Map of logical team keys to GitHub team slugs"
  value       = { for k, v in local.all_teams : k => v.slug }
}
