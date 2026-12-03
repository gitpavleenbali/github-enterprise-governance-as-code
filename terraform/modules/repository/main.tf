# Tiered Repository Governance Terraform Module
# Supports Tier 1 (Critical), Tier 2 (Standard), Tier 3 (Sandbox), and Tier 4 (Archived).

terraform {
  required_version = ">= 1.9.0"
  required_providers {
    github = {
      source  = "integrations/github"
      version = "~> 6.13.0"
    }
  }
}

variable "repositories" {
  description = "Map of managed repositories with tier classification and environment gates"
  type = map(object({
    description           = string
    tier                  = string
    visibility            = optional(string, "internal")
    cost_center           = optional(string, "cc-platform-core")
    data_classification   = optional(string, "internal")
    ai_agent_eligible     = optional(string, "false")
    topics                = optional(list(string), [])
    archived              = optional(bool, false)
    enable_staging_env    = optional(bool, false)
    enable_production_env = optional(bool, false)
    reviewer_team_ids     = optional(list(number), [])
    codeowners_content    = optional(string, null)
  }))
}

locals {
  tier_defaults = {
    "tier-1-critical" = {
      allow_merge_commit          = false
      allow_squash_merge          = true
      allow_rebase_merge          = false
      allow_auto_merge            = false
      delete_branch_on_merge      = true
      web_commit_signoff_required = true
      vulnerability_alerts        = true
      dependabot_security_updates = true
      prod_wait_timer             = 5
    }
    "tier-2-standard" = {
      allow_merge_commit          = false
      allow_squash_merge          = true
      allow_rebase_merge          = false
      allow_auto_merge            = true
      delete_branch_on_merge      = true
      web_commit_signoff_required = false
      vulnerability_alerts        = true
      dependabot_security_updates = true
      prod_wait_timer             = 0
    }
    "tier-3-sandbox" = {
      allow_merge_commit          = true
      allow_squash_merge          = true
      allow_rebase_merge          = true
      allow_auto_merge            = true
      delete_branch_on_merge      = true
      web_commit_signoff_required = false
      vulnerability_alerts        = true
      dependabot_security_updates = false
      prod_wait_timer             = 0
    }
    "tier-4-archived" = {
      allow_merge_commit          = false
      allow_squash_merge          = true
      allow_rebase_merge          = false
      allow_auto_merge            = false
      delete_branch_on_merge      = true
      web_commit_signoff_required = false
      vulnerability_alerts        = false
      dependabot_security_updates = false
      prod_wait_timer             = 0
    }
  }
}

resource "github_repository" "this" {
  for_each                    = var.repositories
  name                        = each.key
  description                 = each.value.description
  visibility                  = each.value.visibility
  archived                    = each.value.archived || each.value.tier == "tier-4-archived"
  auto_init                   = true
  has_issues                  = true
  has_projects                = false
  has_wiki                    = false
  allow_merge_commit          = local.tier_defaults[each.value.tier].allow_merge_commit
  allow_squash_merge          = local.tier_defaults[each.value.tier].allow_squash_merge
  allow_rebase_merge          = local.tier_defaults[each.value.tier].allow_rebase_merge
  allow_auto_merge            = local.tier_defaults[each.value.tier].allow_auto_merge
  delete_branch_on_merge      = local.tier_defaults[each.value.tier].delete_branch_on_merge
  web_commit_signoff_required = local.tier_defaults[each.value.tier].web_commit_signoff_required
  topics                      = each.value.topics

  lifecycle {
    prevent_destroy = false
  }
}

resource "github_repository_vulnerability_alerts" "this" {
  for_each   = { for k, v in var.repositories : k => v if !v.archived && local.tier_defaults[v.tier].vulnerability_alerts }
  repository = github_repository.this[each.key].name
}

resource "github_branch_default" "this" {
  for_each   = { for k, v in var.repositories : k => v if !v.archived && v.tier != "tier-4-archived" }
  repository = github_repository.this[each.key].name
  branch     = "main"
}

resource "github_repository_custom_property" "tier" {
  for_each       = var.repositories
  repository     = github_repository.this[each.key].name
  property_name  = "repository_tier"
  property_type  = "single_select"
  property_value = [each.value.tier]
}

resource "github_repository_custom_property" "ai_agent_eligible" {
  for_each       = var.repositories
  repository     = github_repository.this[each.key].name
  property_name  = "ai_agent_eligible"
  property_type  = "single_select"
  property_value = [each.value.ai_agent_eligible]
}

resource "github_repository_dependabot_security_updates" "this" {
  for_each   = { for k, v in var.repositories : k => v if !v.archived && local.tier_defaults[v.tier].dependabot_security_updates }
  repository = github_repository.this[each.key].name
  enabled    = true
}

resource "github_repository_environment" "staging" {
  for_each            = { for k, v in var.repositories : k => v if v.enable_staging_env && !v.archived }
  repository          = github_repository.this[each.key].name
  environment         = "staging"
  prevent_self_review = true
  can_admins_bypass   = false

  dynamic "reviewers" {
    for_each = length(each.value.reviewer_team_ids) > 0 ? [1] : []
    content {
      teams = each.value.reviewer_team_ids
    }
  }

  deployment_branch_policy {
    protected_branches     = true
    custom_branch_policies = false
  }
}

resource "github_repository_environment" "production" {
  for_each            = { for k, v in var.repositories : k => v if v.enable_production_env && !v.archived }
  repository          = github_repository.this[each.key].name
  environment         = "production"
  prevent_self_review = true
  can_admins_bypass   = false
  wait_timer          = local.tier_defaults[each.value.tier].prod_wait_timer

  dynamic "reviewers" {
    for_each = length(each.value.reviewer_team_ids) > 0 ? [1] : []
    content {
      teams = each.value.reviewer_team_ids
    }
  }

  deployment_branch_policy {
    protected_branches     = true
    custom_branch_policies = false
  }
}

output "repository_ids" {
  description = "Map of repository names to numeric repo_ids"
  value       = { for k, v in github_repository.this : k => v.repo_id }
}

output "repository_full_names" {
  value = { for k, v in github_repository.this : k => v.full_name }
}
