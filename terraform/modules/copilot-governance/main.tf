# Copilot & AI Governance Terraform Module
# Provisions the central `.github-private` enterprise AI governance repository, seeds
# `copilot/managed-settings.json`, `CODEOWNERS`, and enterprise custom agents, and locks
# `.github-private` with a dedicated repository ruleset.
#
# Note: Enterprise AI Controls (model-policies, feature-policies, coding_agent, custom-agents/source)
# are NOT natively exposed by integrations/github v6.13.0 and are reconciled idempotently by
# `governance copilot apply` (src/gh_governance/copilot/).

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
  description = "Source organization hosting the enterprise .github-private repository"
  type        = string
}

variable "repository_visibility" {
  description = "Visibility of .github-private: internal (all enterprise members can read/PR) or private"
  type        = string
  default     = "internal"
  validation {
    condition     = contains(["internal", "private"], var.repository_visibility)
    error_message = "repository_visibility must be internal or private."
  }
}

variable "managed_settings_json" {
  description = "JSON content for copilot/managed-settings.json"
  type        = string
}

variable "codeowners_content" {
  description = "CODEOWNERS content protecting .github-private governance files"
  type        = string
}

variable "custom_agent_files" {
  description = "Map of agent file paths (e.g. agents/security-reviewer.md) to markdown content"
  type        = map(string)
  default     = {}
}

resource "github_repository" "github_private" {
  name                        = ".github-private"
  description                 = "Central enterprise AI governance source: Copilot managed-settings.json and custom agents"
  visibility                  = var.repository_visibility
  auto_init                   = true
  has_issues                  = true
  has_wiki                    = false
  has_projects                = false
  allow_merge_commit          = false
  allow_squash_merge          = true
  allow_rebase_merge          = false
  delete_branch_on_merge      = true
  web_commit_signoff_required = true

  lifecycle {
    prevent_destroy = true
  }
}

resource "github_repository_vulnerability_alerts" "github_private" {
  repository = github_repository.github_private.name
}

resource "github_repository_file" "managed_settings" {
  repository          = github_repository.github_private.name
  branch              = "main"
  file                = "copilot/managed-settings.json"
  content             = var.managed_settings_json
  commit_message      = "chore(ai-governance): reconcile enterprise copilot/managed-settings.json"
  overwrite_on_create = true
}

resource "github_repository_file" "codeowners" {
  repository          = github_repository.github_private.name
  branch              = "main"
  file                = ".github/CODEOWNERS"
  content             = var.codeowners_content
  commit_message      = "chore(ai-governance): reconcile .github-private CODEOWNERS"
  overwrite_on_create = true
}

resource "github_repository_file" "custom_agents" {
  for_each            = var.custom_agent_files
  repository          = github_repository.github_private.name
  branch              = "main"
  file                = each.key
  content             = each.value
  commit_message      = "chore(ai-governance): reconcile enterprise custom agent ${each.key}"
  overwrite_on_create = true
}

resource "github_repository_ruleset" "protect_ai_governance" {
  name        = "protect-enterprise-ai-governance"
  repository  = github_repository.github_private.name
  target      = "branch"
  enforcement = "active"

  conditions {
    ref_name {
      include = ["~DEFAULT_BRANCH"]
      exclude = []
    }
  }

  rules {
    deletion                = true
    non_fast_forward        = true
    required_linear_history = true
    required_signatures     = true

    pull_request {
      required_approving_review_count   = 2
      dismiss_stale_reviews_on_push     = true
      require_code_owner_review         = true
      require_last_push_approval        = true
      required_review_thread_resolution = true
    }
  }
}

output "github_private_repo_full_name" {
  value = github_repository.github_private.full_name
}

output "api_copilot_handoff" {
  description = "Inputs for PUT /enterprises/{enterprise}/copilot/custom-agents/source"
  value = {
    source_organization = var.organization_slug
    source_repository   = github_repository.github_private.name
    managed_settings    = "copilot/managed-settings.json"
    agent_files         = keys(var.custom_agent_files)
  }
}
