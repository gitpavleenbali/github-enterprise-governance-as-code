# Organization & Repository Rulesets Terraform Module
# Enforces branch protection, PR reviews, CODEOWNERS, signed commits, CodeQL gates, and tag immutability.

terraform {
  required_version = ">= 1.9.0"
  required_providers {
    github = {
      source  = "integrations/github"
      version = "~> 6.13.0"
    }
  }
}

variable "tier1_ruleset_enforcement" {
  description = "Enforcement mode for Tier 1 ruleset: active, evaluate, or disabled"
  type        = string
  default     = "active"
  validation {
    condition     = contains(["active", "evaluate", "disabled"], var.tier1_ruleset_enforcement)
    error_message = "tier1_ruleset_enforcement must be active, evaluate, or disabled."
  }
}

variable "tier2_ruleset_enforcement" {
  type    = string
  default = "active"
}

variable "tier1_required_status_checks" {
  description = "Required status check contexts for Tier 1 repositories"
  type        = list(string)
  default     = ["ci / validate-and-test", "security / dependency-review"]
}

variable "tier2_required_status_checks" {
  description = "Required status check contexts for Tier 2 repositories"
  type        = list(string)
  default     = ["ci / validate-and-test"]
}

variable "enable_codeql_required_rule" {
  description = "Require CodeQL code scanning pass in Tier 1 ruleset (requires GHAS Code Security license)"
  type        = bool
  default     = false
}

variable "break_glass_app_id" {
  description = "Optional GitHub App integration ID permitted as monitored break-glass bypass actor"
  type        = number
  default     = null
}

resource "github_organization_ruleset" "tier1_main_protection" {
  name        = "org-baseline-tier1-main-protection"
  target      = "branch"
  enforcement = var.tier1_ruleset_enforcement

  conditions {
    ref_name {
      include = ["~DEFAULT_BRANCH", "refs/heads/release/*"]
      exclude = []
    }
    repository_name {
      include = ["~ALL"]
      exclude = ["*-sandbox", "*-poc"]
    }
  }

  dynamic "bypass_actors" {
    for_each = var.break_glass_app_id != null ? [var.break_glass_app_id] : []
    content {
      actor_id    = bypass_actors.value
      actor_type  = "Integration"
      bypass_mode = "pull_request"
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

    required_status_checks {
      strict_required_status_checks_policy = true
      dynamic "required_check" {
        for_each = toset(var.tier1_required_status_checks)
        content {
          context = required_check.value
        }
      }
    }

    dynamic "required_code_scanning" {
      for_each = var.enable_codeql_required_rule ? [1] : []
      content {
        required_code_scanning_tool {
          alerts_threshold          = "errors"
          security_alerts_threshold = "high_or_higher"
          tool                      = "CodeQL"
        }
      }
    }
  }
}

resource "github_organization_ruleset" "tier2_main_protection" {
  name        = "org-baseline-tier2-main-protection"
  target      = "branch"
  enforcement = var.tier2_ruleset_enforcement

  conditions {
    ref_name {
      include = ["~DEFAULT_BRANCH"]
      exclude = []
    }
    repository_name {
      include = ["~ALL"]
      exclude = []
    }
  }

  rules {
    deletion                = true
    non_fast_forward        = true
    required_linear_history = true

    pull_request {
      required_approving_review_count   = 1
      dismiss_stale_reviews_on_push     = true
      require_code_owner_review         = true
      require_last_push_approval        = true
      required_review_thread_resolution = true
    }

    required_status_checks {
      strict_required_status_checks_policy = true
      dynamic "required_check" {
        for_each = toset(var.tier2_required_status_checks)
        content {
          context = required_check.value
        }
      }
    }
  }
}

resource "github_organization_ruleset" "release_tag_immutability" {
  name        = "org-baseline-release-tag-immutability"
  target      = "tag"
  enforcement = "active"

  conditions {
    ref_name {
      include = ["refs/tags/v*"]
      exclude = []
    }
    repository_name {
      include = ["~ALL"]
      exclude = []
    }
  }

  rules {
    deletion         = true
    update           = true
    non_fast_forward = true
  }
}

output "ruleset_ids" {
  description = "Map of organization ruleset names to IDs"
  value = {
    tier1_main_protection  = github_organization_ruleset.tier1_main_protection.id
    tier2_main_protection  = github_organization_ruleset.tier2_main_protection.id
    release_tag_protection = github_organization_ruleset.release_tag_immutability.id
  }
}
