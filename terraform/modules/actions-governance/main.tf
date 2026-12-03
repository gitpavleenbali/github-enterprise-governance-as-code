# GitHub Actions Governance & Supply-Chain Security Terraform Module
# Enforces allowlisted Actions, full SHA pinning, read-only GITHUB_TOKEN defaults,
# custom OIDC subject claims for Azure federation, and isolated runner groups for ARC on AKS.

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
  description = "GitHub organization slug"
  type        = string
}

variable "enabled_repositories" {
  description = "Which repositories can run Actions: all, none, or selected"
  type        = string
  default     = "all"
}

variable "allowed_actions" {
  description = "Allowed Actions policy: all, local_only, or selected"
  type        = string
  default     = "selected"
}

variable "sha_pinning_required" {
  description = "Require full commit SHA pinning for all third-party Actions and reusable workflows"
  type        = bool
  default     = true
}

variable "github_owned_allowed" {
  type    = bool
  default = true
}

variable "verified_allowed" {
  type    = bool
  default = false
}

variable "patterns_allowed" {
  type = list(string)
  default = [
    "actions/checkout@*",
    "actions/setup-python@*",
    "actions/setup-node@*",
    "actions/upload-artifact@*",
    "actions/download-artifact@*",
    "actions/attest-build-provenance@*",
    "azure/login@*",
    "azure/aks-set-context@*",
    "hashicorp/setup-terraform@*",
    "github/codeql-action/*@*"
  ]
}

variable "default_workflow_permissions" {
  description = "Default GITHUB_TOKEN permission (read recommended)"
  type        = string
  default     = "read"
}

variable "can_approve_pull_request_reviews" {
  description = "Prevent Actions workflows from approving PRs"
  type        = bool
  default     = false
}

variable "oidc_include_claim_keys" {
  description = "Custom OIDC subject claim keys binding Azure Workload Identity trust"
  type        = list(string)
  default     = ["repo", "context", "environment", "ref"]
}

variable "prod_runner_repository_ids" {
  description = "Repository IDs permitted to schedule jobs onto production ARC runner group"
  type        = list(number)
  default     = []
}

variable "prod_runner_workflows" {
  description = "Reusable workflow refs permitted on the production ARC runner group"
  type        = list(string)
  default     = []
}

resource "github_actions_organization_permissions" "this" {
  enabled_repositories = var.enabled_repositories
  allowed_actions      = var.allowed_actions
  sha_pinning_required = var.sha_pinning_required

  dynamic "allowed_actions_config" {
    for_each = var.allowed_actions == "selected" ? [1] : []
    content {
      github_owned_allowed = var.github_owned_allowed
      verified_allowed     = var.verified_allowed
      patterns_allowed     = var.patterns_allowed
    }
  }
}

resource "github_actions_organization_workflow_permissions" "this" {
  organization_slug                = var.organization_slug
  default_workflow_permissions     = var.default_workflow_permissions
  can_approve_pull_request_reviews = var.can_approve_pull_request_reviews
}

resource "github_actions_organization_oidc_subject_claim_customization_template" "this" {
  include_claim_keys = var.oidc_include_claim_keys
}

resource "github_actions_runner_group" "arc_ci" {
  name                       = "enterprise-arc-ci-runners"
  visibility                 = "all"
  allows_public_repositories = false
}

resource "github_actions_runner_group" "arc_prod" {
  name                       = "enterprise-arc-prod-runners"
  visibility                 = length(var.prod_runner_repository_ids) > 0 ? "selected" : "private"
  selected_repository_ids    = length(var.prod_runner_repository_ids) > 0 ? var.prod_runner_repository_ids : null
  allows_public_repositories = false
  restricted_to_workflows    = length(var.prod_runner_workflows) > 0
  selected_workflows         = length(var.prod_runner_workflows) > 0 ? var.prod_runner_workflows : null
}

output "ci_runner_group_id" {
  value = github_actions_runner_group.arc_ci.id
}

output "prod_runner_group_id" {
  value = github_actions_runner_group.arc_prod.id
}
