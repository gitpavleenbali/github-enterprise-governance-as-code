variable "environment" {
  description = "Target governance environment: dev, test, or prod"
  type        = string
  validation {
    condition     = contains(["dev", "test", "prod"], var.environment)
    error_message = "environment must be dev, test, or prod."
  }
}

variable "enterprise_slug" {
  description = "GitHub Enterprise account slug"
  type        = string
}

variable "enterprise_id" {
  description = "GitHub Enterprise GraphQL node ID"
  type        = string
}

variable "organization_slug" {
  description = "Primary GitHub Organization slug"
  type        = string
}

variable "organization_display_name" {
  description = "Display name of the primary GitHub Organization"
  type        = string
}

variable "billing_email" {
  description = "Billing contact email for the organization"
  type        = string
}

variable "enable_enterprise_module" {
  description = "Apply enterprise-level resources (requires Enterprise Owner permissions)"
  type        = bool
  default     = true
}

variable "enable_azure_arc_aks" {
  description = "Deploy Azure ARC on AKS landing zone, OIDC federation, and Event Hubs audit plane"
  type        = bool
  default     = false
}

variable "azure_location" {
  type    = string
  default = "westeurope"
}

variable "azure_tenant_id" {
  type    = string
  default = "00000000-0000-0000-0000-000000000000"
}

variable "github_app_id" {
  type      = string
  default   = ""
  sensitive = false
}

variable "github_app_installation_id" {
  type    = string
  default = ""
}

variable "github_app_pem_file" {
  type      = string
  default   = ""
  sensitive = true
}

variable "governance_stance" {
  description = "Governance posture: open, guarded, or locked-down"
  type        = string
  default     = "guarded"
  validation {
    condition     = contains(["open", "guarded", "locked-down"], var.governance_stance)
    error_message = "governance_stance must be open, guarded, or locked-down."
  }
}

variable "enable_codeql_required_rule" {
  description = "Enforce CodeQL scanning in Tier 1 rulesets (requires GHAS license)"
  type        = bool
  default     = false
}

variable "repositories" {
  description = "Tiered repositories managed in this organization"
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
  }))
  default = {}
}
