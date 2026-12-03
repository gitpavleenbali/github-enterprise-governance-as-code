terraform {
  required_version = ">= 1.9.0"

  required_providers {
    github = {
      source  = "integrations/github"
      version = "~> 6.13.0"
    }
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
  }

  # Production remote state backend (Azure Storage with Entra RBAC + state locking)
  # Configure backend parameters via -backend-config at init time; never commit secrets.
  backend "azurerm" {
    use_azuread_auth = true
  }
}

provider "github" {
  owner = var.organization_slug

  # Preferred authentication: GitHub App installation credentials injected via environment variables
  # GITHUB_APP_ID, GITHUB_APP_INSTALLATION_ID, GITHUB_APP_PEM_FILE
  # Fallback (non-prod only): GITHUB_TOKEN
  dynamic "app_auth" {
    for_each = var.github_app_id != "" ? [1] : []
    content {
      id              = var.github_app_id
      installation_id = var.github_app_installation_id
      pem_file        = var.github_app_pem_file
    }
  }
}

provider "azurerm" {
  features {
    key_vault {
      purge_soft_delete_on_destroy    = false
      recover_soft_deleted_key_vaults = true
    }
  }
  use_oidc = true
}
