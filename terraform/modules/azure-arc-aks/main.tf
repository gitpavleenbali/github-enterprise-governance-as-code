# Azure Landing Zone for GitHub Actions Runner Controller (ARC) on AKS,
# OIDC Workload Identity Federation, Audit Log Streaming, and Azure Monitor Observability.
# Aligned with Microsoft Azure Well-Architected Framework (WAF).

terraform {
  required_version = ">= 1.9.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
  }
}

variable "location" {
  description = "Azure region for ARC on AKS and observability resources"
  type        = string
  default     = "westeurope"
}

variable "environment" {
  description = "Deployment environment (dev, test, prod)"
  type        = string
  default     = "prod"
}

variable "name_prefix" {
  description = "Naming prefix for Azure resources"
  type        = string
  default     = "gh-arc"
}

variable "github_organization" {
  description = "GitHub organization slug bound in OIDC federated credentials"
  type        = string
}

variable "github_deploy_repository" {
  description = "GitHub repository authorized for OIDC production deployments"
  type        = string
  default     = "platform-payments-service"
}

variable "tenant_id" {
  description = "Microsoft Entra ID tenant ID"
  type        = string
}

variable "tags" {
  type = map(string)
  default = {
    managed_by  = "terraform"
    workload    = "github-enterprise-governance"
    cost_center = "cc-platform-core"
  }
}

resource "azurerm_resource_group" "arc" {
  name     = "rg-${var.name_prefix}-${var.environment}-weu"
  location = var.location
  tags     = var.tags
}

# Spoke VNet with segregated subnets for AKS system, CI runners, Prod runners, and Private Endpoints
resource "azurerm_virtual_network" "arc" {
  name                = "vnet-${var.name_prefix}-${var.environment}-weu"
  location            = azurerm_resource_group.arc.location
  resource_group_name = azurerm_resource_group.arc.name
  address_space       = ["10.42.0.0/16"]
  tags                = var.tags
}

resource "azurerm_subnet" "aks_system" {
  name                 = "snet-aks-system"
  resource_group_name  = azurerm_resource_group.arc.name
  virtual_network_name = azurerm_virtual_network.arc.name
  address_prefixes     = ["10.42.1.0/24"]
}

resource "azurerm_subnet" "aks_arc_ci" {
  name                 = "snet-aks-arc-ci"
  resource_group_name  = azurerm_resource_group.arc.name
  virtual_network_name = azurerm_virtual_network.arc.name
  address_prefixes     = ["10.42.2.0/23"]
}

resource "azurerm_subnet" "aks_arc_prod" {
  name                 = "snet-aks-arc-prod"
  resource_group_name  = azurerm_resource_group.arc.name
  virtual_network_name = azurerm_virtual_network.arc.name
  address_prefixes     = ["10.42.4.0/24"]
}

resource "azurerm_subnet" "private_endpoints" {
  name                 = "snet-private-endpoints"
  resource_group_name  = azurerm_resource_group.arc.name
  virtual_network_name = azurerm_virtual_network.arc.name
  address_prefixes     = ["10.42.8.0/24"]
}

# Observability Plane: Log Analytics Workspace + Event Hubs for GitHub Audit Log Streaming
resource "azurerm_log_analytics_workspace" "observability" {
  name                = "law-${var.name_prefix}-obs-${var.environment}"
  location            = azurerm_resource_group.arc.location
  resource_group_name = azurerm_resource_group.arc.name
  sku                 = "PerGB2018"
  retention_in_days   = 365
  tags                = var.tags
}

resource "azurerm_eventhub_namespace" "github_audit" {
  name                          = "evhns-${var.name_prefix}-audit-${var.environment}"
  location                      = azurerm_resource_group.arc.location
  resource_group_name           = azurerm_resource_group.arc.name
  sku                           = "Standard"
  capacity                      = 2
  minimum_tls_version           = "1.2"
  public_network_access_enabled = true
  tags                          = var.tags
}

resource "azurerm_eventhub" "github_audit_stream" {
  name              = "github-enterprise-audit-logs"
  namespace_id      = azurerm_eventhub_namespace.github_audit.id
  partition_count   = 4
  message_retention = 7
}

# Azure Container Registry (Private) for hardened ARC runner images
resource "azurerm_container_registry" "arc" {
  name                          = replace("acr${var.name_prefix}${var.environment}weu", "-", "")
  resource_group_name           = azurerm_resource_group.arc.name
  location                      = azurerm_resource_group.arc.location
  sku                           = "Premium"
  admin_enabled                 = false
  public_network_access_enabled = false
  tags                          = var.tags
}

# Azure Key Vault (RBAC + Private Endpoint) storing GitHub App private key for ARC controller
resource "azurerm_key_vault" "arc" {
  name                          = "kv-${var.name_prefix}-${var.environment}-weu"
  location                      = azurerm_resource_group.arc.location
  resource_group_name           = azurerm_resource_group.arc.name
  tenant_id                     = var.tenant_id
  sku_name                      = "standard"
  rbac_authorization_enabled    = true
  purge_protection_enabled      = true
  soft_delete_retention_days    = 90
  public_network_access_enabled = false
  tags                          = var.tags
}

# Private AKS Cluster hosting GitHub Actions Runner Controller (ARC)
resource "azurerm_kubernetes_cluster" "arc" {
  name                       = "aks-${var.name_prefix}-${var.environment}-weu"
  location                   = azurerm_resource_group.arc.location
  resource_group_name        = azurerm_resource_group.arc.name
  dns_prefix_private_cluster = "aks-${var.name_prefix}-${var.environment}"
  private_cluster_enabled    = true
  oidc_issuer_enabled        = true
  workload_identity_enabled  = true

  default_node_pool {
    name                         = "system"
    node_count                   = 2
    vm_size                      = "Standard_D4s_v5"
    vnet_subnet_id               = azurerm_subnet.aks_system.id
    only_critical_addons_enabled = true
    os_sku                       = "AzureLinux"
  }

  identity {
    type = "SystemAssigned"
  }

  network_profile {
    network_plugin      = "azure"
    network_plugin_mode = "overlay"
    network_policy      = "cilium"
    network_data_plane  = "cilium"
    outbound_type       = "loadBalancer"
  }

  oms_agent {
    log_analytics_workspace_id = azurerm_log_analytics_workspace.observability.id
  }

  key_vault_secrets_provider {
    secret_rotation_enabled = true
  }

  tags = var.tags
}

# Dedicated Autoscaling Node Pool for Ephemeral CI Runners (Scale-to-Zero)
resource "azurerm_kubernetes_cluster_node_pool" "arc_ci" {
  name                  = "arcci"
  kubernetes_cluster_id = azurerm_kubernetes_cluster.arc.id
  vm_size               = "Standard_D4ds_v5"
  vnet_subnet_id        = azurerm_subnet.aks_arc_ci.id
  os_sku                = "AzureLinux"
  auto_scaling_enabled  = true
  min_count             = 0
  max_count             = 10
  node_taints           = ["workload=github-ci:NoSchedule"]
  node_labels = {
    "workload" = "github-ci"
  }
  tags = var.tags
}

# Dedicated Isolated Node Pool for Production Deployment Runners
resource "azurerm_kubernetes_cluster_node_pool" "arc_prod" {
  name                  = "arcprod"
  kubernetes_cluster_id = azurerm_kubernetes_cluster.arc.id
  vm_size               = "Standard_D4ds_v5"
  vnet_subnet_id        = azurerm_subnet.aks_arc_prod.id
  os_sku                = "AzureLinux"
  auto_scaling_enabled  = true
  min_count             = 1
  max_count             = 4
  node_taints           = ["workload=github-prod:NoSchedule"]
  node_labels = {
    "workload" = "github-prod"
  }
  tags = var.tags
}

# Separate Azure Workload Identities with GitHub Actions OIDC Federated Credentials (Staging vs Prod)
resource "azurerm_user_assigned_identity" "oidc_staging" {
  name                = "uami-gh-oidc-staging-${var.environment}"
  location            = azurerm_resource_group.arc.location
  resource_group_name = azurerm_resource_group.arc.name
  tags                = var.tags
}

resource "azurerm_federated_identity_credential" "oidc_staging" {
  name                = "fic-gh-staging"
  resource_group_name = azurerm_resource_group.arc.name
  parent_id           = azurerm_user_assigned_identity.oidc_staging.id
  audience            = ["api://AzureADTokenExchange"]
  issuer              = "https://token.actions.githubusercontent.com"
  subject             = "repo:${var.github_organization}/${var.github_deploy_repository}:environment:staging"
}

resource "azurerm_user_assigned_identity" "oidc_production" {
  name                = "uami-gh-oidc-production-${var.environment}"
  location            = azurerm_resource_group.arc.location
  resource_group_name = azurerm_resource_group.arc.name
  tags                = var.tags
}

resource "azurerm_federated_identity_credential" "oidc_production" {
  name                = "fic-gh-production"
  resource_group_name = azurerm_resource_group.arc.name
  parent_id           = azurerm_user_assigned_identity.oidc_production.id
  audience            = ["api://AzureADTokenExchange"]
  issuer              = "https://token.actions.githubusercontent.com"
  subject             = "repo:${var.github_organization}/${var.github_deploy_repository}:environment:production"
}

output "aks_cluster_name" {
  value = azurerm_kubernetes_cluster.arc.name
}

output "log_analytics_workspace_id" {
  value = azurerm_log_analytics_workspace.observability.id
}

output "audit_eventhub_name" {
  value = azurerm_eventhub.github_audit_stream.name
}

output "oidc_production_client_id" {
  value = azurerm_user_assigned_identity.oidc_production.client_id
}

output "oidc_staging_client_id" {
  value = azurerm_user_assigned_identity.oidc_staging.client_id
}
