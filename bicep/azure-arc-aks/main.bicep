// ============================================================================
// Azure Bicep: GitHub Actions Runner Controller (ARC) on Private AKS,
// OIDC Workload Identity Federation, Event Hubs Audit Streaming & Log Analytics
// ============================================================================
// Note: Azure Bicep natively deploys Azure & Microsoft Graph resources.
// GitHub SaaS settings (Org, Rulesets, GHAS, Copilot AI Controls) have no native
// ARM/Bicep resource provider and are applied using scripts/powershell-native/,
// scripts/gh-cli/ (gh api + JSON), or src/gh_governance/ (Python).

targetScope = 'resourceGroup'

@description('Azure region for all resources')
param location string = resourceGroup().location

@allowed(['dev', 'test', 'prod'])
param environment string = 'prod'

@description('Naming prefix for Azure resources')
param namePrefix string = 'gh-arc'

@description('GitHub organization slug bound in Azure OIDC federated credentials')
param githubOrganization string = 'enterprise-core'

@description('GitHub repository authorized for OIDC staging/production deployments')
param githubDeployRepository string = 'platform-payments-service'

@description('Microsoft Entra ID Tenant ID for Key Vault RBAC')
param tenantId string = tenant().tenantId

@description('Common resource tags')
param tags object = {
  managed_by: 'bicep'
  workload: 'github-enterprise-governance'
  cost_center: 'cc-platform-core'
}

var acrName = toLower(replace('acr${namePrefix}${environment}weu', '-', ''))

// 1. Spoke VNet with segregated subnets (System, CI Runners, Prod Runners, Private Endpoints)
resource vnet 'Microsoft.Network/virtualNetworks@2024-05-01' = {
  name: 'vnet-${namePrefix}-${environment}-weu'
  location: location
  tags: tags
  properties: {
    addressSpace: {
      addressPrefixes: ['10.42.0.0/16']
    }
    subnets: [
      {
        name: 'snet-aks-system'
        properties: {
          addressPrefix: '10.42.1.0/24'
        }
      }
      {
        name: 'snet-aks-arc-ci'
        properties: {
          addressPrefix: '10.42.2.0/23'
        }
      }
      {
        name: 'snet-aks-arc-prod'
        properties: {
          addressPrefix: '10.42.4.0/24'
        }
      }
      {
        name: 'snet-private-endpoints'
        properties: {
          addressPrefix: '10.42.8.0/24'
          privateEndpointNetworkPolicies: 'Disabled'
        }
      }
    ]
  }
}

// 2. Log Analytics Workspace (365-day retention for Sentinel, Container Insights & Audit Logs)
resource logAnalytics 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: 'law-${namePrefix}-obs-${environment}'
  location: location
  tags: tags
  properties: {
    sku: {
      name: 'PerGB2018'
    }
    retentionInDays: 365
  }
}

// 3. Azure Event Hubs Namespace + Hub for GitHub Enterprise Audit Log Streaming
resource eventHubNs 'Microsoft.EventHub/namespaces@2024-01-01' = {
  name: 'evhns-${namePrefix}-audit-${environment}'
  location: location
  tags: tags
  sku: {
    name: 'Standard'
    tier: 'Standard'
    capacity: 2
  }
  properties: {
    minimumTlsVersion: '1.2'
  }
}

resource eventHub 'Microsoft.EventHub/namespaces/eventhubs@2024-01-01' = {
  parent: eventHubNs
  name: 'github-enterprise-audit-logs'
  properties: {
    partitionCount: 4
    messageRetentionInDays: 7
  }
}

// 4. Private Azure Container Registry for hardened ARC runner images
resource acr 'Microsoft.ContainerRegistry/registries@2023-11-01-preview' = {
  name: acrName
  location: location
  tags: tags
  sku: {
    name: 'Premium'
  }
  properties: {
    adminUserEnabled: false
    publicNetworkAccess: 'Disabled'
  }
}

// 5. Azure Key Vault (RBAC + Purge Protection + Private Access) storing ARC GitHub App key
resource keyVault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: 'kv-${namePrefix}-${environment}-weu'
  location: location
  tags: tags
  properties: {
    tenantId: tenantId
    sku: {
      family: 'A'
      name: 'standard'
    }
    enableRbacAuthorization: true
    enablePurgeProtection: true
    softDeleteRetentionInDays: 90
    publicNetworkAccess: 'Disabled'
  }
}

// 6. Private AKS Cluster hosting GitHub Actions Runner Controller (ARC)
resource aks 'Microsoft.ContainerService/managedClusters@2024-09-01' = {
  name: 'aks-${namePrefix}-${environment}-weu'
  location: location
  tags: tags
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    dnsPrefix: 'aks-${namePrefix}-${environment}'
    apiServerAccessProfile: {
      enablePrivateCluster: true
    }
    oidcIssuerProfile: {
      enabled: true
    }
    securityProfile: {
      workloadIdentity: {
        enabled: true
      }
    }
    networkProfile: {
      networkPlugin: 'azure'
      networkPluginMode: 'overlay'
      networkPolicy: 'cilium'
      networkDataplane: 'cilium'
      outboundType: 'loadBalancer'
    }
    agentPoolProfiles: [
      {
        name: 'system'
        mode: 'System'
        count: 2
        vmSize: 'Standard_D4s_v5'
        osType: 'Linux'
        osSKU: 'AzureLinux'
        vnetSubnetID: vnet.properties.subnets[0].id
        nodeTaints: ['CriticalAddonsOnly=true:NoSchedule']
      }
      {
        name: 'arcci'
        mode: 'User'
        vmSize: 'Standard_D4ds_v5'
        osType: 'Linux'
        osSKU: 'AzureLinux'
        vnetSubnetID: vnet.properties.subnets[1].id
        enableAutoScaling: true
        minCount: 0
        maxCount: 10
        nodeTaints: ['workload=github-ci:NoSchedule']
        nodeLabels: {
          workload: 'github-ci'
        }
      }
      {
        name: 'arcprod'
        mode: 'User'
        vmSize: 'Standard_D4ds_v5'
        osType: 'Linux'
        osSKU: 'AzureLinux'
        vnetSubnetID: vnet.properties.subnets[2].id
        enableAutoScaling: true
        minCount: 1
        maxCount: 4
        nodeTaints: ['workload=github-prod:NoSchedule']
        nodeLabels: {
          workload: 'github-prod'
        }
      }
    ]
    addonProfiles: {
      omsagent: {
        enabled: true
        config: {
          logAnalyticsWorkspaceResourceID: logAnalytics.id
        }
      }
      azureKeyvaultSecretsProvider: {
        enabled: true
        config: {
          enableSecretRotation: 'true'
        }
      }
    }
  }
}

// 7. Separate Staging & Production User-Assigned Managed Identities with GitHub OIDC Federated Credentials
resource uamiStaging 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'uami-gh-oidc-staging-${environment}'
  location: location
  tags: tags
}

resource ficStaging 'Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials@2023-01-31' = {
  parent: uamiStaging
  name: 'fic-gh-staging'
  properties: {
    audiences: ['api://AzureADTokenExchange']
    issuer: 'https://token.actions.githubusercontent.com'
    subject: 'repo:${githubOrganization}/${githubDeployRepository}:environment:staging'
  }
}

resource uamiProduction 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'uami-gh-oidc-production-${environment}'
  location: location
  tags: tags
}

resource ficProduction 'Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials@2023-01-31' = {
  parent: uamiProduction
  name: 'fic-gh-production'
  properties: {
    audiences: ['api://AzureADTokenExchange']
    issuer: 'https://token.actions.githubusercontent.com'
    subject: 'repo:${githubOrganization}/${githubDeployRepository}:environment:production'
  }
}

output aksClusterName string = aks.name
output logAnalyticsWorkspaceId string = logAnalytics.id
output auditEventHubName string = eventHub.name
output oidcStagingClientId string = uamiStaging.properties.clientId
output oidcProductionClientId string = uamiProduction.properties.clientId
