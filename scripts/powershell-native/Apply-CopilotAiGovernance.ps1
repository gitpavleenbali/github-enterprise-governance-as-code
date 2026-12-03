#Requires -Version 7.0
<#
.SYNOPSIS
    Zero-Terraform PowerShell script to govern Enterprise Copilot Model Policies,
    Copilot Cloud Agent scope, and `.github-private` Custom Agents source via REST API (2026-03-10).
.EXAMPLE
    .\scripts\powershell-native\Apply-CopilotAiGovernance.ps1 -Enterprise "enterprise-platform" -SourceOrgId 42001 -DryRun
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Enterprise,
    [int]$SourceOrgId = 0,
    [string[]]$CloudAgentOrgs = @('enterprise-core', 'enterprise-sandbox'),
    [string]$PayloadsDir = (Join-Path (Split-Path -Parent $PSScriptRoot) 'json-payloads'),
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'GitHubGovernanceApi.psm1') -Force

$modelPolicy = Get-Content (Join-Path $PayloadsDir 'copilot-model-policies.json') -Raw | ConvertFrom-Json

Write-Host "=== 1. Enterprise Copilot Model Policies (Fail-Closed Default) ===" -ForegroundColor Cyan
if (-not $DryRun) {
    $live = Invoke-GitHubRest -Method GET -Endpoint "/enterprises/$Enterprise/copilot/model-policies"
    $liveNames = @($live.models | ForEach-Object { $_.model_name })
    $filtered = @($modelPolicy.models | Where-Object { $liveNames -contains $_.model_name })
    $modelPolicy.models = $filtered
}
$rModels = Invoke-GitHubRest -Method PATCH -Endpoint "/enterprises/$Enterprise/copilot/model-policies" -Body $modelPolicy -DryRun:$DryRun -Reason "Apply validated enterprise Copilot model policies"

Write-Host "=== 2. Enterprise Copilot Cloud Agent Policy (Selected Orgs) ===" -ForegroundColor Cyan
$rAgent = Invoke-GitHubRest -Method PUT -Endpoint "/enterprises/$Enterprise/copilot/policies/coding_agent" -Body @{ policy_state = 'enabled_for_selected_orgs' } -DryRun:$DryRun -Reason "Restrict Cloud Agent to selected organizations"
$rOrgs  = Invoke-GitHubRest -Method POST -Endpoint "/enterprises/$Enterprise/copilot/policies/coding_agent/organizations" -Body @{ organizations = $CloudAgentOrgs } -DryRun:$DryRun -Reason "Bind approved organizations to Cloud Agent"

$rSource = $null
if ($SourceOrgId -gt 0) {
    Write-Host "=== 3. Bind Enterprise .github-private Custom Agents & Managed Settings Source ===" -ForegroundColor Cyan
    $rSource = Invoke-GitHubRest -Method PUT -Endpoint "/enterprises/$Enterprise/copilot/custom-agents/source" -Body @{
        organization_id = $SourceOrgId
        create_ruleset  = $true
    } -DryRun:$DryRun -Reason "Bind .github-private source org and auto-create protection ruleset"
}

[PSCustomObject]@{
    Enterprise = $Enterprise
    DryRun     = [bool]$DryRun
    Results    = @($rModels, $rAgent, $rOrgs, $rSource) | Where-Object { $null -ne $_ }
} | ConvertTo-Json -Depth 6
