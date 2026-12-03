#Requires -Version 7.0
<#
.SYNOPSIS
    Zero-Terraform PowerShell script to apply GitHub Organization Settings, Actions Hardening,
    and Tier 1 Organization Rulesets directly from declarative JSON files.
.EXAMPLE
    .\scripts\powershell-native\Apply-OrgAndRulesetBaseline.ps1 -Org "enterprise-core" -DryRun
    .\scripts\powershell-native\Apply-OrgAndRulesetBaseline.ps1 -Org "enterprise-core"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Org,
    [string]$PayloadsDir = (Join-Path (Split-Path -Parent $PSScriptRoot) 'json-payloads'),
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'GitHubGovernanceApi.psm1') -Force

$orgSettings = Get-Content (Join-Path $PayloadsDir 'org-settings.json') -Raw | ConvertFrom-Json
$actionsCfg  = Get-Content (Join-Path $PayloadsDir 'actions-permissions.json') -Raw | ConvertFrom-Json
$rulesetCfg  = Get-Content (Join-Path $PayloadsDir 'org-ruleset-tier1.json') -Raw | ConvertFrom-Json

Write-Host "=== 1. Reconciling Organization Settings ($Org) ===" -ForegroundColor Cyan
$r1 = Invoke-GitHubRest -Method PATCH -Endpoint "/orgs/$Org" -Body $orgSettings -DryRun:$DryRun -Reason "Apply least-privilege org settings (base permission=none, disable public repos)"

Write-Host "=== 2. Reconciling GitHub Actions Allowlist & SHA Pinning ($Org) ===" -ForegroundColor Cyan
$actPermBody = @{
    enabled_repositories = $actionsCfg.enabled_repositories
    allowed_actions      = $actionsCfg.allowed_actions
    sha_pinning_required = $actionsCfg.sha_pinning_required
}
$r2 = Invoke-GitHubRest -Method PUT -Endpoint "/orgs/$Org/actions/permissions" -Body $actPermBody -DryRun:$DryRun -Reason "Enforce selected Actions & SHA pinning"
$r3 = Invoke-GitHubRest -Method PUT -Endpoint "/orgs/$Org/actions/permissions/selected-actions" -Body $actionsCfg.selected_actions -DryRun:$DryRun -Reason "Apply approved GitHub Actions patterns"
$r4 = Invoke-GitHubRest -Method PUT -Endpoint "/orgs/$Org/actions/permissions/workflow" -Body $actionsCfg.workflow_permissions -DryRun:$DryRun -Reason "Set default GITHUB_TOKEN permission to read-only"

Write-Host "=== 3. Reconciling Tier 1 Organization Branch Ruleset ($Org) ===" -ForegroundColor Cyan
$r5 = $null
if ($DryRun) {
    $r5 = Invoke-GitHubRest -Method POST -Endpoint "/orgs/$Org/rulesets" -Body $rulesetCfg -DryRun -Reason "Create or update Tier 1 ruleset '$($rulesetCfg.name)'"
} else {
    $existing = Invoke-GitHubRest -Method GET -Endpoint "/orgs/$Org/rulesets" -Paginate
    $match = $existing | Where-Object { $_.name -eq $rulesetCfg.name } | Select-Object -First 1
    if ($match) {
        $r5 = Invoke-GitHubRest -Method PUT -Endpoint "/orgs/$Org/rulesets/$($match.id)" -Body $rulesetCfg -Reason "Update existing Tier 1 ruleset"
    } else {
        $r5 = Invoke-GitHubRest -Method POST -Endpoint "/orgs/$Org/rulesets" -Body $rulesetCfg -Reason "Create Tier 1 ruleset"
    }
}

[PSCustomObject]@{
    Organization = $Org
    DryRun       = [bool]$DryRun
    Results      = @($r1, $r2, $r3, $r4, $r5)
} | ConvertTo-Json -Depth 12
