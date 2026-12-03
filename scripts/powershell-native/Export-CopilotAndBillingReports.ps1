#Requires -Version 7.0
<#
.SYNOPSIS
    Zero-Terraform PowerShell admin reporting script for Copilot Usage Metrics (28d/1d NDJSON),
    30-day inactive Copilot seat reclamation, GitHub AI Credits spend by Cost Center, and Audit Logs.
.EXAMPLE
    .\scripts\powershell-native\Export-CopilotAndBillingReports.ps1 -Enterprise "enterprise-platform" -Org "enterprise-core" -DryRun
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Enterprise,
    [Parameter(Mandatory)][string]$Org,
    [int]$InactiveDays = 30,
    [string]$OutDir = 'out/pwsh-reports',
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'GitHubGovernanceApi.psm1') -Force

if ($DryRun) {
    $endpoints = [PSCustomObject]@{
        Mode                   = 'DryRun (Read-Only Endpoint Preview)'
        Enterprise             = $Enterprise
        Organization           = $Org
        Copilot28dMetricsAPI   = "GET /enterprises/$Enterprise/copilot/metrics/reports/enterprise-28-day/latest"
        CopilotUsers28dAPI     = "GET /enterprises/$Enterprise/copilot/metrics/reports/users-28-day/latest"
        CopilotOrgSeatsAPI     = "GET /orgs/$Org/copilot/billing/seats (flags last_activity_at > $InactiveDays days)"
        AICreditsBillingAPI    = "GET /enterprises/$Enterprise/settings/billing/ai_credit/usage"
        BillingSummaryAPI      = "GET /enterprises/$Enterprise/settings/billing/usage/summary"
        EnterpriseAuditLogAPI  = "GET /enterprises/$Enterprise/audit-log?include=all&per_page=100"
    }
    $endpoints | ConvertTo-Json -Depth 4
    return
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$metrics28d = Invoke-GitHubRest -Method GET -Endpoint "/enterprises/$Enterprise/copilot/metrics/reports/enterprise-28-day/latest"
$aiCredits  = Invoke-GitHubRest -Method GET -Endpoint "/enterprises/$Enterprise/settings/billing/ai_credit/usage"
$seatsResp  = Invoke-GitHubRest -Method GET -Endpoint "/orgs/$Org/copilot/billing/seats"
$cutoff     = (Get-Date).ToUniversalTime().AddDays(-$InactiveDays)

$inactiveSeats = @($seatsResp.seats | Where-Object {
    [string]::IsNullOrEmpty($_.last_activity_at) -or ([datetime]$_.last_activity_at -lt $cutoff)
} | Select-Object @{N='Login';E={$_.assignee.login}}, last_activity_at, last_activity_editor, plan_type)

$metrics28d | ConvertTo-Json -Depth 10 | Set-Content (Join-Path $OutDir 'copilot-28d-links.json')
$aiCredits  | ConvertTo-Json -Depth 10 | Set-Content (Join-Path $OutDir 'ai-credits-usage.json')
$inactiveSeats | Export-Csv -Path (Join-Path $OutDir 'inactive-copilot-seats.csv') -NoTypeInformation

Write-Host "Exported reports to $OutDir (Inactive seats > ${InactiveDays}d: $($inactiveSeats.Count))" -ForegroundColor Green
