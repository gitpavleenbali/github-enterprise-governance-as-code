#Requires -Version 7.0
<#
.SYNOPSIS
    Live GitHub API Well-Architected Assessment Script for `gitpavleenbali/github-enterprise-governance-as-code`
    (or any target GitHub Organization & Repository).
.DESCRIPTION
    Connects live to the GitHub API using your authenticated `gh` CLI token (gitpavleenbali) or GITHUB_TOKEN,
    fetches actual live repository & organization/account settings, evaluates 28 controls across the 5 Pillars
    of the GitHub Well-Architected Framework + Microsoft Zero Trust Reference Architecture + Agent 365 + Azure SRE Agent,
    prints a color-coded executive verdict & feedback table, and writes Markdown, JSON, CSV (Excel-ready), and HTML
    reports to `docs/assessment/`.
.EXAMPLE
    .\scripts\Invoke-LiveGitHubWellArchitectedAssessment.ps1
    .\scripts\Invoke-LiveGitHubWellArchitectedAssessment.ps1 -Owner "gitpavleenbali" -Repo "github-enterprise-governance-as-code"
#>
[CmdletBinding()]
param(
    [string]$Owner = 'gitpavleenbali',
    [string]$Repo  = 'github-enterprise-governance-as-code',
    [string]$OutDir = 'docs/assessment',
    [switch]$OfflineMock
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$venvPython = Join-Path $repoRoot '.venv\Scripts\python.exe'
$pythonExe = if (Test-Path $venvPython) { $venvPython } else { 'python' }

if (-not $OfflineMock) {
    # Bind live token from authenticated `gh` CLI for $Owner when GITHUB_TOKEN is not explicitly set
    if ([string]::IsNullOrWhiteSpace($env:GITHUB_APP_INSTALLATION_TOKEN) -and [string]::IsNullOrWhiteSpace($env:GITHUB_TOKEN)) {
        try {
            $liveToken = gh auth token --user $Owner 2>$null
            if ([string]::IsNullOrWhiteSpace($liveToken)) {
                $liveToken = gh auth token 2>$null
            }
            if (-not [string]::IsNullOrWhiteSpace($liveToken)) {
                $env:GITHUB_FINE_GRAINED_TOKEN = $liveToken.Trim()
                Write-Host "[Live GitHub API] Bound authenticated token from gh CLI for '$Owner'" -ForegroundColor Green
            }
        } catch {
            Write-Warning "Could not retrieve live token from gh CLI; falling back to snapshot mode."
        }
    }
}

$env:PYTHONPATH = Join-Path $repoRoot 'src'
$cliArgs = @(
    '-m', 'gh_governance.cli',
    '--config-dir', (Join-Path $repoRoot 'config'),
    'waf-assess',
    '--owner', $Owner,
    '--repo', $Repo,
    '--out-dir', (Join-Path $repoRoot $OutDir)
)
if ($OfflineMock) { $cliArgs += '--mock' }

$jsonOut = & $pythonExe @cliArgs
$summaryObj = $jsonOut | ConvertFrom-Json

$fullReportPath = Join-Path $repoRoot "$OutDir\well-architected-assessment.json"
$fullReport = Get-Content $fullReportPath -Raw | ConvertFrom-Json

Write-Host "`n=========================================================================================" -ForegroundColor Cyan
Write-Host " GITHUB WELL-ARCHITECTED & MICROSOFT ZERO TRUST ASSESSMENT: $($fullReport.full_name)" -ForegroundColor Cyan
Write-Host " Mode: $($fullReport.mode) | Owner Type: $($fullReport.owner_type) | Overall Score: $($fullReport.summary.overall_well_architected_score_percent)%" -ForegroundColor Cyan
Write-Host " PASS: $($fullReport.summary.passed) | WARN: $($fullReport.summary.warnings) | FAIL: $($fullReport.summary.failed) | ORG_UPGRADE_REQUIRED: $($fullReport.summary.org_upgrade_required)" -ForegroundColor Cyan
Write-Host "=========================================================================================`n" -ForegroundColor Cyan

foreach ($c in $fullReport.checks) {
    $color = switch ($c.verdict) {
        'PASS'                 { 'Green' }
        'WARN'                 { 'Yellow' }
        'ORG_UPGRADE_REQUIRED' { 'Magenta' }
        default                { 'Red' }
    }
    Write-Host ("[{0,-20}] {1,-12} | {2,-20} | {3}" -f $c.verdict, $c.check_id, $c.pillar, $c.control_name) -ForegroundColor $color
    if ($c.verdict -ne 'PASS') {
        Write-Host ("   Current : {0}" -f $c.current_state) -ForegroundColor Gray
        Write-Host ("   Missing : {0}" -f $c.what_is_missing) -ForegroundColor Yellow
        Write-Host ("   Feedback: {0}" -f $c.feedback_and_remediation) -ForegroundColor White
        Write-Host ("   Fix     : {0}`n" -f $c.cli_or_iac_fix) -ForegroundColor DarkCyan
    }
}

Write-Host "`nAssessment Artifacts Generated in '$OutDir':" -ForegroundColor Green
$summaryObj.outputs.PSObject.Properties | ForEach-Object {
    Write-Host ("  - {0,-10}: {1}" -f $_.Name, $_.Value) -ForegroundColor Green
}
