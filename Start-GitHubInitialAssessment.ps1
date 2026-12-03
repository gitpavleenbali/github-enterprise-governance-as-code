#Requires -Version 7.0
<#
.SYNOPSIS
    Centralized 6-Stage GitHub Enterprise, AI Controls, Organization & Repository Initial Assessment Script.
.DESCRIPTION
    Designed for Enterprise Owners, Organization Owners, and Platform Engineers.
    1. Set your path to the repository root:
         cd "C:\CodeSpace\MS Customers\Uniper\GitHub Admin Workshop\GH Admin Code"
    2. Run the Initial Assessment:
         .\Start-GitHubInitialAssessment.ps1
       (Or pass -InteractiveLogin to sign in with your GitHub account via `gh auth login`,
        or pass -Owner "<your-org>" -Repo "<your-repo>" -Enterprise "<your-enterprise>".)
    3. Stage by stage, this script queries the live GitHub API (X-GitHub-Api-Version: 2026-03-10)
       and evaluates all 46 controls across the exact GitHub Portal navigation menus:
         - Stage 0: GitHub Account Sign-In & Scope Discovery
         - Stage 1: Enterprise Settings, Policies, Security & Billing/Licensing (AI Credits, ULBs, Cost Centers)
         - Stage 2: Enterprise AI Controls (Agents, .github-private, Copilot, Spark, Models, Privacy & MCP)
         - Stage 3: Organization Settings (Access, Member Privileges, Custom Properties, Rulesets & Org Copilot)
         - Stage 4: Repository Settings (General, Access, Branches/Rules, Actions, Security & Repo Copilot)
         - Stage 5: Ephemeral ARC on Private AKS, Microsoft Agent 365 Observability & Azure SRE Agent
    4. Outputs color-coded terminal scorecards (PASS / WARN / FAIL / ORG_UPGRADE_REQUIRED) and writes
       shareable Markdown, JSON, HTML Scorecard, and Excel-ready CSV reports to `docs/assessment/`.
#>
[CmdletBinding()]
param(
    [string]$Owner      = 'gitpavleenbali',
    [string]$Repo       = 'github-enterprise-governance-as-code',
    [string]$Enterprise = 'enterprise-platform',
    [string]$OutDir     = 'docs/assessment',
    [switch]$InteractiveLogin,
    [switch]$OfflineMock
)

$ErrorActionPreference = 'Stop'
$repoRoot = if (Test-Path (Join-Path $PSScriptRoot 'config\enterprise.yaml')) {
    $PSScriptRoot
} else {
    Split-Path -Parent $PSScriptRoot
}

Write-Host "`n╔══════════════════════════════════════════════════════════════════════════════════════════════╗" -ForegroundColor Cyan
Write-Host "║   GITHUB ENTERPRISE, AI CONTROLS, ORGANIZATION & REPOSITORY — INITIAL ASSESSMENT WIZARD     ║" -ForegroundColor Cyan
Write-Host "║   Aligned with GitHub Well-Architected Framework & Microsoft Zero Trust Architecture        ║" -ForegroundColor Cyan
Write-Host "╚══════════════════════════════════════════════════════════════════════════════════════════════╝" -ForegroundColor Cyan

# =============================================================================
# STAGE 0: GITHUB SIGN-IN & TOKEN BINDING
# =============================================================================
Write-Host "`n▶ STAGE 0: GitHub Authentication & Account Scope Discovery" -ForegroundColor Yellow
if ($InteractiveLogin) {
    Write-Host "  Launching interactive GitHub authentication (gh auth login)..." -ForegroundColor Cyan
    gh auth login --hostname github.com --web
}

$activeAccount = "offline-mock"
if (-not $OfflineMock) {
    Remove-Item Env:GH_TOKEN -ErrorAction SilentlyContinue
    try {
        gh auth switch --hostname github.com --user $Owner 2>$null | Out-Null
    } catch {}
    $liveToken = gh auth token --user $Owner 2>$null
    if ([string]::IsNullOrWhiteSpace($liveToken)) {
        $liveToken = gh auth token 2>$null
    }
    if (-not [string]::IsNullOrWhiteSpace($liveToken)) {
        $env:GITHUB_FINE_GRAINED_TOKEN = $liveToken.Trim()
        $userJson = gh api /user 2>$null | ConvertFrom-Json
        $activeAccount = if ($userJson.login) { $userJson.login } else { $Owner }
        Write-Host "  [OK] Signed in via GitHub CLI as: $activeAccount" -ForegroundColor Green
        Write-Host "  [OK] Target Enterprise : $Enterprise" -ForegroundColor Green
        Write-Host "  [OK] Target Owner/Org  : $Owner" -ForegroundColor Green
        Write-Host "  [OK] Target Repository : $Owner/$Repo" -ForegroundColor Green
    } else {
        Write-Warning "  No active gh CLI token found; running against recorded reference snapshot."
        $OfflineMock = $true
    }
}

# Run the Python 46-control 5-Stage Well-Architected Assessment Engine
$venvPython = Join-Path $repoRoot '.venv\Scripts\python.exe'
$pythonExe = if (Test-Path $venvPython) { $venvPython } else { 'python' }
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

# Group controls by Stage and print each Stage clearly
$stages = $fullReport.checks | Group-Object -Property stage

foreach ($stageGroup in $stages) {
    $stChecks = $stageGroup.Group
    $stPass = @($stChecks | Where-Object { $_.verdict -eq 'PASS' }).Count
    $stWarn = @($stChecks | Where-Object { $_.verdict -eq 'WARN' }).Count
    $stFail = @($stChecks | Where-Object { $_.verdict -eq 'FAIL' }).Count
    $stOrg  = @($stChecks | Where-Object { $_.verdict -eq 'ORG_UPGRADE_REQUIRED' }).Count

    Write-Host "`n------------------------------------------------------------------------------------------------" -ForegroundColor DarkCyan
    Write-Host ("▶ {0}" -f $stageGroup.Name) -ForegroundColor Yellow
    Write-Host ("  Stage Scorecard: {0} Total | {1} PASS | {2} WARN | {3} FAIL | {4} ORG_UPGRADE_REQUIRED" -f $stChecks.Count, $stPass, $stWarn, $stFail, $stOrg) -ForegroundColor Cyan
    Write-Host "------------------------------------------------------------------------------------------------" -ForegroundColor DarkCyan

    foreach ($c in $stChecks) {
        $vColor = switch ($c.verdict) {
            'PASS'                 { 'Green' }
            'WARN'                 { 'Yellow' }
            'ORG_UPGRADE_REQUIRED' { 'Magenta' }
            default                { 'Red' }
        }
        $navInfo = if ($c.nav_path) { " [$($c.nav_path)]" } else { "" }
        Write-Host ("  [{0,-20}] {1,-10} | {2,-20} | {3}{4}" -f $c.verdict, $c.check_id, $c.pillar, $c.control_name, $navInfo) -ForegroundColor $vColor
        if ($c.verdict -ne 'PASS') {
            Write-Host ("     • Current State : {0}" -f $c.current_state) -ForegroundColor Gray
            Write-Host ("     • What's Missing: {0}" -f $c.what_is_missing) -ForegroundColor Yellow
            Write-Host ("     • Action Needed : {0}" -f $c.feedback_and_remediation) -ForegroundColor White
            Write-Host ("     • CLI / IaC Fix : {0}" -f $c.cli_or_iac_fix) -ForegroundColor DarkCyan
        }
    }
}

Write-Host "`n╔══════════════════════════════════════════════════════════════════════════════════════════════╗" -ForegroundColor Green
Write-Host ("║ FINAL SCORECARD: {0,-42} Overall WAF Score: {1,5}%       ║" -f $fullReport.full_name, $fullReport.summary.overall_well_architected_score_percent) -ForegroundColor Green
Write-Host ("║ Total Controls: {0,2} | PASS: {1,2} | WARN: {2,2} | FAIL: {3,2} | ORG_UPGRADE_REQUIRED: {4,2}              ║" -f $fullReport.summary.total_controls, $fullReport.summary.passed, $fullReport.summary.warnings, $fullReport.summary.failed, $fullReport.summary.org_upgrade_required) -ForegroundColor Green
Write-Host "╚══════════════════════════════════════════════════════════════════════════════════════════════╝" -ForegroundColor Green

Write-Host "`nGenerated Customer-Shareable Reports in '$OutDir':" -ForegroundColor Cyan
$summaryObj.outputs.PSObject.Properties | ForEach-Object {
    Write-Host ("  - {0,-10}: {1}" -f $_.Name, $_.Value) -ForegroundColor White
}
Write-Host "  - excel_cloud: https://microsofteur-my.sharepoint.com/personal/pavleenbali_microsoft_com/_layouts/15/Doc.aspx?sourcedoc=%7B93479D67-536E-469C-B114-B936055250AC%7D&file=GitHub%20Governance%20and%20Well-Architected%20Assessment.xlsx&action=default&mobileredirect=true" -ForegroundColor White
