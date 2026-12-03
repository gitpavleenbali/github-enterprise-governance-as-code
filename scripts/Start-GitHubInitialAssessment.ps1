#Requires -Version 7.0
<#
.SYNOPSIS
    End-to-End Self-Guiding GitHub Enterprise, AI Controls, Organization & Repository Initial Assessment Wizard.
.DESCRIPTION
    100% Self-Service, Zero-Password PowerShell Assessment Wizard for Enterprise Owners, Organization Owners,
    and Platform Engineers.

    WHAT THIS WIZARD DOES AUTOMATICALLY:
    1. Stage 0A — Self-Guiding Dependency & Prerequisite Bootstrapper:
       - Checks for Git, GitHub CLI (`gh`), Python 3.11+, and local `.venv` packages (`PyYAML`, `jsonschema`, `requests`).
       - If any requirement is missing, prompts for `[Y/n]` approval in the terminal and installs/builds it automatically.
    2. Stage 0B — Zero-Password GitHub Browser Sign-In & Auto-Discovery:
       - Never asks you to type a password, token, or username into the script.
       - Launches the official GitHub Browser Sign-In Window (`gh auth login --web`) when needed (or when `-InteractiveLogin` is passed).
       - Automatically discovers your signed-in GitHub identity (`/user`), Organizations (`/user/orgs`), and target Repository (`git remote` or `/user/repos`).
    3. Stages 1–5 — 50-Control Live GitHub Well-Architected & Zero Trust Assessment:
       - Stage 1: Enterprise Settings, Policies, Security & Billing/Licensing (AI Credits, ULBs, Cost Centers)
       - Stage 2: Enterprise AI Controls (Cloud Agent, Remote/Partner Agents, Custom Agents, Agentic Workflows `gh-aw`, Models, Spark, MCP)
       - Stage 3: Organization Settings & `.github-private` GitOps Policy Service Bundle
       - Stage 4: Live Repository Settings & `.github/` GitOps Policy Service (`acl`, `compliance`, `policies`)
       - Stage 5: Ephemeral ARC on Private AKS, Microsoft Agent 365 Observability & Azure SRE Agent
    4. Dual Output — Live Terminal Tables + Permanent Record Files on Disk:
       - Prints formatted Stage-by-Stage tables and remediation commands in the terminal.
       - Saves permanent records that persist across terminal sessions:
         * `docs/assessment/well-architected-assessment.html` (Interactive Executive HTML Dashboard)
         * `docs/assessment/well-architected-assessment.md`   (Permanent Markdown Assessment Record)
         * `docs/assessment/well-architected-assessment.csv`  (Excel-ready UTF-8 BOM Spreadsheet)
         * `docs/assessment/well-architected-assessment.json` (Structured JSON Record)
         * `docs/assessment/history/assessment-<owner>-<repo>-<timestamp>.{html,md}` (Timestamped Audit Trail)
#>
[CmdletBinding()]
param(
    [string]$Owner      = '',
    [string]$Repo       = '',
    [string]$Enterprise = 'enterprise-platform',
    [string]$Hostname   = 'github.com',
    [string]$OutDir     = 'docs/assessment',
    [switch]$InteractiveLogin,
    [switch]$AutoApprove,
    [switch]$OpenHtmlReport,
    [switch]$NoBrowser,
    [switch]$OfflineMock
)

$ErrorActionPreference = 'Stop'
$repoRoot = if (Test-Path (Join-Path $PSScriptRoot 'config\enterprise.yaml')) {
    $PSScriptRoot
} else {
    Split-Path -Parent $PSScriptRoot
}

$isInteractiveSession = [Environment]::UserInteractive -and (-not $env:CI) -and (-not $env:GITHUB_ACTIONS) -and (-not $AutoApprove)

function Read-HostApproval {
    param(
        [string]$PromptMessage,
        [bool]$DefaultYes = $true
    )
    if (-not $isInteractiveSession) {
        Write-Host "  [Auto-Approved] $PromptMessage -> YES" -ForegroundColor DarkGreen
        return $true
    }
    $suffix = if ($DefaultYes) { "[Y/n]" } else { "[y/N]" }
    $reply = Read-Host "  ? $PromptMessage $suffix"
    if ([string]::IsNullOrWhiteSpace($reply)) { return $DefaultYes }
    return ($reply.Trim() -match '^(y|yes)$')
}

function Refresh-ProcessPath {
    if ($IsWindows) {
        $machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
        $userPath    = [Environment]::GetEnvironmentVariable('Path', 'User')
        $env:PATH    = "$userPath;$machinePath"
    }
}

function Install-ToolCrossPlatform {
    param(
        [string]$ToolDisplayName,
        [string]$WingetId,
        [string]$BrewFormula,
        [string]$AptPackage
    )
    Write-Host "  -> Installing $ToolDisplayName..." -ForegroundColor Cyan
    if ($IsWindows -and (Get-Command winget -ErrorAction SilentlyContinue)) {
        & winget install --id $WingetId -e --source winget --accept-source-agreements --accept-package-agreements
        Refresh-ProcessPath
    } elseif ($IsMacOS -and (Get-Command brew -ErrorAction SilentlyContinue)) {
        & brew install $BrewFormula
    } elseif ($IsLinux -and (Get-Command sudo -ErrorAction SilentlyContinue)) {
        & sudo apt-get update -y
        & sudo apt-get install -y $AptPackage
    } else {
        throw "Automatic installer (winget/brew/apt) not found for $ToolDisplayName. Please install $ToolDisplayName and re-run."
    }
}

Write-Host "`n╔══════════════════════════════════════════════════════════════════════════════════════════════╗" -ForegroundColor Cyan
Write-Host "║   GITHUB ENTERPRISE, AI CONTROLS, ORGANIZATION & REPOSITORY — INITIAL ASSESSMENT WIZARD     ║" -ForegroundColor Cyan
Write-Host "║   Self-Guiding End-to-End Assessment | GitHub Well-Architected & Microsoft Zero Trust       ║" -ForegroundColor Cyan
Write-Host "╚══════════════════════════════════════════════════════════════════════════════════════════════╝" -ForegroundColor Cyan

# =============================================================================
# STAGE 0A: SELF-GUIDING DEPENDENCY & PREREQUISITE CHECK + AUTO-BUILDER
# =============================================================================
Write-Host "`n▶ STAGE 0A: Self-Guiding Dependency & Prerequisite Verification" -ForegroundColor Yellow

# 1. Verify Git
if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    Write-Warning "  [MISSING] Git CLI ('git') is not installed."
    if (Read-HostApproval -PromptMessage "Install Git automatically now?" -DefaultYes $true) {
        Install-ToolCrossPlatform -ToolDisplayName "Git CLI" -WingetId "Git.Git" -BrewFormula "git" -AptPackage "git"
    } else {
        throw "Git CLI is required to continue."
    }
}
Write-Host "  [OK] Git CLI detected       : $((& git --version) -join '')" -ForegroundColor Green

# 2. Verify GitHub CLI (gh)
if (-not (Get-Command gh -ErrorAction SilentlyContinue)) {
    Write-Warning "  [MISSING] GitHub CLI ('gh') is not installed (needed for zero-password browser sign-in)."
    if (Read-HostApproval -PromptMessage "Install GitHub CLI ('gh') automatically now?" -DefaultYes $true) {
        Install-ToolCrossPlatform -ToolDisplayName "GitHub CLI (gh)" -WingetId "GitHub.cli" -BrewFormula "gh" -AptPackage "gh"
    } else {
        throw "GitHub CLI (gh) is required for browser sign-in."
    }
}
Write-Host "  [OK] GitHub CLI detected    : $((& gh --version | Select-Object -First 1))" -ForegroundColor Green

# 3. Verify Python 3.11+ & Virtual Environment (.venv) + Required Packages
$venvPython = if ($IsWindows) {
    Join-Path $repoRoot '.venv\Scripts\python.exe'
} else {
    Join-Path $repoRoot '.venv/bin/python'
}

if (-not (Test-Path $venvPython) -and -not (Get-Command python -ErrorAction SilentlyContinue) -and -not (Get-Command python3 -ErrorAction SilentlyContinue)) {
    Write-Warning "  [MISSING] Python 3.11+ is not installed."
    if (Read-HostApproval -PromptMessage "Install Python 3.12 automatically now?" -DefaultYes $true) {
        Install-ToolCrossPlatform -ToolDisplayName "Python 3.12" -WingetId "Python.Python.3.12" -BrewFormula "python@3.12" -AptPackage "python3 python3-venv python3-pip"
    } else {
        throw "Python 3.11+ is required to run the 50-control assessment engine."
    }
}

$sysPython = if (Test-Path $venvPython) {
    $venvPython
} elseif (Get-Command python -ErrorAction SilentlyContinue) {
    (Get-Command python).Source
} else {
    (Get-Command python3).Source
}

# Check if PyYAML, jsonschema, and requests are importable
$depsReady = $false
if (Test-Path $venvPython) {
    & $venvPython -c "import yaml, jsonschema, requests" 2>$null
    if ($LASTEXITCODE -eq 0) { $depsReady = $true }
} else {
    & $sysPython -c "import yaml, jsonschema, requests" 2>$null
    if ($LASTEXITCODE -eq 0) { $depsReady = $true }
}

if (-not $depsReady) {
    Write-Warning "  [MISSING] Python virtual environment (.venv) or packages (PyYAML, jsonschema, requests) need to be built."
    if (Read-HostApproval -PromptMessage "Build local '.venv' and install required assessment packages now?" -DefaultYes $true) {
        if (-not (Test-Path $venvPython)) {
            Write-Host "  -> Creating virtual environment at .venv..." -ForegroundColor Cyan
            & $sysPython -m venv (Join-Path $repoRoot '.venv')
        }
        Write-Host "  -> Installing PyYAML, jsonschema, requests & gh_governance package..." -ForegroundColor Cyan
        & $venvPython -m pip install --quiet --upgrade pip PyYAML jsonschema requests -e $repoRoot
        Write-Host "  [OK] Virtual environment (.venv) and dependencies built successfully." -ForegroundColor Green
    } else {
        throw "Assessment dependencies were not installed."
    }
} else {
    Write-Host "  [OK] Python & packages ready: $sysPython (PyYAML, jsonschema, requests)" -ForegroundColor Green
}

$pythonExe = if (Test-Path $venvPython) { $venvPython } else { $sysPython }

# =============================================================================
# STAGE 0B: ZERO-PASSWORD GITHUB BROWSER SIGN-IN & AUTO-DISCOVERY
# =============================================================================
Write-Host "`n▶ STAGE 0B: Zero-Password GitHub Browser Sign-In & Automatic Scope Discovery" -ForegroundColor Yellow

$activeAccount = "offline-mock"
$discoveredOrgs = @()

# Detect default Owner/Repo from current git remote if not explicitly passed
$gitRemoteOwner = 'gitpavleenbali'
$gitRemoteRepo  = 'github-enterprise-governance-as-code'
try {
    $remoteUrl = (& git -C $repoRoot remote get-url origin 2>$null)
    if ($remoteUrl -match 'github[^/:]*[:/](?<o>[^/]+)/(?<r>[^/.]+)(?:\.git)?$') {
        $gitRemoteOwner = $Matches['o']
        $gitRemoteRepo  = $Matches['r']
    }
} catch {}

if (-not $OfflineMock) {
    # Clear stale environment tokens so keyring/browser OAuth token is authoritative
    Remove-Item Env:GH_TOKEN -ErrorAction SilentlyContinue
    Remove-Item Env:GITHUB_TOKEN -ErrorAction SilentlyContinue

    $targetSwitchUser = if (-not [string]::IsNullOrWhiteSpace($Owner)) { $Owner } else { $gitRemoteOwner }
    try {
        & gh auth switch --hostname $Hostname --user $targetSwitchUser 2>$null | Out-Null
    } catch {}

    $liveToken = (& gh auth token --hostname $Hostname --user $targetSwitchUser 2>$null)
    if ([string]::IsNullOrWhiteSpace($liveToken)) {
        $liveToken = (& gh auth token --hostname $Hostname 2>$null)
    }

    if ($InteractiveLogin -or [string]::IsNullOrWhiteSpace($liveToken)) {
        if ([string]::IsNullOrWhiteSpace($liveToken)) {
            Write-Warning "  No active GitHub sign-in session found for $Hostname."
        }
        $launchBrowserAuth = if ($InteractiveLogin) {
            $true
        } else {
            Read-HostApproval -PromptMessage "Open the GitHub Browser Sign-In window now (no password typing required)?" -DefaultYes $true
        }

        if ($launchBrowserAuth) {
            Write-Host "  -> Opening GitHub Browser Sign-In window (gh auth login --web)..." -ForegroundColor Cyan
            Write-Host "     Complete the one-time browser prompt; this script will continue automatically." -ForegroundColor Gray
            & gh auth login --hostname $Hostname --git-protocol https --web -s "repo,read:org,workflow"
            $liveToken = (& gh auth token --hostname $Hostname 2>$null)
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($liveToken)) {
        $env:GITHUB_FINE_GRAINED_TOKEN = $liveToken.Trim()
        $headers = @{
            'Authorization'        = "Bearer $($liveToken.Trim())"
            'Accept'               = 'application/vnd.github+json'
            'X-GitHub-Api-Version' = '2026-03-10'
            'User-Agent'           = 'GitHub-Enterprise-Governance-Assessment-Wizard/2.0'
        }
        try {
            $userObj = Invoke-RestMethod -Method Get -Uri "https://api.github.com/user" -Headers $headers -TimeoutSec 15
            $activeAccount = $userObj.login
        } catch {
            $activeAccount = $targetSwitchUser
        }

        try {
            $orgsResp = Invoke-RestMethod -Method Get -Uri "https://api.github.com/user/orgs?per_page=25" -Headers $headers -TimeoutSec 15
            if ($orgsResp) {
                $discoveredOrgs = @($orgsResp | ForEach-Object { $_.login })
            }
        } catch {}

        # Auto-discover or interactively select the customer's OWN Organization/Account and Repository
        if ([string]::IsNullOrWhiteSpace($Owner)) {
            $candidateOwners = @($activeAccount) + @($discoveredOrgs | Where-Object { $_ -ne $activeAccount })
            if ($isInteractiveSession -and $candidateOwners.Count -gt 0) {
                Write-Host "`n  Discovered GitHub Accounts / Organizations for '$activeAccount':" -ForegroundColor Cyan
                for ($i = 0; $i -lt $candidateOwners.Count; $i++) {
                    $tag = if ($i -eq 0) { "Signed-in Account (Default)" } else { "GitHub Organization" }
                    Write-Host ("    [{0}] {1} ({2})" -f ($i + 1), $candidateOwners[$i], $tag) -ForegroundColor White
                }
                $ownerChoice = Read-Host "  ? Select number [1-$($candidateOwners.Count)] or type Organization/Owner name [Press Enter for '$($candidateOwners[0])']"
                if ([string]::IsNullOrWhiteSpace($ownerChoice)) {
                    $Owner = $candidateOwners[0]
                } elseif ($ownerChoice -match '^\d+$' -and [int]$ownerChoice -ge 1 -and [int]$ownerChoice -le $candidateOwners.Count) {
                    $Owner = $candidateOwners[[int]$ownerChoice - 1]
                } else {
                    $Owner = $ownerChoice.Trim()
                }
            } else {
                $Owner = if ($activeAccount -and $activeAccount -ne 'offline-mock') { $activeAccount } else { $gitRemoteOwner }
            }
        }

        if ([string]::IsNullOrWhiteSpace($Repo)) {
            $discoveredRepos = @()
            try {
                $repoEndpoint = if ($discoveredOrgs -contains $Owner) {
                    "https://api.github.com/orgs/$Owner/repos?sort=updated&per_page=10"
                } else {
                    "https://api.github.com/users/$Owner/repos?sort=updated&per_page=10"
                }
                $reposResp = Invoke-RestMethod -Method Get -Uri $repoEndpoint -Headers $headers -TimeoutSec 15
                if ($reposResp) {
                    $discoveredRepos = @($reposResp | ForEach-Object { $_.name })
                }
            } catch {}

            $defaultCandidateRepo = if ($discoveredRepos -contains $gitRemoteRepo) {
                $gitRemoteRepo
            } elseif ($discoveredRepos.Count -gt 0) {
                $discoveredRepos[0]
            } else {
                $gitRemoteRepo
            }

            if ($isInteractiveSession -and $discoveredRepos.Count -gt 0) {
                Write-Host "`n  Discovered Repositories under '$Owner':" -ForegroundColor Cyan
                for ($j = 0; $j -lt $discoveredRepos.Count; $j++) {
                    Write-Host ("    [{0}] {1}/{2}" -f ($j + 1), $Owner, $discoveredRepos[$j]) -ForegroundColor White
                }
                $repoChoice = Read-Host "  ? Select number [1-$($discoveredRepos.Count)] or type Repository name [Press Enter for '$defaultCandidateRepo']"
                if ([string]::IsNullOrWhiteSpace($repoChoice)) {
                    $Repo = $defaultCandidateRepo
                } elseif ($repoChoice -match '^\d+$' -and [int]$repoChoice -ge 1 -and [int]$repoChoice -le $discoveredRepos.Count) {
                    $Repo = $discoveredRepos[[int]$repoChoice - 1]
                } else {
                    $Repo = $repoChoice.Trim()
                }
            } else {
                $Repo = $defaultCandidateRepo
            }
        }

        Write-Host "  [OK] Signed in via GitHub OAuth : $activeAccount (Zero password/token stored in script)" -ForegroundColor Green
        $orgsText = if ($discoveredOrgs.Count -gt 0) { $discoveredOrgs -join ', ' } else { "None (Personal User Account '$activeAccount')" }
        Write-Host "  [OK] Discovered Organizations   : $orgsText" -ForegroundColor Green
        Write-Host "  [OK] Target Enterprise Baseline : $Enterprise" -ForegroundColor Green
        Write-Host "  [OK] Target Owner / Org         : $Owner" -ForegroundColor Green
        Write-Host "  [OK] Target Repository          : $Owner/$Repo" -ForegroundColor Green
    } else {
        Write-Warning "  No live GitHub token available; running against recorded reference snapshot."
        if ([string]::IsNullOrWhiteSpace($Owner)) { $Owner = $gitRemoteOwner }
        if ([string]::IsNullOrWhiteSpace($Repo))  { $Repo  = $gitRemoteRepo }
        $OfflineMock = $true
    }
} else {
    if ([string]::IsNullOrWhiteSpace($Owner)) { $Owner = $gitRemoteOwner }
    if ([string]::IsNullOrWhiteSpace($Repo))  { $Repo  = $gitRemoteRepo }
    Write-Host "  [OK] Running in Offline Reference Snapshot Mode for $Owner/$Repo" -ForegroundColor Cyan
}

# =============================================================================
# STAGES 1–5: EXECUTE 50-CONTROL WELL-ARCHITECTED & ZERO TRUST ENGINE
# =============================================================================
$env:PYTHONPATH = Join-Path $repoRoot 'src'
$resolvedOutDir = Join-Path $repoRoot $OutDir

$cliArgs = @(
    '-m', 'gh_governance.cli',
    '--config-dir', (Join-Path $repoRoot 'config'),
    'waf-assess',
    '--owner', $Owner,
    '--repo', $Repo,
    '--out-dir', $resolvedOutDir
)
if ($OfflineMock) { $cliArgs += '--mock' }

$jsonOut = & $pythonExe @cliArgs
$summaryObj = $jsonOut | ConvertFrom-Json
$fullReportPath = Join-Path $resolvedOutDir "well-architected-assessment.json"
$fullReport = Get-Content $fullReportPath -Raw | ConvertFrom-Json

# Save timestamped historical copies so records persist across future runs and terminal sessions
$historyDir = Join-Path $resolvedOutDir "history"
if (-not (Test-Path $historyDir)) {
    New-Item -ItemType Directory -Path $historyDir -Force | Out-Null
}
$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmssZ')
$safeSlug = ("$Owner-$Repo" -replace '[^a-zA-Z0-9_-]', '_')
$histHtml = Join-Path $historyDir "assessment-$safeSlug-$stamp.html"
$histMd   = Join-Path $historyDir "assessment-$safeSlug-$stamp.md"
Copy-Item -Path (Join-Path $resolvedOutDir "well-architected-assessment.html") -Destination $histHtml -Force
Copy-Item -Path (Join-Path $resolvedOutDir "well-architected-assessment.md")   -Destination $histMd   -Force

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

# Print Executive Stage-by-Stage Summary Table in Terminal
Write-Host "`n▶ EXECUTIVE STAGE-BY-STAGE SUMMARY TABLE" -ForegroundColor Yellow
$stageSummaryRows = foreach ($stageGroup in $stages) {
    $stChecks = $stageGroup.Group
    $p = @($stChecks | Where-Object { $_.verdict -eq 'PASS' }).Count
    $w = @($stChecks | Where-Object { $_.verdict -eq 'WARN' }).Count
    $f = @($stChecks | Where-Object { $_.verdict -eq 'FAIL' }).Count
    $o = @($stChecks | Where-Object { $_.verdict -eq 'ORG_UPGRADE_REQUIRED' }).Count
    $tot = $stChecks.Count
    $pct = [math]::Round((($p + (0.5 * ($w + $o))) / [math]::Max($tot, 1)) * 100, 1)
    [PSCustomObject]@{
        Stage        = $stageGroup.Name
        Total        = $tot
        PASS         = $p
        WARN         = $w
        FAIL         = $f
        ORG_UPGRADE  = $o
        ReadinessPct = "$pct%"
    }
}
$stageSummaryRows | Format-Table -AutoSize | Out-String | ForEach-Object { Write-Host $_.TrimEnd() -ForegroundColor White }

Write-Host "`n╔══════════════════════════════════════════════════════════════════════════════════════════════╗" -ForegroundColor Green
Write-Host ("║ FINAL SCORECARD: {0,-42} Overall WAF Score: {1,5}%       ║" -f $fullReport.full_name, $fullReport.summary.overall_well_architected_score_percent) -ForegroundColor Green
Write-Host ("║ Total Controls: {0,2} | PASS: {1,2} | WARN: {2,2} | FAIL: {3,2} | ORG_UPGRADE_REQUIRED: {4,2}              ║" -f $fullReport.summary.total_controls, $fullReport.summary.passed, $fullReport.summary.warnings, $fullReport.summary.failed, $fullReport.summary.org_upgrade_required) -ForegroundColor Green
Write-Host "╚══════════════════════════════════════════════════════════════════════════════════════════════╝" -ForegroundColor Green

Write-Host "`nPersistent Assessment Records Saved to Disk (remain available after terminal closes):" -ForegroundColor Cyan
$summaryObj.outputs.PSObject.Properties | ForEach-Object {
    Write-Host ("  - {0,-12}: {1}" -f $_.Name, $_.Value) -ForegroundColor White
}
Write-Host ("  - history_html: {0}" -f $histHtml) -ForegroundColor White
Write-Host ("  - history_md  : {0}" -f $histMd) -ForegroundColor White
Write-Host "  - live_pages  : https://gitpavleenbali.github.io/github-enterprise-governance-as-code/assessment/well-architected-assessment.html" -ForegroundColor White
Write-Host "  - excel_cloud : https://microsofteur-my.sharepoint.com/personal/pavleenbali_microsoft_com/_layouts/15/Doc.aspx?sourcedoc=%7B93479D67-536E-469C-B114-B936055250AC%7D&file=GitHub%20Governance%20and%20Well-Architected%20Assessment.xlsx&action=default&mobileredirect=true" -ForegroundColor White

$htmlReportFile = Join-Path $resolvedOutDir "well-architected-assessment.html"
if ($OpenHtmlReport -and (-not $NoBrowser) -and (Test-Path $htmlReportFile)) {
    Write-Host "`n  -> Opening interactive HTML Assessment Report in default browser..." -ForegroundColor Cyan
    Start-Process $htmlReportFile
} elseif ($isInteractiveSession -and (-not $NoBrowser) -and (Test-Path $htmlReportFile)) {
    if (Read-HostApproval -PromptMessage "Open the generated HTML Assessment Scorecard in your browser now?" -DefaultYes $true) {
        Start-Process $htmlReportFile
    }
}
