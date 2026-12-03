<#
.SYNOPSIS
    End-to-End Self-Guiding GitHub Enterprise, AI Controls, Organization & Repository Initial Assessment Wizard.
    Compatible with both Windows PowerShell 5.1 (powershell.exe) and PowerShell 7+ (pwsh).
.DESCRIPTION
    100% Self-Service, Zero-Password PowerShell Assessment Wizard for Enterprise Owners, Organization Owners,
    and Platform Engineers.

    WHAT THIS WIZARD DOES AUTOMATICALLY:
    1. Stage 0A — Self-Guiding Dependency & Prerequisite Bootstrapper:
       - Checks for Git, GitHub CLI (`gh`), Python 3.11+, and local `.venv` packages (`PyYAML`, `jsonschema`, `requests`, `openpyxl`).
       - If any requirement is missing, prompts for `[Y/n]` approval in the terminal and installs/builds it automatically.
    2. Stage 0B — Zero-Password GitHub Browser Sign-In & Auto-Discovery:
       - Never asks you to type a password, token, or username into the script.
       - Reuses an existing GitHub CLI session and launches the official Browser Sign-In Window (`gh auth login --web`) only when needed.
       - Detects Enterprise, Organization, and Repository admin roles, then selects the highest customer scope the current token can prove.
    3. Stages 1–3 — Live GitHub Settings Audit:
       - Stage 1 audits Enterprise settings and Enterprise AI controls.
       - Stage 2 audits Organization settings.
       - Stage 3 optionally audits Repository settings.
       - Source code, Git trees, policy files, and Azure resources are outside scope.
    4. Dual Output — Live Terminal Tables + Permanent Record Files on Disk:
       - Prints formatted Stage-by-Stage tables and remediation commands in the terminal.
       - Saves permanent records that persist across terminal sessions:
         * `docs/assessment/well-architected-assessment.html` (Interactive Executive HTML Dashboard)
         * `docs/assessment/well-architected-assessment.md`   (Permanent Markdown Assessment Record)
         * `docs/assessment/well-architected-assessment.csv`  (Excel-ready UTF-8 BOM Spreadsheet)
         * `docs/assessment/well-architected-assessment.xlsx` (Prefilled Excel Assessment Workbook)
         * `docs/assessment/well-architected-assessment.json` (Structured JSON Record)
         * `docs/assessment/history/assessment-<owner>-<repo>-<timestamp>.{html,md}` (Timestamped Audit Trail)
#>
[CmdletBinding()]
param(
    [string]$Owner      = '',
    [string]$Repo       = '',
    [string]$Enterprise = '',
    [string]$Hostname   = 'github.com',
    [string]$OutDir     = 'docs/assessment',
    [switch]$InteractiveLogin,
    [switch]$PromptForScope,
    [switch]$SkipRepositoryAssessment,
    [switch]$AutoApprove,
    [switch]$OpenHtmlReport,
    [switch]$NoBrowser,
    [switch]$OfflineMock
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$isWin   = ($PSVersionTable.PSVersion.Major -lt 6) -or ([bool]$IsWindows)
$isMac   = ($PSVersionTable.PSVersion.Major -ge 6) -and ([bool]$IsMacOS)
$isLin   = ($PSVersionTable.PSVersion.Major -ge 6) -and ([bool]$IsLinux)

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

function Show-AssessmentStageGate {
    param(
        [string]$Stage,
        [string]$Title,
        [string[]]$Checks,
        [string[]]$Evidence,
        [string[]]$Files
    )

    Write-Host "`n------------------------------------------------------------------------------------------------" -ForegroundColor DarkCyan
    Write-Host (">> {0}: {1}" -f $Stage, $Title) -ForegroundColor Yellow
    Write-Host "  What this stage will check:" -ForegroundColor Cyan
    foreach ($item in $Checks) {
        Write-Host ("    - {0}" -f $item) -ForegroundColor White
    }
    Write-Host "  Live API / evidence used:" -ForegroundColor Magenta
    foreach ($item in $Evidence) {
        Write-Host ("    - {0}" -f $item) -ForegroundColor Gray
    }
    Write-Host "  Code path / file called:" -ForegroundColor Blue
    foreach ($item in $Files) {
        Write-Host ("    - {0}" -f $item) -ForegroundColor DarkCyan
    }
    Write-Host "  How results are handled:" -ForegroundColor Green
    Write-Host "    - Accessible live evidence is evaluated as PASS, WARN, or FAIL." -ForegroundColor Gray
    Write-Host "    - Missing permissions, skipped scopes, and unsupported APIs become NOT_ASSESSED." -ForegroundColor Gray
    Write-Host "    - This assessment never substitutes this project's local YAML as customer evidence." -ForegroundColor Gray

    if (-not (Read-HostApproval -PromptMessage "Press Enter to continue with ${Stage}" -DefaultYes $true)) {
        throw "Assessment cancelled by the user before $Stage."
    }
}

function Refresh-ProcessPath {
    if ($isWin) {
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
    if ($isWin -and (Get-Command winget -ErrorAction SilentlyContinue)) {
        & winget install --id $WingetId -e --source winget --accept-source-agreements --accept-package-agreements
        Refresh-ProcessPath
    } elseif ($isMac -and (Get-Command brew -ErrorAction SilentlyContinue)) {
        & brew install $BrewFormula
    } elseif ($isLin -and (Get-Command sudo -ErrorAction SilentlyContinue)) {
        & sudo apt-get update -y
        & sudo apt-get install -y $AptPackage
    } else {
        throw "Automatic installer (winget/brew/apt) not found for $ToolDisplayName. Please install $ToolDisplayName and re-run."
    }
}

function Invoke-NativeWithSpinner {
    param(
        [string]$Executable,
        [string[]]$Arguments,
        [string]$Activity,
        [string[]]$StatusMessages = @(
            'Querying live GitHub REST APIs',
            'Evaluating governance settings and verdicts',
            'Compiling assessment evidence'
        )
    )

    $job = Start-Job -ScriptBlock {
        param($NativeExecutable, $NativeArguments, $PythonPath, $Token)
        $env:PYTHONPATH = $PythonPath
        if (-not [string]::IsNullOrWhiteSpace($Token)) {
            $env:GITHUB_FINE_GRAINED_TOKEN = $Token
        }
        & $NativeExecutable @NativeArguments
        if ($LASTEXITCODE -ne 0) {
            throw "Assessment engine exited with code $LASTEXITCODE."
        }
    } -ArgumentList $Executable, (,$Arguments), $env:PYTHONPATH, $env:GITHUB_FINE_GRAINED_TOKEN

    $frames = @('|', '/', '-', '\')
    $frameIndex = 0
    $startedAt = Get-Date
    $maxLineWidth = 100

    try {
        while ((Get-Job -Id $job.Id).State -in @('NotStarted', 'Running')) {
            $elapsedSeconds = ((Get-Date) - $startedAt).TotalSeconds
            $statusIndex = [Math]::Min([int]($elapsedSeconds / 1.5), $StatusMessages.Count - 1)
            $rawText = ("  [{0}] {1}: {2}" -f $frames[$frameIndex % $frames.Count], $Activity, $StatusMessages[$statusIndex])
            if ($rawText.Length -gt $maxLineWidth) { $maxLineWidth = $rawText.Length }
            Write-Host ("`r" + $rawText.PadRight($maxLineWidth)) -NoNewline -ForegroundColor Cyan
            $frameIndex++
            Start-Sleep -Milliseconds 100
        }

        $completedJob = Get-Job -Id $job.Id
        $elapsed = ((Get-Date) - $startedAt).TotalSeconds
        if ($completedJob.State -ne 'Completed') {
            $failText = ("  [FAILED] {0} failed after {1:n1}s." -f $Activity, $elapsed)
            Write-Host ("`r" + $failText.PadRight($maxLineWidth)) -ForegroundColor Red
            $reason = if ($completedJob.ChildJobs[0].JobStateInfo.Reason) {
                $completedJob.ChildJobs[0].JobStateInfo.Reason.Message
            } else {
                "Unknown background job failure."
            }
            $jobOutput = @(Receive-Job -Job $completedJob -ErrorAction SilentlyContinue)
            if ($jobOutput.Count -gt 0) {
                $jobOutput | ForEach-Object { Write-Host "  $_" -ForegroundColor DarkRed }
            }
            throw "$Activity failed: $reason"
        }
        $doneText = ("  [OK] {0} completed in {1:n1}s." -f $Activity, $elapsed)
        Write-Host ("`r" + $doneText.PadRight($maxLineWidth)) -ForegroundColor Green
        $output = @(Receive-Job -Job $completedJob)
        return $output
    } finally {
        Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
    }
}

function Write-StageFindings {
    param(
        [string]$StageTitle,
        [object[]]$StageChecks
    )

    $stPass = @($StageChecks | Where-Object { $_.verdict -eq 'PASS' }).Count
    $stWarn = @($StageChecks | Where-Object { $_.verdict -eq 'WARN' }).Count
    $stFail = @($StageChecks | Where-Object { $_.verdict -eq 'FAIL' }).Count
    $stNA   = @($StageChecks | Where-Object { $_.verdict -eq 'NOT_ASSESSED' }).Count
    $stOrg  = @($StageChecks | Where-Object { $_.verdict -eq 'ORG_UPGRADE_REQUIRED' }).Count

    Write-Host "`n  +--------------------------------------------------------------------------------------------+" -ForegroundColor DarkCyan
    Write-Host ("  | RESULTS: {0,-81} |" -f $StageTitle) -ForegroundColor Yellow
    Write-Host ("  | Controls: {0,2} | PASS: {1,2} | WARN: {2,2} | FAIL: {3,2} | NOT_ASSESSED: {4,2} | ORG_UPGRADE: {5,2}      |" -f $StageChecks.Count, $stPass, $stWarn, $stFail, $stNA, $stOrg) -ForegroundColor Cyan
    Write-Host "  +--------------------------------------------------------------------------------------------+" -ForegroundColor DarkCyan

    foreach ($c in $StageChecks) {
        $vColor = switch ($c.verdict) {
            'PASS'                 { 'Green' }
            'WARN'                 { 'Yellow' }
            'CONFIG_READY'         { 'Blue' }
            'NOT_ASSESSED'         { 'DarkGray' }
            'ORG_UPGRADE_REQUIRED' { 'Magenta' }
            default                { 'Red' }
        }
        $navInfo = if ($c.nav_path) { " [$($c.nav_path)]" } else { "" }
        Write-Host ("  [{0,-20}] {1,-10} | {2,-20} | {3}{4}" -f $c.verdict, $c.check_id, $c.pillar, $c.control_name, $navInfo) -ForegroundColor $vColor
        if ($c.verdict -ne 'PASS') {
            Write-Host ("     * Current State : {0}" -f $c.current_state) -ForegroundColor Gray
            Write-Host ("     * Gap / Reason  : {0}" -f $c.what_is_missing) -ForegroundColor Yellow
            if ($c.verdict -in @('FAIL', 'WARN')) {
                Write-Host ("     * Action Needed : {0}" -f $c.feedback_and_remediation) -ForegroundColor White
                Write-Host ("     * CLI / Fix     : {0}" -f $c.cli_or_iac_fix) -ForegroundColor DarkCyan
            }
        }
    }
}

Write-Host "`n==============================================================================================" -ForegroundColor Cyan
Write-Host "|   GITHUB ENTERPRISE, AI CONTROLS, ORGANIZATION & REPOSITORY - INITIAL ASSESSMENT WIZARD    |" -ForegroundColor Cyan
Write-Host "|   Self-Guiding End-to-End Assessment | GitHub Well-Architected & Microsoft Zero Trust      |" -ForegroundColor Cyan
Write-Host "==============================================================================================" -ForegroundColor Cyan

# =============================================================================
# STAGE 0A: SELF-GUIDING DEPENDENCY & PREREQUISITE CHECK + AUTO-BUILDER
# =============================================================================
Write-Host "`n>> STAGE 0A: Self-Guiding Dependency & Prerequisite Verification" -ForegroundColor Yellow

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
$venvPython = if ($isWin) {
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

# Check if PyYAML, jsonschema, requests, and openpyxl are importable
$depsReady = $false
if (Test-Path $venvPython) {
    & $venvPython -c "import yaml, jsonschema, requests, openpyxl" 2>$null
    if ($LASTEXITCODE -eq 0) { $depsReady = $true }
} else {
    & $sysPython -c "import yaml, jsonschema, requests, openpyxl" 2>$null
    if ($LASTEXITCODE -eq 0) { $depsReady = $true }
}

if (-not $depsReady) {
    Write-Warning "  [MISSING] Python virtual environment (.venv) or packages (PyYAML, jsonschema, requests, openpyxl) need to be built."
    if (Read-HostApproval -PromptMessage "Build local '.venv' and install required assessment packages now?" -DefaultYes $true) {
        if (-not (Test-Path $venvPython)) {
            Write-Host "  -> Creating virtual environment at .venv..." -ForegroundColor Cyan
            & $sysPython -m venv (Join-Path $repoRoot '.venv')
        }
        Write-Host "  -> Installing PyYAML, jsonschema, requests, openpyxl & gh_governance package..." -ForegroundColor Cyan
        & $venvPython -m pip install --quiet --upgrade pip PyYAML jsonschema requests openpyxl -e $repoRoot
        Write-Host "  [OK] Virtual environment (.venv) and dependencies built successfully." -ForegroundColor Green
    } else {
        throw "Assessment dependencies were not installed."
    }
} else {
    Write-Host "  [OK] Python & packages ready: $sysPython (PyYAML, jsonschema, requests, openpyxl)" -ForegroundColor Green
}

$pythonExe = if (Test-Path $venvPython) { $venvPython } else { $sysPython }

# =============================================================================
# STAGE 0B: ZERO-PASSWORD GITHUB BROWSER SIGN-IN & AUTO-DISCOVERY
# =============================================================================
Write-Host "`n>> STAGE 0B: Zero-Password GitHub Browser Sign-In & Automatic Scope Discovery" -ForegroundColor Yellow

$activeAccount = "offline-mock"
$discoveredOrgs = @()

if (-not $OfflineMock) {
    # Clear stale environment tokens so keyring/browser OAuth token is authoritative
    Remove-Item Env:GH_TOKEN -ErrorAction SilentlyContinue
    Remove-Item Env:GITHUB_TOKEN -ErrorAction SilentlyContinue

    $liveToken = (& gh auth token --hostname $Hostname 2>$null)

    if ([string]::IsNullOrWhiteSpace($liveToken)) {
        Write-Warning "  No active GitHub sign-in session found for $Hostname."
        if (-not $isInteractiveSession -and -not $InteractiveLogin) {
            throw "No GitHub authentication is available. Re-run interactively with -InteractiveLogin."
        }
        $launchBrowserAuth = $InteractiveLogin -or (
            Read-HostApproval -PromptMessage "Open the GitHub Browser Sign-In window now?" -DefaultYes $true
        )

        if ($launchBrowserAuth) {
            Write-Host "  -> Opening GitHub Browser Sign-In window (gh auth login --web)..." -ForegroundColor Cyan
            Write-Host "     Complete the one-time browser prompt; this script will continue automatically." -ForegroundColor Gray
            & gh auth login --hostname $Hostname --git-protocol https --web -s "repo,read:org,admin:org,workflow,read:enterprise"
            $liveToken = (& gh auth token --hostname $Hostname 2>$null)
        }
    } elseif ($InteractiveLogin) {
        Write-Host "  [OK] Reusing existing GitHub CLI authentication (no browser login popup needed)." -ForegroundColor Green
    }

    if ([string]::IsNullOrWhiteSpace($liveToken)) {
        throw "GitHub Browser Sign-In did not produce a usable token."
    }

    $env:GITHUB_FINE_GRAINED_TOKEN = $liveToken.Trim()
    $headers = @{
        'Authorization'        = "Bearer $($liveToken.Trim())"
        'Accept'               = 'application/vnd.github+json'
        'X-GitHub-Api-Version' = '2026-03-10'
        'User-Agent'           = 'GitHub-Enterprise-Governance-Assessment-Wizard/3.0'
    }

    $userObj = Invoke-RestMethod -Method Get -Uri "https://api.github.com/user" -Headers $headers -TimeoutSec 15
    $activeAccount = $userObj.login
    $adminOrganizations = @()
    $memberOrganizations = @()
    $organizationQuery = @'
query {
  viewer {
    organizations(first: 100) {
      nodes {
        login
        viewerCanAdminister
      }
    }
  }
}
'@
    $organizationJson = (& gh api graphql -f query=$organizationQuery 2>$null) -join "`n"
    if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($organizationJson)) {
        $organizationResult = $organizationJson | ConvertFrom-Json
        $adminOrganizations = @(
            $organizationResult.data.viewer.organizations.nodes |
                Where-Object { $_.viewerCanAdminister -eq $true } |
                ForEach-Object { $_.login }
        )
        $memberOrganizations = @(
            $organizationResult.data.viewer.organizations.nodes |
                Where-Object { $_.viewerCanAdminister -ne $true } |
                ForEach-Object { $_.login }
        )
    } else {
        $membershipsResp = Invoke-RestMethod -Method Get -Uri "https://api.github.com/user/memberships/orgs?state=active&per_page=100" -Headers $headers -TimeoutSec 30
        $adminOrganizations = @(
            $membershipsResp |
                Where-Object { $_.role -eq 'admin' -and $_.state -eq 'active' } |
                ForEach-Object { $_.organization.login }
        )
        $memberOrganizations = @(
            $membershipsResp |
                Where-Object { $_.role -ne 'admin' -and $_.state -eq 'active' } |
                ForEach-Object { $_.organization.login }
        )
    }

    $userReposResp = Invoke-RestMethod -Method Get -Uri "https://api.github.com/user/repos?affiliation=owner,organization_member&visibility=all&per_page=100&sort=updated" -Headers $headers -TimeoutSec 30
    $adminRepositories = @($userReposResp | Where-Object { $_.permissions.admin -eq $true })

    $enterpriseCandidates = @()
    $enterpriseQuery = @'
query {
  viewer {
    enterprises(first: 100) {
      nodes {
        slug
        name
        viewerIsAdmin
      }
    }
  }
}
'@
    $enterpriseJson = (& gh api graphql -f query=$enterpriseQuery 2>$null) -join "`n"
    $enterpriseQueryExit = $LASTEXITCODE
    $global:LASTEXITCODE = 0
    if ($enterpriseQueryExit -eq 0 -and -not [string]::IsNullOrWhiteSpace($enterpriseJson)) {
        $enterpriseResult = $enterpriseJson | ConvertFrom-Json
        $enterpriseCandidates = @(
            $enterpriseResult.data.viewer.enterprises.nodes |
                Where-Object { $_.viewerIsAdmin -eq $true }
        )
    } else {
        Write-Host "  [INFO] Enterprise Admin scope was not detectable on current token (Stage 1 will note Enterprise requirements)." -ForegroundColor Yellow
        Write-Host "         Tip: run 'gh auth refresh -h $Hostname -s read:enterprise,admin:org' to unlock full Enterprise/Org admin APIs." -ForegroundColor DarkGray
    }

    if ([string]::IsNullOrWhiteSpace($Enterprise) -and -not [string]::IsNullOrWhiteSpace($env:GITHUB_ENTERPRISE_SLUG)) {
        $Enterprise = $env:GITHUB_ENTERPRISE_SLUG.Trim()
    }
    if ([string]::IsNullOrWhiteSpace($Enterprise) -and $enterpriseCandidates.Count -gt 0) {
        if ($enterpriseCandidates.Count -eq 1 -and -not $isInteractiveSession) {
            $Enterprise = $enterpriseCandidates[0].slug
        } elseif ($isInteractiveSession) {
            Write-Host "`n  Step 1/3 - Select GitHub Enterprise to audit for '$activeAccount':" -ForegroundColor Cyan
            Write-Host "    [0] Skip Enterprise audit" -ForegroundColor Yellow
            for ($e = 0; $e -lt $enterpriseCandidates.Count; $e++) {
                Write-Host ("    [{0}] {1} ({2})" -f ($e + 1), $enterpriseCandidates[$e].slug, $enterpriseCandidates[$e].name) -ForegroundColor White
            }
            $enterpriseChoice = Read-Host "  ? Select Enterprise [0-$($enterpriseCandidates.Count)] [Press Enter for [1] '$($enterpriseCandidates[0].slug)']"
            if ([string]::IsNullOrWhiteSpace($enterpriseChoice)) {
                $Enterprise = $enterpriseCandidates[0].slug
            } elseif ($enterpriseChoice -eq '0') {
                $Enterprise = ''
            } elseif ($enterpriseChoice -match '^\d+$' -and [int]$enterpriseChoice -ge 1 -and [int]$enterpriseChoice -le $enterpriseCandidates.Count) {
                $Enterprise = $enterpriseCandidates[[int]$enterpriseChoice - 1].slug
            } else {
                throw "A valid Enterprise selection (0-$($enterpriseCandidates.Count)) is required."
            }
        } else {
            throw "Multiple Enterprise admin scopes were detected. Pass -Enterprise <enterprise-slug>."
        }
    }

    $enterpriseOrgNames = $null
    if (-not [string]::IsNullOrWhiteSpace($Enterprise)) {
        try {
            $enterpriseOrgs = Invoke-RestMethod -Method Get -Uri "https://api.github.com/enterprises/$Enterprise/organizations?per_page=100" -Headers $headers -TimeoutSec 30
            $enterpriseOrgNames = @($enterpriseOrgs | ForEach-Object { $_.login })
        } catch {
            Write-Host "  [INFO] Enterprise '$Enterprise' organization list is unavailable with the current token." -ForegroundColor Yellow
        }
    }

    # Build role-aware Organization / Account choices strictly for the signed-in user
    $ownerChoices = @()
    $orgSourceList = if ($null -ne $enterpriseOrgNames) {
        @($adminOrganizations | Where-Object { $enterpriseOrgNames -contains $_ })
    } else {
        @($adminOrganizations)
    }
    foreach ($orgLogin in @($orgSourceList)) {
        if (-not [string]::IsNullOrWhiteSpace($orgLogin)) {
            $ownerChoices += [PSCustomObject]@{ Login = $orgLogin; Role = 'Organization Admin'; IsOrg = $true }
        }
    }
    foreach ($orgLogin in @($memberOrganizations)) {
        if (-not [string]::IsNullOrWhiteSpace($orgLogin) -and ($null -eq $enterpriseOrgNames -or $enterpriseOrgNames -contains $orgLogin)) {
            $ownerChoices += [PSCustomObject]@{ Login = $orgLogin; Role = 'Organization Member'; IsOrg = $true }
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($activeAccount)) {
        $ownerChoices += [PSCustomObject]@{ Login = $activeAccount; Role = 'Personal Account (Repo Admin)'; IsOrg = $false }
    }

    $organizationCandidates = @($ownerChoices | ForEach-Object { $_.Login })

    if ([string]::IsNullOrWhiteSpace($Owner)) {
        if ($ownerChoices.Count -eq 0) {
            throw "No accessible GitHub Organization or Personal Account scope was detected."
        } elseif ($isInteractiveSession) {
            Write-Host "`n  Step 2/3 - Select GitHub Organization or Account to audit for '$activeAccount':" -ForegroundColor Cyan
            for ($i = 0; $i -lt $ownerChoices.Count; $i++) {
                Write-Host ("    [{0}] {1} ({2})" -f ($i + 1), $ownerChoices[$i].Login, $ownerChoices[$i].Role) -ForegroundColor White
            }
            $ownerChoice = Read-Host "  ? Select Organization / Account [1-$($ownerChoices.Count)] [Press Enter for [1] '$($ownerChoices[0].Login)']"
            if ([string]::IsNullOrWhiteSpace($ownerChoice)) {
                $Owner = $ownerChoices[0].Login
            } elseif ($ownerChoice -match '^\d+$' -and [int]$ownerChoice -ge 1 -and [int]$ownerChoice -le $ownerChoices.Count) {
                $Owner = $ownerChoices[[int]$ownerChoice - 1].Login
            } else {
                throw "A valid Organization/Account selection (1-$($ownerChoices.Count)) is required."
            }
        } else {
            $Owner = $ownerChoices[0].Login
        }
    } elseif ($organizationCandidates -notcontains $Owner) {
        throw "Owner '$Owner' is not within the detected scope for '$activeAccount'."
    }

    if ($null -ne $enterpriseOrgNames -and ($adminOrganizations -contains $Owner -or $memberOrganizations -contains $Owner) -and $enterpriseOrgNames -notcontains $Owner) {
        throw "Organization '$Owner' does not belong to Enterprise '$Enterprise'."
    }

    if ($SkipRepositoryAssessment -and -not [string]::IsNullOrWhiteSpace($Repo)) {
        throw "Use either -Repo or -SkipRepositoryAssessment, not both."
    }

    $selectedIsOrg = ($adminOrganizations -contains $Owner) -or ($memberOrganizations -contains $Owner)

    if (-not $SkipRepositoryAssessment) {
        $repositoryCandidates = @()
        if ($selectedIsOrg) {
            $organizationRepositoriesQuery = @'
query($login: String!) {
  organization(login: $login) {
    repositories(first: 100, orderBy: {field: UPDATED_AT, direction: DESC}) {
      nodes {
        name
        visibility
        viewerPermission
        isArchived
      }
    }
  }
}
'@
            $organizationRepositoriesJson = (
                & gh api graphql -f query=$organizationRepositoriesQuery -F "login=$Owner" 2>$null
            ) -join "`n"
            if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($organizationRepositoriesJson)) {
                $organizationRepositoriesResult = $organizationRepositoriesJson | ConvertFrom-Json
                $repositoryCandidates = @(
                    $organizationRepositoriesResult.data.organization.repositories.nodes
                )
            }
        } else {
            # Strictly list ONLY repositories owned by this user account (never collaborator/external repos)
            $ownedReposResp = Invoke-RestMethod -Method Get -Uri "https://api.github.com/user/repos?affiliation=owner&visibility=all&sort=updated&per_page=100" -Headers $headers -TimeoutSec 30
            $repositoryCandidates = @(
                $ownedReposResp |
                    Where-Object { $_.owner.login -eq $Owner } |
                    ForEach-Object {
                        [PSCustomObject]@{
                            name       = $_.name
                            visibility = if ($_.visibility) { $_.visibility } elseif ($_.private) { 'private' } else { 'public' }
                            isArchived = [bool]$_.archived
                        }
                    }
            )
        }
        if ($repositoryCandidates.Count -eq 0) {
            try {
                $ownerMetadata = Invoke-RestMethod -Method Get -Uri "https://api.github.com/users/$Owner" -Headers $headers -TimeoutSec 15
                $repoListUri = if ($ownerMetadata.type -eq 'Organization') {
                    "https://api.github.com/orgs/$Owner/repos?type=all&sort=updated&per_page=100"
                } else {
                    "https://api.github.com/users/$Owner/repos?type=owner&sort=updated&per_page=100"
                }
                $reposResp = Invoke-RestMethod -Method Get -Uri $repoListUri -Headers $headers -TimeoutSec 30
                $repositoryCandidates = @($reposResp | Where-Object { $_.owner.login -eq $Owner })
            } catch {
                Write-Host "  [INFO] Repository choices could not be enumerated for '$Owner'. Repository assessment will be skipped unless -Repo is supplied." -ForegroundColor Yellow
                $repositoryCandidates = @()
            }
        }
        Write-Host ("  [OK] Repositories owned by '{0}': {1}" -f $Owner, $repositoryCandidates.Count) -ForegroundColor Green

        if ([string]::IsNullOrWhiteSpace($Repo) -and $isInteractiveSession) {
            Write-Host "`n  Step 3/3 - Optional Repository Settings Audit under '$Owner':" -ForegroundColor Cyan
            Write-Host "    [0] Skip repository assessment (audit Enterprise & Organization settings only)" -ForegroundColor Yellow
            for ($j = 0; $j -lt $repositoryCandidates.Count; $j++) {
                $visTag = if ($repositoryCandidates[$j].visibility) { " [$($repositoryCandidates[$j].visibility.ToString().ToLower())]" } else { '' }
                $archiveTag = if ($repositoryCandidates[$j].isArchived) { ' (archived)' } else { '' }
                Write-Host ("    [{0}] {1}{2}{3}" -f ($j + 1), $repositoryCandidates[$j].name, $visTag, $archiveTag) -ForegroundColor White
            }
            $repoChoice = Read-Host "  ? Select Repository [0-$($repositoryCandidates.Count)] [Press Enter to skip]"
            if ([string]::IsNullOrWhiteSpace($repoChoice) -or $repoChoice -eq '0') {
                $Repo = ''
            } elseif ($repoChoice -match '^\d+$' -and [int]$repoChoice -ge 1 -and [int]$repoChoice -le $repositoryCandidates.Count) {
                $Repo = $repositoryCandidates[[int]$repoChoice - 1].name
            } else {
                throw "A valid Repository selection or 0 to skip is required."
            }
        } elseif ([string]::IsNullOrWhiteSpace($Repo)) {
            $Repo = ''
        }
    } else {
        $Repo = ''
    }

    if (-not [string]::IsNullOrWhiteSpace($Repo)) {
        try {
            $repoValidation = Invoke-RestMethod -Method Get -Uri "https://api.github.com/repos/$Owner/$Repo" -Headers $headers -TimeoutSec 15
        } catch {
            throw "Repository '$Owner/$Repo' could not be read with the current login. Select another repository or press 0 to skip Stage 3."
        }
        if ($repoValidation.owner.login -ne $Owner) {
            throw "Repository scope validation failed for '$Owner/$Repo'."
        }
    }

    if ($null -ne $enterpriseOrgNames) {
        Write-Host "  [OK] Enterprise relationship validated: $Enterprise -> $Owner" -ForegroundColor Green
    }

    $detectedRole = if (-not [string]::IsNullOrWhiteSpace($Enterprise) -and $enterpriseCandidates.Count -gt 0) {
        'Enterprise Admin'
    } elseif ($adminOrganizations -contains $Owner) {
        'Organization Admin'
    } else {
        'Repository Admin'
    }
    Write-Host "  [OK] Signed in GitHub user       : $activeAccount" -ForegroundColor Green
    Write-Host "  [OK] Highest detected admin role : $detectedRole" -ForegroundColor Green
    Write-Host "  [OK] Customer Enterprise        : $(if ($Enterprise) { $Enterprise } else { 'Not detected (Enterprise controls will be NOT_ASSESSED)' })" -ForegroundColor Green
    Write-Host "  [OK] Customer Organization      : $Owner" -ForegroundColor Green
    $selectedRepositoryDisplay = if ($Repo) { "$Owner/$Repo" } else { 'Skipped by user' }
    Write-Host "  [OK] Customer Repository        : $selectedRepositoryDisplay" -ForegroundColor Green
} else {
    if ([string]::IsNullOrWhiteSpace($Enterprise)) { $Enterprise = 'offline-enterprise' }
    if ([string]::IsNullOrWhiteSpace($Owner)) { $Owner = 'offline-organization' }
    if ([string]::IsNullOrWhiteSpace($Repo) -and -not $SkipRepositoryAssessment) { $Repo = 'offline-repository' }
    Write-Host "  [OK] Running in Offline Reference Snapshot Mode for $Owner/$Repo" -ForegroundColor Cyan
}

# =============================================================================
# STAGES 1-3: TRUE STAGE-BY-STAGE LIVE SETTINGS AUDIT (ENTERPRISE -> ORG -> REPO)
# =============================================================================
$env:PYTHONPATH = Join-Path $repoRoot 'src'
$resolvedOutDir = Join-Path $repoRoot $OutDir
$stageStateFile = Join-Path ([System.IO.Path]::GetTempPath()) ("gh-waf-state-{0}.json" -f [guid]::NewGuid().ToString('N'))

$baseCliArgs = @(
    '-m', 'gh_governance.cli',
    '--config-dir', (Join-Path $repoRoot 'config'),
    'waf-assess',
    '--enterprise', $Enterprise,
    '--owner', $Owner,
    '--repo', $Repo,
    '--out-dir', $resolvedOutDir
)
if ($OfflineMock) { $baseCliArgs += '--mock' }

try {
    # --- STAGE 1: ENTERPRISE SETTINGS & AI CONTROLS ---
    Show-AssessmentStageGate `
        -Stage 'Stage 1' `
        -Title 'Customer Enterprise Settings and AI Controls Audit' `
        -Checks @(
            'Confirm the selected Organization belongs to the selected Enterprise.'
            'Review Enterprise administrator count and administrative scope.'
            'Inspect Enterprise Actions allowlisting and full-SHA pinning policy.'
            'Inspect Enterprise Audit Log Streams and Enterprise-enforced Code Security Configurations.'
            'Inspect Enterprise Billing Budgets, usage summary, and AI-credit visibility.'
            'Inspect Enterprise AI Controls: Copilot allowed models, feature policies (Spark/Editor previews), and custom-agent source.'
        ) `
        -Evidence @(
            'GET /enterprises/{enterprise}/organizations & /admins'
            'GET /enterprises/{enterprise}/actions/permissions & /audit-log/streams'
            'GET /enterprises/{enterprise}/code-security/configurations'
            'GET /enterprises/{enterprise}/settings/billing/{budgets,usage/summary,ai_credit/usage}'
            'GET /enterprises/{enterprise}/copilot/{model-policies,feature-policies,custom-agents/source}'
        ) `
        -Files @(
            'Start-GitHubInitialAssessment.ps1 (Stage 1 orchestration)'
            'src/gh_governance/cli.py (waf-assess --stage 1)'
            'src/gh_governance/governance/waf_assessor.py (collect_enterprise_snapshot)'
        )

    if (-not $OfflineMock) {
        $stage1Args = $baseCliArgs + @('--stage', '1', '--state-file', $stageStateFile)
        $stage1Out = Invoke-NativeWithSpinner `
            -Executable $pythonExe `
            -Arguments $stage1Args `
            -Activity 'Stage 1 (Enterprise Settings & AI Controls)' `
            -StatusMessages @(
                'Checking Enterprise organizations and administrators',
                'Querying Enterprise Actions & Code Security configurations',
                'Querying Enterprise Copilot model, feature, and agent policies'
            )
        $stage1Obj = ($stage1Out -join "`n") | ConvertFrom-Json
        Write-StageFindings -StageTitle 'Stage 1: Enterprise Settings and AI Controls Audit' -StageChecks $stage1Obj.checks
    }

    # --- STAGE 2: ORGANIZATION SETTINGS ---
    Show-AssessmentStageGate `
        -Stage 'Stage 2' `
        -Title 'Customer Organization Settings Audit' `
        -Checks @(
            'Access: Billing & plans (budgets), Organization & Repository roles, Member privileges (base permission & public repos), Moderation, and 2FA enforcement.'
            'Code, planning & automation: Repository custom properties, Organization rulesets, Actions permissions/SHA pinning, and Codespaces.'
            'Security: Organization Code Security Configurations and Code Scanning AI Scan.'
            'Copilot: Access/Billing, Policies, Allowed Models, Content Exclusion, and Coding Agent repository allowlist.'
        ) `
        -Evidence @(
            'GET /orgs/{org} (base permission, public repo creation, 2FA)'
            'GET /organizations/{org}/settings/billing/budgets & /orgs/{org}/interaction-limits'
            'GET /orgs/{org}/{members?role=admin,organization-roles,custom-repository-roles}'
            'GET /orgs/{org}/{properties/schema,rulesets,actions/permissions*,codespaces}'
            'GET /orgs/{org}/{code-security/configurations,code-scanning/ai-scan}'
            'GET /orgs/{org}/copilot/{billing,model-policies,coding-agent/permissions,content_exclusion}'
        ) `
        -Files @(
            'Start-GitHubInitialAssessment.ps1 (Stage 2 orchestration)'
            'src/gh_governance/cli.py (waf-assess --stage 2)'
            'src/gh_governance/governance/waf_assessor.py (collect_organization_snapshot)'
        )

    if (-not $OfflineMock) {
        $stage2Args = $baseCliArgs + @('--stage', '2', '--state-file', $stageStateFile)
        $stage2Out = Invoke-NativeWithSpinner `
            -Executable $pythonExe `
            -Arguments $stage2Args `
            -Activity "Stage 2 (Organization Settings: $Owner)" `
            -StatusMessages @(
                "Querying Organization settings & 2FA posture for $Owner",
                "Querying Organization custom properties, rulesets, and admins",
                "Querying Organization Copilot & security settings"
            )
        $stage2Obj = ($stage2Out -join "`n") | ConvertFrom-Json
        Write-StageFindings -StageTitle "Stage 2: Organization Settings Audit ($Owner)" -StageChecks $stage2Obj.checks
    }

    # --- STAGE 3: OPTIONAL REPOSITORY SETTINGS & REPORT EXPORT ---
    Show-AssessmentStageGate `
        -Stage 'Stage 3' `
        -Title 'Optional Customer Repository Settings Audit & Report Export' `
        -Checks @(
            $(if ($Repo) { "General: Visibility, default branch, merge strategy, wiki, commit signoff, and auto-delete branches for $Owner/$Repo." } else { 'Repository assessment was skipped; all Repository controls will be NOT_ASSESSED.' })
            'Access: Direct collaborators, admin footprint, and assigned Teams.'
            'Code & automation: Rulesets/Branch protection, Actions permissions & SHA pinning, Webhooks TLS, Copilot Cloud Agent firewall/review tools, Environments, Pages HTTPS, and Custom properties.'
            'Security: Secret scanning, Push protection, Validity checks, Dependabot, CodeQL default setup, Code Quality (Preview), Deploy keys, and Actions secrets/variables inventory.'
            'Export interactive HTML, Prefilled Excel (.xlsx), Markdown, CSV, and JSON reports.'
        ) `
        -Evidence @(
            $(if ($Repo) { "GET /repos/$Owner/$Repo & /collaborators & /teams" } else { 'No repository API calls will be made.' })
            $(if ($Repo) { "GET /repos/$Owner/$Repo/{rulesets,branches/*/protection,actions/permissions*,environments,hooks,pages,properties/values}" } else { 'Repository scope_not_selected evidence marker' })
            $(if ($Repo) { "GET /repos/$Owner/$Repo/{copilot/cloud-agent/configuration,code-scanning/default-setup,code-quality/setup,keys,actions/secrets}" } else { 'Repository controls remain NOT_ASSESSED' })
        ) `
        -Files @(
            'Start-GitHubInitialAssessment.ps1 (Stage 3 orchestration & artifact links)'
            'src/gh_governance/cli.py (waf-assess --stage 3)'
            'src/gh_governance/governance/waf_assessor.py (collect_repository_snapshot + export_reports)'
        )

    if (-not $OfflineMock) {
        $stage3Args = $baseCliArgs + @('--stage', '3', '--state-file', $stageStateFile)
        $jsonOut = Invoke-NativeWithSpinner `
            -Executable $pythonExe `
            -Arguments $stage3Args `
            -Activity $(if ($Repo) { "Stage 3 (Repository Settings: $Owner/$Repo + Reports)" } else { 'Stage 3 (Finalizing Reports)' }) `
            -StatusMessages @(
                $(if ($Repo) { "Querying live repository settings for $Owner/$Repo" } else { 'Skipping repository APIs per user choice' }),
                'Building interactive HTML dashboard & Prefilled Excel (.xlsx) workbook',
                'Writing Markdown, CSV, and JSON assessment records'
            )
        $summaryObj = ($jsonOut -join "`n") | ConvertFrom-Json
        Write-StageFindings -StageTitle $(if ($Repo) { "Stage 3: Repository Settings Audit ($Owner/$Repo)" } else { 'Stage 3: Repository Settings Audit (Skipped)' }) -StageChecks $summaryObj.checks
    } else {
        $jsonOut = Invoke-NativeWithSpinner -Executable $pythonExe -Arguments $baseCliArgs -Activity "Three-stage offline assessment"
        $summaryObj = ($jsonOut -join "`n") | ConvertFrom-Json
    }
} finally {
    if (Test-Path -LiteralPath $stageStateFile) {
        Remove-Item -LiteralPath $stageStateFile -Force -ErrorAction SilentlyContinue
    }
}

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

$stages = $fullReport.checks | Group-Object -Property stage
if ($OfflineMock) {
    foreach ($stageGroup in $stages) {
        Write-StageFindings -StageTitle $stageGroup.Name -StageChecks $stageGroup.Group
    }
}

# Print Executive Stage-by-Stage Summary Table in Terminal
Write-Host "`n>> EXECUTIVE STAGE-BY-STAGE SUMMARY TABLE" -ForegroundColor Yellow
$stageSummaryRows = foreach ($stageGroup in $stages) {
    $stChecks = $stageGroup.Group
    $p = @($stChecks | Where-Object { $_.verdict -eq 'PASS' }).Count
    $w = @($stChecks | Where-Object { $_.verdict -eq 'WARN' }).Count
    $f = @($stChecks | Where-Object { $_.verdict -eq 'FAIL' }).Count
    $c = @($stChecks | Where-Object { $_.verdict -eq 'CONFIG_READY' }).Count
    $n = @($stChecks | Where-Object { $_.verdict -eq 'NOT_ASSESSED' }).Count
    $o = @($stChecks | Where-Object { $_.verdict -eq 'ORG_UPGRADE_REQUIRED' }).Count
    $verified = $p + $w + $f
    $pct = [math]::Round((($p + (0.5 * $w)) / [math]::Max($verified, 1)) * 100, 1)
    [PSCustomObject]@{
        Stage        = $stageGroup.Name
        Total        = $stChecks.Count
        Verified     = $verified
        PASS         = $p
        WARN         = $w
        FAIL         = $f
        CONFIG_READY = $c
        NOT_ASSESSED = $n
        ORG_UPGRADE  = $o
        VerifiedPct  = "$pct%"
    }
}
$stageSummaryRows | Format-Table -AutoSize | Out-String | ForEach-Object { Write-Host $_.TrimEnd() -ForegroundColor White }

Write-Host "`n==============================================================================================" -ForegroundColor Green
Write-Host ("| FINAL SCORECARD: {0,-42} Verified WAF Score: {1,5}%      |" -f $fullReport.full_name, $fullReport.summary.overall_well_architected_score_percent) -ForegroundColor Green
Write-Host ("| Total: {0,2} | Verified: {1,2} | PASS: {2,2} | WARN: {3,2} | FAIL: {4,2} | CONFIG_READY: {5,2} | N/A: {6,2} |" -f $fullReport.summary.total_controls, $fullReport.summary.evaluated_controls, $fullReport.summary.passed, $fullReport.summary.warnings, $fullReport.summary.failed, $fullReport.summary.configuration_ready, $fullReport.summary.not_assessed) -ForegroundColor Green
Write-Host "==============================================================================================" -ForegroundColor Green

function Write-AssessmentArtifact {
    param(
        [string]$Label,
        [string]$Path
    )

    $candidatePath = if ([System.IO.Path]::IsPathRooted($Path)) {
        $Path
    } else {
        Join-Path $repoRoot $Path
    }
    $resolvedPath = (Resolve-Path -LiteralPath $candidatePath).Path
    $fileUri = ([System.Uri]::new($resolvedPath)).AbsoluteUri
    Write-Host ("  - {0,-12}: {1}" -f $Label, $resolvedPath) -ForegroundColor White
    Write-Host ("    Open link    : {0}" -f $fileUri) -ForegroundColor Blue
}

Write-Host "`nPersistent Assessment Records Saved to Disk (remain available after terminal closes):" -ForegroundColor Cyan
$summaryObj.outputs.PSObject.Properties | ForEach-Object {
    Write-AssessmentArtifact -Label $_.Name -Path ([string]$_.Value)
}
Write-AssessmentArtifact -Label 'history_html' -Path $histHtml
Write-AssessmentArtifact -Label 'history_md' -Path $histMd

$htmlReportFile = Join-Path $resolvedOutDir "well-architected-assessment.html"
$xlsxReportFile = if ($summaryObj.outputs.xlsx) {
    if ([System.IO.Path]::IsPathRooted([string]$summaryObj.outputs.xlsx)) { [string]$summaryObj.outputs.xlsx } else { Join-Path $repoRoot ([string]$summaryObj.outputs.xlsx) }
} else {
    Join-Path $resolvedOutDir "well-architected-assessment.xlsx"
}
$openedBrowser = $false
if (($OpenHtmlReport -or $isInteractiveSession) -and (-not $NoBrowser) -and (Test-Path $htmlReportFile)) {
    Write-Host "`n  -> Opening interactive HTML Assessment Report in default browser..." -ForegroundColor Cyan
    Start-Process $htmlReportFile
    $openedBrowser = $true
}

$failedChecks = @($fullReport.checks | Where-Object { $_.verdict -eq 'FAIL' })
Write-Host "`n==============================================================================================" -ForegroundColor Cyan
Write-Host "| ASSESSMENT COMPLETE — BRIEF SUMMARY                                                        |" -ForegroundColor Cyan
Write-Host "==============================================================================================" -ForegroundColor Cyan
Write-Host ("  Scope Audited   : Enterprise={0} | Org/Account={1} | Repository={2}" -f $(if ($Enterprise) { $Enterprise } else { 'Not selected' }), $Owner, $(if ($Repo) { $Repo } else { 'Skipped' })) -ForegroundColor White
Write-Host ("  Verified Score  : {0}% ({1} PASS, {2} WARN, {3} FAIL across {4} live controls; {5} NOT_ASSESSED)" -f $fullReport.summary.overall_well_architected_score_percent, $fullReport.summary.passed, $fullReport.summary.warnings, $fullReport.summary.failed, $fullReport.summary.evaluated_controls, $fullReport.summary.not_assessed) -ForegroundColor Green
if ($failedChecks.Count -gt 0) {
    $topFails = ($failedChecks | Select-Object -First 5 | ForEach-Object { "$($_.check_id) ($($_.control_name))" }) -join '; '
    Write-Host ("  Top Priorities  : {0}" -f $topFails) -ForegroundColor Yellow
} else {
    Write-Host "  Top Priorities  : Zero FAIL findings in evaluated live controls." -ForegroundColor Green
}
Write-Host ("  HTML Report     : {0}" -f $(if ($openedBrowser) { "Opened in browser ($htmlReportFile)" } else { $htmlReportFile })) -ForegroundColor White
Write-Host ("  Prefilled Excel : {0}" -f $xlsxReportFile) -ForegroundColor White
Write-Host "  Status          : Done. Terminal exiting cleanly — all reports remain saved on disk." -ForegroundColor Cyan
$global:LASTEXITCODE = 0
exit 0
