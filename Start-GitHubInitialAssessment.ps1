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
    3. Stages 1–5 — 50-Control Live GitHub Well-Architected & Zero Trust Assessment:
       - Stages 1–4 use supported customer GitHub Enterprise, Organization, Repository, and Git-tree APIs.
       - Unsupported or permission-restricted controls are NOT_ASSESSED; this checkout's YAML files are never substituted.
       - Stage 5 requires a separate Azure live assessment and is NOT_ASSESSED here.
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
        [string]$Activity
    )

    $job = Start-Job -ScriptBlock {
        param($NativeExecutable, $NativeArguments, $PythonPath)
        $env:PYTHONPATH = $PythonPath
        & $NativeExecutable @NativeArguments
        if ($LASTEXITCODE -ne 0) {
            throw "Assessment engine exited with code $LASTEXITCODE."
        }
    } -ArgumentList $Executable, (,$Arguments), $env:PYTHONPATH

    $frames = @('|', '/', '-', '\')
    $statusMessages = @(
        'Collecting live GitHub API evidence',
        'Inspecting repository and configuration evidence',
        'Evaluating staged controls and provenance',
        'Generating JSON, CSV, Markdown, and HTML reports'
    )
    $frameIndex = 0
    $startedAt = Get-Date

    try {
        while ((Get-Job -Id $job.Id).State -in @('NotStarted', 'Running')) {
            $elapsedSeconds = ((Get-Date) - $startedAt).TotalSeconds
            $statusIndex = [Math]::Min([int]($elapsedSeconds / 2), $statusMessages.Count - 1)
            Write-Host ("`r  [{0}] {1}: {2}" -f $frames[$frameIndex % $frames.Count], $Activity, $statusMessages[$statusIndex]) -NoNewline -ForegroundColor Cyan
            $frameIndex++
            Start-Sleep -Milliseconds 120
        }

        $completedJob = Get-Job -Id $job.Id
        Write-Host ("`r  [OK] {0} completed in {1:n1}s.                                           " -f $Activity, ((Get-Date) - $startedAt).TotalSeconds) -ForegroundColor Green
        $output = @(Receive-Job -Job $completedJob)
        if ($completedJob.State -ne 'Completed') {
            $reason = if ($completedJob.ChildJobs[0].JobStateInfo.Reason) {
                $completedJob.ChildJobs[0].JobStateInfo.Reason.Message
            } else {
                "Unknown background job failure."
            }
            throw "$Activity failed: $reason"
        }
        return $output
    } finally {
        Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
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
            & gh auth login --hostname $Hostname --git-protocol https --web -s "repo,read:org,workflow,read:enterprise"
            $liveToken = (& gh auth token --hostname $Hostname 2>$null)
        }
    } elseif ($InteractiveLogin) {
        Write-Host "  [OK] Reusing existing GitHub CLI authentication." -ForegroundColor Green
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
    } else {
        $membershipsResp = Invoke-RestMethod -Method Get -Uri "https://api.github.com/user/memberships/orgs?state=active&per_page=100" -Headers $headers -TimeoutSec 30
        $adminOrganizations = @(
            $membershipsResp |
                Where-Object { $_.role -eq 'admin' -and $_.state -eq 'active' } |
                ForEach-Object { $_.organization.login }
        )
    }

    $userReposResp = Invoke-RestMethod -Method Get -Uri "https://api.github.com/user/repos?affiliation=owner,organization_member,collaborator&visibility=all&per_page=100&sort=updated" -Headers $headers -TimeoutSec 30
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
    if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($enterpriseJson)) {
        $enterpriseResult = $enterpriseJson | ConvertFrom-Json
        $enterpriseCandidates = @(
            $enterpriseResult.data.viewer.enterprises.nodes |
                Where-Object { $_.viewerIsAdmin -eq $true }
        )
    } else {
        Write-Host "  [INFO] Enterprise Admin scope was not detectable. Continuing with Organization/Repository role detection; grant read:enterprise separately to enable Enterprise discovery." -ForegroundColor Yellow
    }

    if ([string]::IsNullOrWhiteSpace($Enterprise) -and -not [string]::IsNullOrWhiteSpace($env:GITHUB_ENTERPRISE_SLUG)) {
        $Enterprise = $env:GITHUB_ENTERPRISE_SLUG.Trim()
    }
    if ([string]::IsNullOrWhiteSpace($Enterprise) -and $enterpriseCandidates.Count -eq 1) {
        $Enterprise = $enterpriseCandidates[0].slug
    } elseif ([string]::IsNullOrWhiteSpace($Enterprise) -and $enterpriseCandidates.Count -gt 1) {
        if (-not $isInteractiveSession) {
            throw "Multiple Enterprise admin scopes were detected. Pass -Enterprise <enterprise-slug>."
        }
        Write-Host "`n  Enterprise admin scopes detected for '$activeAccount':" -ForegroundColor Cyan
        for ($e = 0; $e -lt $enterpriseCandidates.Count; $e++) {
            Write-Host ("    [{0}] {1} ({2})" -f ($e + 1), $enterpriseCandidates[$e].slug, $enterpriseCandidates[$e].name) -ForegroundColor White
        }
        $enterpriseChoice = Read-Host "  ? Select customer Enterprise [1-$($enterpriseCandidates.Count)]"
        if ($enterpriseChoice -notmatch '^\d+$' -or [int]$enterpriseChoice -lt 1 -or [int]$enterpriseChoice -gt $enterpriseCandidates.Count) {
            throw "A valid Enterprise selection is required."
        }
        $Enterprise = $enterpriseCandidates[[int]$enterpriseChoice - 1].slug
    }

    $enterpriseOrgNames = $null
    if (-not [string]::IsNullOrWhiteSpace($Enterprise)) {
        try {
            $enterpriseOrgs = Invoke-RestMethod -Method Get -Uri "https://api.github.com/enterprises/$Enterprise/organizations?per_page=100" -Headers $headers -TimeoutSec 30
            $enterpriseOrgNames = @($enterpriseOrgs | ForEach-Object { $_.login })
        } catch {
            Write-Warning "  Enterprise '$Enterprise' was detected/supplied, but organization enumeration is unavailable with the current token."
        }
    }

    $organizationCandidates = if ($null -ne $enterpriseOrgNames) {
        @($adminOrganizations | Where-Object { $enterpriseOrgNames -contains $_ })
    } else {
        @($adminOrganizations)
    }
    if ($organizationCandidates.Count -eq 0) {
        $organizationCandidates = @(
            $adminRepositories |
                ForEach-Object { $_.owner.login } |
                Select-Object -Unique
        )
    }

    if ([string]::IsNullOrWhiteSpace($Owner)) {
        if ($organizationCandidates.Count -eq 1) {
            $Owner = $organizationCandidates[0]
        } elseif ($organizationCandidates.Count -gt 1 -and $isInteractiveSession) {
            Write-Host "`n  Organization admin scopes detected for '$activeAccount':" -ForegroundColor Cyan
            for ($i = 0; $i -lt $organizationCandidates.Count; $i++) {
                Write-Host ("    [{0}] {1}" -f ($i + 1), $organizationCandidates[$i]) -ForegroundColor White
            }
            $ownerChoice = Read-Host "  ? Select customer Organization [1-$($organizationCandidates.Count)]"
            if ($ownerChoice -notmatch '^\d+$' -or [int]$ownerChoice -lt 1 -or [int]$ownerChoice -gt $organizationCandidates.Count) {
                throw "A valid Organization selection is required."
            }
            $Owner = $organizationCandidates[[int]$ownerChoice - 1]
        } elseif ($organizationCandidates.Count -gt 1) {
            throw "Multiple Organization admin scopes were detected. Pass -Owner <customer-org>."
        } else {
            throw "No Enterprise, Organization, or organization-owned Repository admin scope was detected."
        }
    } elseif (
        $organizationCandidates -notcontains $Owner -and
        -not @($adminRepositories | Where-Object { $_.owner.login -eq $Owner })
    ) {
        throw "Owner '$Owner' is not within the detected Organization or Repository admin scope for '$activeAccount'."
    }

    if ($null -ne $enterpriseOrgNames -and $enterpriseOrgNames -notcontains $Owner) {
        throw "Organization '$Owner' does not belong to Enterprise '$Enterprise'."
    }

    if ($SkipRepositoryAssessment -and -not [string]::IsNullOrWhiteSpace($Repo)) {
        throw "Use either -Repo or -SkipRepositoryAssessment, not both."
    }

    if (-not $SkipRepositoryAssessment) {
        $repositoryCandidates = @()
        if ($adminOrganizations -contains $Owner) {
            $organizationRepositoriesQuery = @'
query($login: String!) {
  organization(login: $login) {
    repositories(first: 100, orderBy: {field: UPDATED_AT, direction: DESC}) {
      nodes {
        name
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
            $repositoryCandidates = @(
                $adminRepositories |
                    Where-Object { $_.owner.login -eq $Owner }
            )
        }
        if ($repositoryCandidates.Count -eq 0) {
            try {
                $ownerMetadata = Invoke-RestMethod -Method Get -Uri "https://api.github.com/users/$Owner" -Headers $headers -TimeoutSec 15
                $repoListUri = if ($ownerMetadata.type -eq 'Organization') {
                    "https://api.github.com/orgs/$Owner/repos?type=all&sort=updated&per_page=100"
                } else {
                    "https://api.github.com/users/$Owner/repos?type=all&sort=updated&per_page=100"
                }
                $reposResp = Invoke-RestMethod -Method Get -Uri $repoListUri -Headers $headers -TimeoutSec 30
                $repositoryCandidates = @($reposResp)
            } catch {
                Write-Host "  [INFO] Repository choices could not be enumerated for '$Owner'. Repository assessment will be skipped unless -Repo is supplied." -ForegroundColor Yellow
                $repositoryCandidates = @()
            }
        }
        Write-Host ("  [OK] Repository choices scoped to '{0}': {1}" -f $Owner, $repositoryCandidates.Count) -ForegroundColor Green

        if ([string]::IsNullOrWhiteSpace($Repo) -and $isInteractiveSession) {
            Write-Host "`n  Optional Repository assessment under '$Owner':" -ForegroundColor Cyan
            Write-Host "    [0] Skip repository assessment" -ForegroundColor Yellow
            for ($j = 0; $j -lt $repositoryCandidates.Count; $j++) {
                $archiveTag = if ($repositoryCandidates[$j].isArchived) { ' (archived)' } else { '' }
                Write-Host ("    [{0}] {1}{2}" -f ($j + 1), $repositoryCandidates[$j].name, $archiveTag) -ForegroundColor White
            }
            $repoChoice = Read-Host "  ? Select [0-$($repositoryCandidates.Count)] [Press Enter to skip]"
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
            throw "Repository '$Owner/$Repo' could not be read with the current login. Select another repository or press 0 to skip Stage 4."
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
# STAGES 1-5: EXECUTE 50-CONTROL WELL-ARCHITECTED & ZERO TRUST ENGINE
# =============================================================================
$env:PYTHONPATH = Join-Path $repoRoot 'src'
$resolvedOutDir = Join-Path $repoRoot $OutDir

$cliArgs = @(
    '-m', 'gh_governance.cli',
    '--config-dir', (Join-Path $repoRoot 'config'),
    'waf-assess',
    '--enterprise', $Enterprise,
    '--owner', $Owner,
    '--repo', $Repo,
    '--out-dir', $resolvedOutDir
)
if ($OfflineMock) { $cliArgs += '--mock' }

Show-AssessmentStageGate `
    -Stage 'Stage 1' `
    -Title 'Customer Enterprise Settings, Security, Actions, and Billing' `
    -Checks @(
        'Confirm the selected Organization belongs to the selected Enterprise.'
        'Review Enterprise administrator count and administrative scope.'
        'Inspect Enterprise Actions allowlisting and full-SHA pinning policy.'
        'Inspect Enterprise-enforced code-security configurations.'
        'Read billing and AI-credit usage visibility without changing budgets.'
    ) `
    -Evidence @(
        'GET /enterprises/{enterprise}/organizations'
        'GET /enterprises/{enterprise}/admins'
        'GET /enterprises/{enterprise}/actions/permissions'
        'GET /enterprises/{enterprise}/code-security/configurations'
        'GET /enterprises/{enterprise}/settings/billing/*'
    ) `
    -Files @(
        'Start-GitHubInitialAssessment.ps1 (stage orchestration and approval gate)'
        'src/gh_governance/cli.py (waf-assess command routing)'
        'src/gh_governance/governance/waf_assessor.py (live collection and verdicts)'
    )

Show-AssessmentStageGate `
    -Stage 'Stage 2' `
    -Title 'Enterprise AI Controls: Copilot, Models, Features, and Custom Agents' `
    -Checks @(
        'Check whether Copilot model availability is fail-closed by default.'
        'Collect Enterprise Copilot feature-policy evidence.'
        'Verify the Enterprise custom-agent source binding.'
        'Separate MCP, privacy, content-exclusion, and repository-content checks as NOT_ASSESSED when no settings API exists.'
    ) `
    -Evidence @(
        'GET /enterprises/{enterprise}/copilot/model-policies'
        'GET /enterprises/{enterprise}/copilot/feature-policies'
        'GET /enterprises/{enterprise}/copilot/custom-agents/source'
    ) `
    -Files @(
        'src/gh_governance/governance/waf_assessor.py'
        'No .github-private or source-code content is read by this settings assessment'
    )

Show-AssessmentStageGate `
    -Stage 'Stage 3' `
    -Title 'Customer Organization Governance' `
    -Checks @(
        'Review Organization base repository permissions and public-repository creation rights.'
        'Inspect repository custom-property schema and active Organization rulesets.'
        'Count Organization owners and review Actions defaults.'
        'Inspect Organization Copilot billing, model policy, and coding-agent permissions.'
        'Inspect Organization code-security configurations.'
    ) `
    -Evidence @(
        'GET /orgs/{org}'
        'GET /orgs/{org}/rulesets'
        'GET /orgs/{org}/properties/schema'
        'GET /orgs/{org}/members?role=admin'
        'GET /orgs/{org}/actions/permissions*'
        'GET /orgs/{org}/copilot/*'
        'GET /orgs/{org}/code-security/configurations'
    ) `
    -Files @(
        'src/gh_governance/governance/waf_assessor.py'
        'No local organization YAML is used as customer evidence'
    )

Show-AssessmentStageGate `
    -Stage 'Stage 4' `
    -Title 'Optional Customer Repository Assessment' `
    -Checks @(
        $(if ($Repo) { "Review visibility, default branch, merge strategy, wiki, and branch cleanup for $Owner/$Repo." } else { 'Repository assessment was skipped; all Repository controls will be NOT_ASSESSED.' })
        'Inspect repository rulesets, Actions token defaults, environments, and SHA-pinning enforcement.'
        'Inspect secret scanning, push protection, validity checks, and Dependabot security updates.'
        'Inspect live webhook TLS posture without reading secrets.'
    ) `
    -Evidence @(
        $(if ($Repo) { 'GET /repos/{owner}/{repo}' } else { 'No repository API calls will be made.' })
        $(if ($Repo) { 'GET /repos/{owner}/{repo}/rulesets and /actions/permissions*' } else { 'Repository scope_not_selected evidence marker' })
        $(if ($Repo) { 'GET /repos/{owner}/{repo}/environments and /hooks' } else { 'Repository controls remain NOT_ASSESSED' })
    ) `
    -Files @(
        'src/gh_governance/governance/waf_assessor.py'
        $(if ($Repo) { 'Selected customer repository settings APIs only; no source files are read' } else { 'No repository APIs or files are read' })
    )

Show-AssessmentStageGate `
    -Stage 'Stage 5' `
    -Title 'Azure ARC, Agent 365, Purview, Sentinel, and Azure SRE Agent Boundary' `
    -Checks @(
        'Explain that GitHub evidence cannot prove live AKS or ARC runner deployment.'
        'Explain that Agent 365, Purview DSPM for AI, and Defender evidence require Microsoft security data.'
        'Explain that Sentinel and Azure SRE Agent evidence require a separate Azure assessment.'
        'Keep all Stage 5 controls NOT_ASSESSED instead of inferring deployment from IaC files.'
    ) `
    -Evidence @(
        'No Azure API is called by this GitHub-only script.'
        'No local Bicep, Terraform, KQL, or agent configuration is counted as deployed customer state.'
    ) `
    -Files @(
        'src/gh_governance/governance/waf_assessor.py (explicit NOT_ASSESSED verdicts)'
        'Separate Azure assessment workflow required for live Stage 5 evidence'
    )

$jsonOut = Invoke-NativeWithSpinner -Executable $pythonExe -Arguments $cliArgs -Activity "Stages 1-5 assessment"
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
    $stConfig = @($stChecks | Where-Object { $_.verdict -eq 'CONFIG_READY' }).Count
    $stNA = @($stChecks | Where-Object { $_.verdict -eq 'NOT_ASSESSED' }).Count
    $stOrg  = @($stChecks | Where-Object { $_.verdict -eq 'ORG_UPGRADE_REQUIRED' }).Count

    Write-Host "`n------------------------------------------------------------------------------------------------" -ForegroundColor DarkCyan
    Write-Host (">> {0}" -f $stageGroup.Name) -ForegroundColor Yellow
    Write-Host ("  Stage Scorecard: {0} Total | {1} PASS | {2} WARN | {3} FAIL | {4} CONFIG_READY | {5} NOT_ASSESSED | {6} ORG_UPGRADE_REQUIRED" -f $stChecks.Count, $stPass, $stWarn, $stFail, $stConfig, $stNA, $stOrg) -ForegroundColor Cyan
    Write-Host "------------------------------------------------------------------------------------------------" -ForegroundColor DarkCyan

    foreach ($c in $stChecks) {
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
            Write-Host ("     * What's Missing: {0}" -f $c.what_is_missing) -ForegroundColor Yellow
            Write-Host ("     * Action Needed : {0}" -f $c.feedback_and_remediation) -ForegroundColor White
            Write-Host ("     * CLI / IaC Fix : {0}" -f $c.cli_or_iac_fix) -ForegroundColor DarkCyan
        }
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
if ($OpenHtmlReport -and (-not $NoBrowser) -and (Test-Path $htmlReportFile)) {
    Write-Host "`n  -> Opening interactive HTML Assessment Report in default browser..." -ForegroundColor Cyan
    Start-Process $htmlReportFile
}
