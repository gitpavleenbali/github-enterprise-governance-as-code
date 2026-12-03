<#
.SYNOPSIS
    Cross-platform PowerShell 7+ wrapper for the GitHub Enterprise Governance-as-Code CLI.
.EXAMPLE
    .\scripts\Invoke-Governance.ps1 -Command validate
    .\scripts\Invoke-Governance.ps1 -Command compliance -Mock
    .\scripts\Invoke-Governance.ps1 -Command discover -Mock
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('validate', 'discover', 'assess', 'plan', 'copilot', 'security', 'compliance', 'drift', 'report', 'permissions', 'waf-assess')]
    [string]$Command,

    [ValidateSet('plan', 'apply', 'scan')]
    [string]$Action = 'plan',

    [ValidateSet('dev', 'test', 'prod')]
    [string]$Environment = 'prod',

    [switch]$Mock,
    [switch]$ConfirmProd
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$venvPython = Join-Path $repoRoot '.venv\Scripts\python.exe'
$pythonExe = if (Test-Path $venvPython) { $venvPython } else { 'python' }

$env:PYTHONPATH = Join-Path $repoRoot 'src'
$cliArgs = @('-m', 'gh_governance.cli', '--config-dir', (Join-Path $repoRoot 'config'), $Command)

switch ($Command) {
    'copilot'    { $cliArgs += @($Action, '--environment', $Environment); if ($ConfirmProd) { $cliArgs += '--confirm-prod' } }
    'security'   { $cliArgs += @($Action); if ($ConfirmProd) { $cliArgs += '--confirm-prod' } }
    'compliance' { $cliArgs += 'scan' }
    'plan'       { $cliArgs += @('--environment', $Environment) }
}

if ($Mock -and $Command -notin @('validate', 'permissions')) {
    $cliArgs += '--mock'
}

Write-Host "[governance] Executing: $pythonExe $($cliArgs -join ' ')" -ForegroundColor Cyan
& $pythonExe @cliArgs
exit $LASTEXITCODE
