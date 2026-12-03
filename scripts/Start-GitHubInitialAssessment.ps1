<#
.SYNOPSIS
    Compatibility entry point for the root customer assessment wizard.
#>
[CmdletBinding()]
param(
    [string]$Owner = '',
    [string]$Repo = '',
    [string]$Enterprise = '',
    [string]$Hostname = 'github.com',
    [string]$OutDir = 'docs/assessment',
    [switch]$InteractiveLogin,
    [switch]$PromptForScope,
    [switch]$SkipRepositoryAssessment,
    [switch]$AutoApprove,
    [switch]$OpenHtmlReport,
    [switch]$NoBrowser,
    [switch]$OfflineMock
)

$rootScript = Join-Path (Split-Path -Parent $PSScriptRoot) 'Start-GitHubInitialAssessment.ps1'
& $rootScript @PSBoundParameters
