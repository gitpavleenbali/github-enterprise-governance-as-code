#Requires -Version 7.0
# Wrapper forwarding to the root Start-GitHubInitialAssessment.ps1 wizard
[CmdletBinding()]
param(
    [string]$Owner      = 'gitpavleenbali',
    [string]$Repo       = 'github-enterprise-governance-as-code',
    [string]$Enterprise = 'enterprise-platform',
    [string]$OutDir     = 'docs/assessment',
    [switch]$InteractiveLogin,
    [switch]$OfflineMock
)
$rootScript = Join-Path (Split-Path -Parent $PSScriptRoot) 'Start-GitHubInitialAssessment.ps1'
& $rootScript -Owner $Owner -Repo $Repo -Enterprise $Enterprise -OutDir $OutDir -InteractiveLogin:$InteractiveLogin -OfflineMock:$OfflineMock
