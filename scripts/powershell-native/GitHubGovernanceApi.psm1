#Requires -Version 7.0
<#
.SYNOPSIS
    Zero-Terraform, Zero-Python native PowerShell 7+ module for GitHub Enterprise & Copilot REST/GraphQL APIs.
.DESCRIPTION
    Supports X-GitHub-Api-Version: 2026-03-10, least-privilege token priority (GitHub App > Fine-Grained PAT > Classic PAT),
    Link-header pagination, HTTP 429/5xx exponential backoff, DryRun safety, and automatic token redaction.
#>

$script:GitHubApiVersion = '2026-03-10'
$script:GitHubApiBaseUrl = 'https://api.github.com'

function Get-GitHubAuthToken {
    [CmdletBinding()]
    param([switch]$AllowMock)

    $priority = @(
        @{ Name = 'GITHUB_APP_INSTALLATION_TOKEN'; Type = 'github_app_installation' },
        @{ Name = 'GITHUB_APP_USER_TOKEN';         Type = 'github_app_user' },
        @{ Name = 'GITHUB_FINE_GRAINED_TOKEN';     Type = 'fine_grained_pat' },
        @{ Name = 'GITHUB_CLASSIC_TOKEN';          Type = 'classic_pat' },
        @{ Name = 'GITHUB_TOKEN';                  Type = 'classic_pat' }
    )

    foreach ($item in $priority) {
        $val = [Environment]::GetEnvironmentVariable($item.Name)
        if (-not [string]::IsNullOrWhiteSpace($val)) {
            return [PSCustomObject]@{
                Token        = $val.Trim()
                TokenType    = $item.Type
                SourceEnvVar = $item.Name
            }
        }
    }

    if ($AllowMock) {
        return [PSCustomObject]@{
            Token        = 'mock-offline-token'
            TokenType    = 'mock'
            SourceEnvVar = 'MOCK_MODE'
        }
    }

    throw "No GitHub token found. Set GITHUB_APP_INSTALLATION_TOKEN (preferred), GITHUB_APP_USER_TOKEN, GITHUB_FINE_GRAINED_TOKEN, or pass -DryRun -Mock."
}

function Protect-GitHubSecretText {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Text)
    $clean = $Text -replace 'gh[pousr]_[A-Za-z0-9_]{12,}', '[REDACTED_GITHUB_TOKEN]'
    $clean = $clean -replace 'github_pat_[A-Za-z0-9_]{20,}', '[REDACTED_GITHUB_TOKEN]'
    $clean = $clean -replace '(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*', '$1[REDACTED]'
    return $clean
}

function Invoke-GitHubRest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('GET', 'POST', 'PUT', 'PATCH', 'DELETE')]
        [string]$Method,

        [Parameter(Mandatory)]
        [string]$Endpoint,

        [object]$Body,
        [switch]$DryRun,
        [switch]$Paginate,
        [int]$MaxRetries = 3,
        [string]$Reason = ''
    )

    if ($Method -in @('POST', 'PUT', 'PATCH', 'DELETE') -and $DryRun) {
        $preview = [PSCustomObject]@{
            DryRun   = $true
            Method   = $Method
            Endpoint = $Endpoint
            Reason   = if ($Reason) { $Reason } else { 'DryRun enabled: mutation skipped' }
            Payload  = $Body
        }
        Write-Host "[DRY-RUN] $Method $Endpoint — $($preview.Reason)" -ForegroundColor Yellow
        return $preview
    }

    $auth = Get-GitHubAuthToken
    $headers = @{
        'Authorization'        = "Bearer $($auth.Token)"
        'Accept'               = 'application/vnd.github+json'
        'X-GitHub-Api-Version' = $script:GitHubApiVersion
        'User-Agent'           = 'github-enterprise-governance-pwsh/1.0'
    }

    $uri = if ($Endpoint -match '^https?://') { $Endpoint } else { "$script:GitHubApiBaseUrl/$($Endpoint.TrimStart('/'))" }
    $jsonBody = if ($null -ne $Body) {
        if ($Body -is [string]) { $Body } else { $Body | ConvertTo-Json -Depth 20 -Compress }
    } else { $null }

    $allItems = [System.Collections.Generic.List[object]]::new()
    $nextUri = $uri

    while ($nextUri) {
        $respHeaders = $null
        $response = $null
        for ($attempt = 0; $attempt -le $MaxRetries; $attempt++) {
            try {
                $params = @{
                    Method                  = $Method
                    Uri                     = $nextUri
                    Headers                 = $headers
                    ResponseHeadersVariable = 'respHeaders'
                    ErrorAction             = 'Stop'
                }
                if ($null -ne $jsonBody) {
                    $params['Body'] = $jsonBody
                    $params['ContentType'] = 'application/json'
                }
                $response = Invoke-RestMethod @params
                break
            }
            catch {
                $status = $_.Exception.Response.StatusCode.value__
                if (($status -in @(429, 500, 502, 503, 504)) -and ($attempt -lt $MaxRetries)) {
                    $delay = [math]::Pow(2, $attempt)
                    Write-Warning "HTTP $status on $Method $nextUri; retrying in ${delay}s..."
                    Start-Sleep -Seconds $delay
                    continue
                }
                $safeMsg = Protect-GitHubSecretText -Text $_.Exception.Message
                throw "GitHub API $Method $nextUri failed (HTTP $status): $safeMsg"
            }
        }

        if (-not $Paginate) { return $response }

        if ($response -is [System.Array]) {
            foreach ($item in $response) { $allItems.Add($item) }
        }
        elseif ($null -ne $response) {
            $allItems.Add($response)
        }

        $linkHeader = if ($respHeaders -and $respHeaders['Link']) { ($respHeaders['Link'] -join ',') } else { '' }
        if ($linkHeader -match '<([^>]+)>;\s*rel="next"') {
            $nextUri = $Matches[1]
        } else {
            $nextUri = $null
        }
    }

    return ,$allItems.ToArray()
}

function Invoke-GitHubGraphQL {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Query,
        [hashtable]$Variables = @{}
    )
    $payload = @{ query = $Query; variables = $Variables }
    $res = Invoke-GitHubRest -Method POST -Endpoint '/graphql' -Body $payload
    if ($res.errors) {
        throw "GitHub GraphQL error: $(($res.errors | ConvertTo-Json -Compress))"
    }
    return $res.data
}

Export-ModuleMember -Function Get-GitHubAuthToken, Protect-GitHubSecretText, Invoke-GitHubRest, Invoke-GitHubGraphQL
