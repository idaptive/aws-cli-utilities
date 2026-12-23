# Copyright 2019 CyberArk, LLC.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

#Version 11.0
Import-Module (Join-Path $PSScriptRoot 'PowerShell.REST.psm1') -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot 'AWS.SSO.Powershell.psm1') -DisableNameChecking

# Reads the optional proxy.properties file (same format as the Python utility).
function Read-ProxySettings([string]$Path) {
    $values = @{}
    if (Test-Path -LiteralPath $Path) {
        foreach ($line in Get-Content -LiteralPath $Path) {
            if ($line -match '^\s*([^\[#;=\s][^=]*?)\s*=\s*(.*?)\s*$') { $values[$Matches[1]] = $Matches[2] }
        }
    }
    $url = $null
    $credential = $null
    if ($values['proxy'] -eq 'yes') {
        $url = $values['https_proxy']
        if (-not $url) { $url = $values['http_proxy'] }
        if ($url -and $url -notmatch '://') { $url = "http://$url" }
        if ($values['proxy_user']) {
            $password = New-Object System.Security.SecureString
            foreach ($character in ([string]$values['proxy_password']).ToCharArray()) { $password.AppendChar($character) }
            $credential = New-Object System.Management.Automation.PSCredential($values['proxy_user'], $password)
        }
    }
    return @{ Url = $url; Credential = $credential }
}

function Init-Authenticate {
    param(
        [string]$Tenant,
        [string]$Location,
        [string]$Region,
        [int]$Duration = 3600,
        [bool]$DebugLog,
        [string]$App,
        [string]$ListScope
    )
    $tenantProvided = [bool]$Tenant
    # No -Tenant given: production default. CyberArk redirects to the user's own pod.
    if (-not $Tenant) { $Tenant = 'cloud' }
    $Tenant = ($Tenant -replace '^\s*https?://', '').Trim().TrimEnd('/')
    if ($Tenant -notmatch '\.') { $Tenant = "$Tenant.idaptive.app" }

    if (-not $Location) { $Location = Join-Path $env:USERPROFILE '.aws\credentials' }
    elseif (-not [IO.Path]::IsPathRooted($Location)) { $Location = Join-Path (Get-Location).ProviderPath $Location }

    $logPath = Join-Path $PSScriptRoot 'aws-cli.log'
    Set-Content -LiteralPath $logPath -Value 'Starting App..' -Encoding UTF8
    $proxy = Read-ProxySettings (Join-Path $PSScriptRoot 'proxy.properties')
    Set-UtilityOptions -LogPath $logPath -DebugLog $DebugLog -ProxyUrl $proxy.Url `
        -ProxyCredential $proxy.Credential -TenantProvided $tenantProvided
    Write-Host "Logfile - aws-cli.log"

    Authenticate-AWS -Endpoint "https://$Tenant" -Region $Region -Duration $Duration -Location $Location `
        -App $App -ListScope $ListScope
}

Export-ModuleMember -Function Init-Authenticate
