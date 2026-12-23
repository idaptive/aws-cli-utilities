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

param(
    [Alias('t')][string]$Tenant,
    [string]$Location,
    [Alias('r')][string]$Region,
    [int]$Duration = 3600,
    [Alias('d', 'Verbose')][switch]$Debug,
    [Alias('v')][switch]$Version,
    [Alias('h')][switch]$Help,
    # Keep these last, so the positional order of Tenant and Location does not change.
    [Alias('a')][string]$App,
    [Alias('l')][switch]$List
)

if ($Version) {
    Write-Host "Idaptive AWS PowerShell V1"
    return
}

# "-List all" works like the Python "--list all". PowerShell hands that word to the first free
# positional parameter, so take it back from there.
$listScope = ''
if ($List) {
    $listScope = 'aws'
    foreach ($name in 'Tenant', 'Location', 'Region', 'App') {
        $value = Get-Variable -Name $name -ValueOnly
        if ($value -in 'all', 'aws') {
            $listScope = $value.ToLowerInvariant()
            Set-Variable -Name $name -Value ''
            break
        }
    }
}

# "--app" style arguments are not PowerShell syntax and would otherwise be read as values.
$unknown = @($args) + @($Tenant, $Location, $Region, $App | Where-Object { $_ -like '-*' })
if ($Help -or $unknown.Count -gt 0) {
    if ($unknown.Count -gt 0) { Write-Host ("Unknown argument(s): " + ($unknown -join ' ')) -ForegroundColor Red }
    Write-Host @"
Usage: .\Authenticate.ps1 [-Tenant <url or name>] [-App <value> | -List [all]] [-Region <region>]
                          [-Duration <seconds>] [-Location <credentials file>] [-Debug] [-Version] [-Help]

  -Tenant, -t   Tenant URL or name, e.g. abc1234.my.idaptive.app. Optional for production users with a
                single tenant (defaults to cloud.idaptive.app). Required for non-production environments.
  -App, -a      Show only the apps whose template name, app name or AppKey equals the value.
                If only one matches, it is selected automatically.
  -List, -l     List your AWS apps (or every app with '-List all'), 10 at a time. Type an app number to open it, or q to quit.
  -Region, -r   AWS region. Auto-detected from the role's partition if not given.
  -Duration     Session duration in seconds. Default 3600, max 43200.
  -Location     Credentials file. Default %USERPROFILE%\.aws\credentials.
  -Debug, -d    Write request and response details to aws-cli.log.
"@
    return
}
if ($App -and $List) {
    Write-Host "-App and -List cannot be used together." -ForegroundColor Red
    exit 2
}
if ($Duration -lt 0) {
    Write-Host "-Duration must be greater than 0 seconds (got $Duration)." -ForegroundColor Red
    exit 2
}

Get-Module -All -Name Init, AWS.SSO.Powershell, PowerShell.REST, WebAuthn | Remove-Module -Force
Import-Module (Join-Path $PSScriptRoot 'Init.psm1') -Force -DisableNameChecking

$finished = $false
$exitedByUser = "You have exited the utility (Ctrl+C / Ctrl+Z). Run it again whenever you are ready."
try {
    Init-Authenticate -Tenant $Tenant -Location $Location -Region $Region -Duration $Duration -DebugLog $Debug.IsPresent `
        -App $App -ListScope $listScope
    $finished = $true
}
catch [System.OperationCanceledException] {
    $finished = $true
    Write-Host ""
    if ($_.Exception.Message -eq 'UserExit') { Write-Host $exitedByUser }
    else { Write-Host "Program Exited.." }
}
catch {
    $finished = $true
    Write-Host ("Program Exited due to some error.. " + $_.Exception.Message) -ForegroundColor Red
    Add-Content -LiteralPath (Join-Path $PSScriptRoot 'aws-cli.log') -Value ($_ | Out-String) -ErrorAction SilentlyContinue
}
finally {
    # Ctrl+C skips the catch blocks and lands here.
    if (-not $finished) {
        Write-Host ""
        Write-Host $exitedByUser
    }
}
