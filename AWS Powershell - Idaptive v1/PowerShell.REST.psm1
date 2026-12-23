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

# CyberArk Identity REST calls, logging, console input and authentication.

Import-Module (Join-Path $PSScriptRoot 'WebAuthn.psm1') -DisableNameChecking

$script:LogPath = $null
$script:DebugLog = $false
$script:ProxyUrl = $null
$script:ProxyCredential = $null
$script:TenantProvided = $true
# True only during the initial login, so the tenant hint is not shown for later step-up logins.
$script:InitialLogin = $false

$script:PasskeyNames = @('FIDO2', 'PASSKEY', 'PASSKEYS', 'WINHELLO', 'WEBAUTHN',
    'FIDOUNIVERSALSECONDFACTOR', 'FIDOU2F', 'U2FONDEVICE', 'U2F', 'ONDEVICEAUTHENTICATOR')

# ---------------------------------------------------------------------------
# Options, logging and exit handling
# ---------------------------------------------------------------------------

function Set-UtilityOptions {
    param(
        [string]$LogPath,
        [bool]$DebugLog,
        [string]$ProxyUrl,
        [System.Management.Automation.PSCredential]$ProxyCredential,
        [bool]$TenantProvided
    )
    $script:LogPath = $LogPath
    $script:DebugLog = $DebugLog
    $script:ProxyUrl = $ProxyUrl
    $script:ProxyCredential = $ProxyCredential
    $script:TenantProvided = $TenantProvided
}

function Get-ProxyParameters {
    $proxy = @{}
    if ($script:ProxyUrl) {
        $proxy.Proxy = $script:ProxyUrl
        if ($script:ProxyCredential) { $proxy.ProxyCredential = $script:ProxyCredential }
    }
    return $proxy
}

function Write-Log([string]$Message) {
    if (-not $script:LogPath) { return }
    $line = "{0} {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message
    try { Add-Content -LiteralPath $script:LogPath -Value $line -Encoding UTF8 } catch { }
}

# Masks passwords, codes, tokens and SAML assertions before anything is written to the log.
function Protect-LogText([string]$Text) {
    if (-not $Text) { return $Text }
    $masked = $Text -replace '("(?:Answer|Auth|Token)"\s*:\s*)"(?:\\.|[^"\\])*"', '$1"***"'
    return $masked -replace '(value\s*=\s*["''])[^"'']{200,}', '$1***'
}

# Ends the run after an error that has already been explained on screen.
function Stop-Utility {
    throw (New-Object System.OperationCanceledException 'UtilityExit')
}

# Ends the run because the user asked to leave (Ctrl+Z).
function Stop-ByUser {
    throw (New-Object System.OperationCanceledException 'UserExit')
}

function Read-UserInput([string]$Prompt) {
    $value = Read-Host -Prompt $Prompt
    if ($null -eq $value -or $value.Contains([string][char]26)) { Stop-ByUser }
    return $value.Trim()
}

function Read-UserSecret([string]$Prompt) {
    $secure = Read-Host -Prompt $Prompt -AsSecureString
    if ($null -eq $secure) { Stop-ByUser }
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try { $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
    if ($plain.Contains([string][char]26)) { Stop-ByUser }
    return $plain
}

# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------

# Full body of a failed request. Windows PowerShell 5.1 strips the HTML/XML tags from ErrorDetails,
# so the response stream is read first.
function Get-ErrorBody($ErrorRecord) {
    $body = $null
    try {
        $stream = $ErrorRecord.Exception.Response.GetResponseStream()
        if ($stream.CanSeek) { $stream.Position = 0 }
        $reader = New-Object System.IO.StreamReader($stream)
        $body = $reader.ReadToEnd()
    }
    catch { }
    if (-not $body) { $body = $ErrorRecord.ErrorDetails.Message }
    return [string]$body
}

# POSTs to CyberArk Identity. Returns StatusCode, Url (after redirects), Content and Cookie (.ASPXAUTH).
function Invoke-CyberArkHttp {
    param(
        [Parameter(Mandatory = $true)][string]$Uri,
        [string]$Body,
        [hashtable]$Headers = @{}
    )
    $ProgressPreference = 'SilentlyContinue'
    # Keep the whole body of error pages (the .NET Framework default is only 64 KB).
    [System.Net.HttpWebRequest]::DefaultMaximumErrorResponseLength = 1024
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    $allHeaders = @{ 'x-centrify-native-client' = 'true'; 'cache-control' = 'no-cache' }
    foreach ($key in $Headers.Keys) { $allHeaders[$key] = $Headers[$key] }

    $webSession = New-Object Microsoft.PowerShell.Commands.WebRequestSession

    $request = @{
        Uri             = $Uri
        Method          = 'Post'
        Headers         = $allHeaders
        ContentType     = 'application/json'
        UserAgent       = 'CyberArkIdentity-AWS-Cli'
        WebSession      = $webSession
        UseBasicParsing = $true
    }
    if ($Body) { $request.Body = [Text.Encoding]::UTF8.GetBytes($Body) }
    $proxy = Get-ProxyParameters
    foreach ($key in $proxy.Keys) { $request[$key] = $proxy[$key] }

    Write-Log "Calling $Uri"
    try {
        $response = Invoke-WebRequest @request
        $status = [int]$response.StatusCode
        $base = $response.BaseResponse
        # Windows PowerShell 5.1 exposes ResponseUri; PowerShell 7 exposes RequestMessage.
        $finalUrl = if ($base.ResponseUri) { $base.ResponseUri.AbsoluteUri } else { $base.RequestMessage.RequestUri.AbsoluteUri }
        $content = [Text.Encoding]::UTF8.GetString($response.RawContentStream.ToArray())
    }
    catch {
        $errorRecord = $_
        $failed = $errorRecord.Exception.Response
        if ($null -eq $failed) {
            Write-Log ("Error in calling " + $Uri + " : " + $_.Exception.Message)
            Write-Host "Error in calling $Uri - Please refer logs." -ForegroundColor Red
            Stop-Utility
        }
        $status = [int]$failed.StatusCode
        $finalUrl = if ($failed.ResponseUri) { $failed.ResponseUri.AbsoluteUri } else { $failed.RequestMessage.RequestUri.AbsoluteUri }
        $content = Get-ErrorBody $errorRecord
    }

    $cookie = $webSession.Cookies.GetCookies([Uri]$Uri)['.ASPXAUTH']
    Write-Log "HTTP $status from $finalUrl"
    return [pscustomobject]@{
        StatusCode = $status
        Url        = $finalUrl
        Content    = [string]$content
        Cookie     = $(if ($cookie) { $cookie.Value } else { $null })
    }
}

# Calls a JSON API. Returns Data (parsed JSON) and Response (raw).
function InvokeREST {
    param(
        [Parameter(Mandatory = $true)][string]$Endpoint,
        [Parameter(Mandatory = $true)][string]$Method,
        $ObjectContent,
        [hashtable]$Headers = @{}
    )
    $json = ConvertTo-Json -InputObject $ObjectContent -Compress -Depth 5
    if ($script:DebugLog) { Write-Log ("Request : " + (Protect-LogText $json)) }
    $response = Invoke-CyberArkHttp -Uri ($Endpoint + $Method) -Body $json -Headers $Headers

    $data = $null
    try { $data = $response.Content | ConvertFrom-Json } catch { }
    if ($null -eq $data) {
        Write-Log ("Unexpected response : " + (Protect-LogText $response.Content))
        Write-Host ("Unexpected response from " + $Endpoint + " (HTTP " + $response.StatusCode + "). Please refer logs.") -ForegroundColor Red
        Write-TenantHint
        Stop-Utility
    }
    Write-Log ("success=" + $data.success + " summary=" + $data.Result.Summary + " message=" + $data.Message)
    if ($script:DebugLog) { Write-Log ("Response : " + (Protect-LogText $response.Content)) }
    return [pscustomobject]@{ Data = $data; Response = $response }
}

# ---------------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------------

function Write-TenantHint {
    if ($script:InitialLogin -and -not $script:TenantProvided) {
        Write-Host ("Please recheck your credentials. If you are running against a non-production environment " +
            "(e.g. dev / staging), please pass your tenant URL using the command line argument:") -ForegroundColor Yellow
        Write-Host "    .\Authenticate.ps1 -Tenant <your-tenant-url>    (e.g. -Tenant abc1234.my.idaptive.app)" -ForegroundColor Yellow
    }
}

function Test-PasskeyMechanism($Mechanism) {
    $name = ([string]$Mechanism.Name).ToUpperInvariant() -replace '[ \-_]', ''
    $type = ([string]$Mechanism.Type).ToUpperInvariant() -replace '[ \-_]', ''
    return (($script:PasskeyNames -contains $name) -or ($script:PasskeyNames -contains $type) -or
        ($name -match 'FIDO|PASSKEY|WINHELLO') -or ($type -match 'ONDEVICE'))
}

function Get-MechanismPrompt($Mechanism) {
    foreach ($text in @($Mechanism.PromptMechChosen, $Mechanism.PromptSelectMech, $Mechanism.Name)) {
        if ($text) { return [string]$text }
    }
}

function Write-MatchNumber($Data) {
    $value = $Data.Result.GeneratedAuthValue
    if (-not $value) { return $false }
    Write-Host ""
    Write-Host ">>> Match this number on your mobile app: " -ForegroundColor Cyan -NoNewline
    Write-Host $value -ForegroundColor Yellow
    Write-Host ""
    return $true
}

function Stop-AuthenticationFailed([string]$Message) {
    Write-Host $Message -ForegroundColor Red
    Write-TenantHint
    Stop-Utility
}

# Polls an out-of-band mechanism (push, link) until it is completed or fails.
function Wait-OobCompletion([string]$Endpoint, [hashtable]$BaseBody, [bool]$NumberShown) {
    $body = $BaseBody.Clone()
    $body.Action = 'Poll'
    while ($true) {
        $reply = InvokeREST -Endpoint $Endpoint -Method '/Security/AdvanceAuthentication' -ObjectContent $body
        if (-not $NumberShown) { $NumberShown = Write-MatchNumber $reply.Data }
        if ($reply.Data.success -ne $true -or $reply.Data.Result.Summary -ne 'OobPending') {
            Write-Host ""
            if ($reply.Data.success -ne $true) { Stop-AuthenticationFailed "Authentication is not successful.." }
            return $reply
        }
        Write-Host "." -NoNewline
        Start-Sleep -Seconds 2
    }
}

# ---------------------------------------------------------------------------
# Windows Hello / passkey
# ---------------------------------------------------------------------------

function ConvertFrom-AnyBase64([string]$Text) {
    $value = $Text.Replace('-', '+').Replace('_', '/').TrimEnd('=')
    return [Convert]::FromBase64String($value + ('=' * ((4 - $value.Length % 4) % 4)))
}

function ConvertTo-PasskeyOptions([string]$Raw) {
    try { return $Raw | ConvertFrom-Json } catch { }
    try { return [Text.Encoding]::UTF8.GetString((ConvertFrom-AnyBase64 $Raw)) | ConvertFrom-Json } catch { }
    return [pscustomobject]@{ Challenge = $Raw }
}

function Invoke-PasskeyMechanism([string]$Endpoint, [hashtable]$BaseBody) {
    $method = '/Security/AdvanceAuthentication'
    Write-Host ""
    Write-Host "Initiating passkey / Windows Hello authentication..." -ForegroundColor Cyan

    $available = $false
    try { $available = Test-WindowsHelloAvailable }
    catch { Write-Log ("WebAuthn load error : " + $_.Exception.Message) }
    if (-not $available) {
        Write-Host "Windows WebAuthn API unavailable (requires Windows 10 build 1903 or later)." -ForegroundColor Red
        Write-Host "Please re-run and choose one of the other authentication methods configured for your account." -ForegroundColor Yellow
        Stop-Utility
    }

    $start = $BaseBody.Clone()
    $start.Action = 'StartOOB'
    $reply = InvokeREST -Endpoint $Endpoint -Method $method -ObjectContent $start
    $data = $reply.Data.Result

    $raw = @($data.ChallengeInfo, $data.ChallengeState, $data.GeneratedAuthValue, $data.Challenge) |
        Where-Object { $_ } | Select-Object -First 1
    if (-not $raw) {
        Write-Host "No WebAuthn challenge found in CyberArk response." -ForegroundColor Red
        Write-Host "Check aws-cli.log for details." -ForegroundColor Yellow
        Stop-Utility
    }
    $options = ConvertTo-PasskeyOptions ([string]$raw)

    $rpId = [string]$options.RpId
    if (-not $rpId) { $rpId = ([Uri]$Endpoint).Host }
    $origin = [string]$options.FacetId
    if (-not $origin) { $origin = $Endpoint.TrimEnd('/') }
    $challenge = [string]$options.Challenge

    $devices = $options.Devices
    if (-not $devices) { $devices = $options.allowCredentials }
    $allowed = New-Object 'System.Collections.Generic.List[byte[]]'
    foreach ($device in @($devices)) {
        $id = $device.KeyHandle
        if (-not $id) { $id = $device.id }
        if ($id) { $allowed.Add([byte[]](ConvertFrom-AnyBase64 $id)) }
    }

    # 1 = required, 2 = preferred, 3 = discouraged (Windows values)
    $verification = $options.UserVerification
    if ($null -eq $verification) { $verification = 1 }
    $userVerification = switch ([string]$verification) {
        { $_ -in '2', '3', 'required' } { 1; break }
        { $_ -in '0', 'discouraged' } { 3; break }
        default { 2 }
    }
    $timeout = 60000
    if ($options.timeout) { $timeout = [int]$options.timeout }

    # CyberArk signs over clientDataJSON with the challenge exactly as sent (hex), so build it here.
    $clientData = '{"type":"webauthn.get","challenge":' + (ConvertTo-Json -InputObject $challenge -Compress) +
        ',"origin":' + (ConvertTo-Json -InputObject $origin -Compress) + ',"crossOrigin":false}'
    $clientDataBytes = [Text.Encoding]::UTF8.GetBytes($clientData)

    Write-Host "Windows Hello / passkey prompt will appear - please authenticate..." -ForegroundColor Cyan
    try {
        $assertion = Get-WindowsHelloAssertion -RpId $rpId -ClientDataJson $clientDataBytes `
            -AllowedIds $allowed.ToArray() -UserVerification $userVerification -Timeout $timeout
    }
    catch {
        Write-Log ("Windows Hello error : " + $_.Exception.Message)
        Write-Host ("Windows Hello authentication failed: " + $_.Exception.GetBaseException().Message) -ForegroundColor Red
        Stop-Utility
    }
    Write-Host "Windows Hello authentication succeeded." -ForegroundColor Green

    $rawId = [Convert]::ToBase64String($assertion.CredentialId)
    $userHandle = $null
    if ($assertion.UserHandle) { $userHandle = [Convert]::ToBase64String($assertion.UserHandle) }
    $answer = [ordered]@{
        id        = $rawId.TrimEnd('=').Replace('+', '-').Replace('/', '_')
        rawId     = $rawId
        challenge = $challenge
        type      = 'public-key'
        response  = [ordered]@{
            clientDataJSON    = [Convert]::ToBase64String($clientDataBytes)
            authenticatorData = [Convert]::ToBase64String($assertion.AuthenticatorData)
            signature         = [Convert]::ToBase64String($assertion.Signature)
            userHandle        = $userHandle
        }
    }
    $final = $BaseBody.Clone()
    $final.Action = 'Answer'
    $final.Answer = ConvertTo-Json -InputObject $answer -Compress -Depth 5
    $reply = InvokeREST -Endpoint $Endpoint -Method $method -ObjectContent $final
    if ($reply.Data.success -ne $true) {
        Write-Host ("Passkey assertion rejected by CyberArk: " + $reply.Data.Message) -ForegroundColor Red
        Stop-Utility
    }
    return $reply
}

# Completes one authentication mechanism and returns the final server reply.
function Invoke-CyberArkMechanism($Mechanism, $AuthResult, [string]$Endpoint) {
    $body = @{
        TenantId    = $AuthResult.TenantId
        SessionId   = $AuthResult.SessionId
        MechanismId = $Mechanism.MechanismId
    }
    $method = '/Security/AdvanceAuthentication'
    Write-Log ("Mechanism " + $Mechanism.Name + " AnswerType " + $Mechanism.AnswerType)

    if (Test-PasskeyMechanism $Mechanism) {
        return Invoke-PasskeyMechanism -Endpoint $Endpoint -BaseBody $body
    }

    $prompt = Get-MechanismPrompt $Mechanism

    if ($Mechanism.AnswerType -eq 'Text') {
        $body.Action = 'Answer'
        $body.Answer = Read-UserSecret $prompt
        $reply = InvokeREST -Endpoint $Endpoint -Method $method -ObjectContent $body
        if ($reply.Data.success -ne $true) { Stop-AuthenticationFailed "Wrong Credentials.. Exiting.." }
        return $reply
    }

    $start = $body.Clone()
    $start.Action = 'StartOOB'
    $reply = InvokeREST -Endpoint $Endpoint -Method $method -ObjectContent $start
    if ($reply.Data.success -ne $true) { Stop-AuthenticationFailed ("Authentication is not successful.. " + $reply.Data.Message) }
    $numberShown = Write-MatchNumber $reply.Data

    if ($Mechanism.AnswerType -eq 'StartTextOob') {
        $choice = '2'
        if ($Mechanism.Name -eq 'SMS') {
            Write-Host "Select from following :"
            Write-Host "1. Use OTP"
            Write-Host "2. Use URL"
            $choice = Read-UserInput "Enter (1) or (2) to select"
        }
        if ($Mechanism.Name -eq 'OATH') { $choice = '1' }
        if ($choice -eq '1') {
            $body.Action = 'Answer'
            $body.Answer = Read-UserSecret $prompt
            $reply = InvokeREST -Endpoint $Endpoint -Method $method -ObjectContent $body
            if ($reply.Data.success -ne $true) { Stop-AuthenticationFailed "Wrong Credentials.. Exiting.." }
            return $reply
        }
        Write-Host "Waiting for completing authentication mechanism.. "
    }
    else {
        Write-Host ($prompt + " Waiting ......")
    }
    return Wait-OobCompletion -Endpoint $Endpoint -BaseBody $body -NumberShown $numberShown
}

# Walks through every challenge and returns the bearer token once login succeeds.
function Invoke-CyberArkChallenges($AuthResult, [string]$Endpoint) {
    $token = $null
    foreach ($challenge in @($AuthResult.Challenges)) {
        $mechanisms = @($challenge.Mechanisms)
        if ($mechanisms.Count -gt 1) {
            $number = 0
            while ($true) {
                for ($i = 0; $i -lt $mechanisms.Count; $i++) {
                    Write-Host ("{0} : {1}" -f ($i + 1), (Get-MechanismPrompt $mechanisms[$i]))
                }
                $choice = Read-UserInput "Please choose the mechanism"
                if ([int]::TryParse($choice, [ref]$number) -and $number -ge 1 -and $number -le $mechanisms.Count) { break }
            }
            $mechanism = $mechanisms[$number - 1]
        }
        else {
            $mechanism = $mechanisms[0]
        }

        $reply = Invoke-CyberArkMechanism -Mechanism $mechanism -AuthResult $AuthResult -Endpoint $Endpoint
        if ($reply.Data.Result.Summary -eq 'LoginSuccess') {
            $token = $reply.Response.Cookie
            if (-not $token) { $token = $reply.Data.Result.Auth }
        }
    }
    if (-not $token) { Stop-AuthenticationFailed "Authentication is not successful.." }
    return $token
}

# Full interactive login. Returns Endpoint, BearerToken and Username.
function InteractiveLogin-GetToken {
    param(
        [Parameter(Mandatory = $true)][string]$Endpoint,
        [Parameter(Mandatory = $true)][string]$Username
    )
    $script:InitialLogin = $true
    try {
        $startBody = @{ User = $Username; Version = '1.0' }
        $reply = InvokeREST -Endpoint $Endpoint -Method '/Security/StartAuthentication' -ObjectContent $startBody
        if ($reply.Data.success -ne $true) { Stop-AuthenticationFailed "Invalid User" }

        # Repeat against the user's own pod if CyberArk redirects us.
        if ($reply.Data.Result.PodFqdn) {
            $Endpoint = "https://" + $reply.Data.Result.PodFqdn
            Write-Log "Redirecting to $Endpoint"
            $reply = InvokeREST -Endpoint $Endpoint -Method '/Security/StartAuthentication' -ObjectContent $startBody
            if ($reply.Data.success -ne $true) {
                if ($reply.Data.Result.ShowCaptcha) {
                    Write-Host ""
                    Write-Host "Account temporarily locked - too many failed attempts." -ForegroundColor Red
                    Write-Host "To unlock:" -ForegroundColor Yellow
                    Write-Host "  1. Open $Endpoint in a browser and log in with Mobile Authenticator." -ForegroundColor Yellow
                    Write-Host "  2. Wait 5-10 minutes, then re-run the utility." -ForegroundColor Yellow
                    Stop-Utility
                }
                Stop-AuthenticationFailed ("Authentication failed: " + $reply.Data.Message)
            }
        }

        $token = Invoke-CyberArkChallenges -AuthResult $reply.Data.Result -Endpoint $Endpoint
        return [pscustomobject]@{ Endpoint = $Endpoint; BearerToken = $token; Username = $Username }
    }
    finally {
        $script:InitialLogin = $false
    }
}

# Step-up authentication required by some applications. Returns the elevated bearer token.
function Elevate($Session, [string]$Challenge, [string]$ElevateValue) {
    $body = @{ Version = '1.0'; elevate = $ElevateValue; ChallengeStateId = $Challenge }
    $reply = InvokeREST -Endpoint $Session.Endpoint -Method '/security/startchallenge' -ObjectContent $body `
        -Headers @{ Authorization = "Bearer " + $Session.BearerToken }
    if ($reply.Data.success -ne $true) { Stop-AuthenticationFailed ("Additional authentication failed. " + $reply.Data.Message) }
    return Invoke-CyberArkChallenges -AuthResult $reply.Data.Result -Endpoint $Session.Endpoint
}

Export-ModuleMember -Function Set-UtilityOptions, Get-ProxyParameters, Write-Log, Protect-LogText, Get-ErrorBody, Stop-Utility, Stop-ByUser,
    Read-UserInput, Invoke-CyberArkHttp, InvokeREST, InteractiveLogin-GetToken, Elevate
