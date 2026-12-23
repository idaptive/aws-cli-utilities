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

# AWS applications, SAML roles, STS and the credentials file.

# Not -Force: this must be the same module instance that Init.psm1 configured.
Import-Module (Join-Path $PSScriptRoot 'PowerShell.REST.psm1') -DisableNameChecking

# AWS partition -> DNS suffix of the regional STS endpoint, default region, and how the
# region names of that partition start (none for standard AWS).
$script:Partitions = @{
    'aws'        = @{ Suffix = 'amazonaws.com'; Region = 'us-east-1' }
    'aws-cn'     = @{ Suffix = 'amazonaws.com.cn'; Region = 'cn-north-1'; Prefix = 'cn-' }
    'aws-us-gov' = @{ Suffix = 'amazonaws.com'; Region = 'us-gov-west-1'; Prefix = 'us-gov-' }
    'aws-eusc'   = @{ Suffix = 'amazonaws.eu'; Region = 'eusc-de-east-1'; Prefix = 'eusc-' }
    'aws-iso'    = @{ Suffix = 'c2s.ic.gov'; Region = 'us-iso-east-1'; Prefix = 'us-iso-' }
    'aws-iso-b'  = @{ Suffix = 'sc2s.sgov.gov'; Region = 'us-isob-east-1'; Prefix = 'us-isob-' }
    'aws-iso-e'  = @{ Suffix = 'cloud.adc-e.uk'; Region = 'eu-isoe-west-1'; Prefix = 'eu-isoe-' }
    'aws-iso-f'  = @{ Suffix = 'csp.hci.ic.gov'; Region = 'us-isof-east-1'; Prefix = 'us-isof-' }
}

# AWS sign-in host (where the SAML response is addressed) -> partition.
# The ISO partitions are not listed, so no mismatch check is done for them.
$script:SignInHosts = @{
    'signin.aws.amazon.com'       = 'aws'
    'signin.amazonaws.cn'         = 'aws-cn'
    'signin.amazonaws-us-gov.com' = 'aws-us-gov'
    'signin.amazonaws-eusc.eu'    = 'aws-eusc'
    'signin.amazonaws.eu'         = 'aws-eusc'
}

# (text found in the server message, hint to show), checked in order.
$script:AppErrorHints = @(
    @{ Pattern = 'have permission|not authorized|access denied|not allowed'
       Hint    = 'You may not be assigned to this application, or an access policy is blocking you.' },
    @{ Pattern = 'not found|does not exist|no longer|deleted|removed'
       Hint    = 'The application may have been removed or is no longer available.' },
    @{ Pattern = 'disabled|inactive|not active'
       Hint    = 'The application may be disabled.' },
    @{ Pattern = 'policy'
       Hint    = 'An access policy appears to be blocking this launch.' },
    @{ Pattern = 'mfa|multi-factor|authentication|challenge'
       Hint    = 'Additional authentication may be required by policy.' }
)

# ---------------------------------------------------------------------------
# Applications
# ---------------------------------------------------------------------------

function Get-UserApps($Session) {
    $reply = InvokeREST -Endpoint $Session.Endpoint -Method '/uprest/getupdata' -ObjectContent @{} `
        -Headers @{ Authorization = "Bearer " + $Session.BearerToken }
    return @($reply.Data.Result.Apps | Where-Object { $_ })
}

function Get-AppKey($App) {
    if ($App.AppKey) { return [string]$App.AppKey }
    return [string]$App._RowKey
}

function Get-AppDisplayName($App) {
    if ($App.DisplayName) { return [string]$App.DisplayName }
    return [string]$App.Name
}

function Test-AwsApp($App) {
    return (($App.TemplateName -clike '*AWS*' -or $App.Name -clike '*AWS*' -or $App.TemplateName -clike '*Amazon*') -and
        $App.WebAppType -ne 'UsernamePassword')
}

# -App value: the app's TemplateName, or its exact name or AppKey. Case is ignored.
function Test-AppMatch($App, [string]$Requested) {
    $target = $Requested.Trim()
    if (-not $target -or $App.WebAppType -eq 'UsernamePassword') { return $false }
    foreach ($value in @($App.TemplateName, $App.DisplayName, $App.Name, (Get-AppKey $App))) {
        if (([string]$value).Trim() -eq $target) { return $true }
    }
    return $false
}

# Shows the apps a page at a time. At every page the user can pick an app, go on, or quit.
function Show-AppList($Session, $Apps, [string]$Region, [int]$Duration, [string]$Location, [int]$PageSize = 10) {
    $start = 0
    while ($true) {
        $shown = [Math]::Min($start + $PageSize, $Apps.Count)
        for ($i = $start; $i -lt $shown; $i++) {
            Write-Host ("{0} : {1} | {2} | {3}" -f ($i + 1), (Get-AppDisplayName $Apps[$i]), $Apps[$i].TemplateName, (Get-AppKey $Apps[$i]))
        }
        if ($shown -lt $Apps.Count) { $more = ', press Enter for more' }
        elseif ($Apps.Count -gt $PageSize) { $more = ', press Enter to start again' }
        else { $more = '' }
        while ($true) {
            $answer = Read-UserInput ("Showing $($start + 1)-$shown of $($Apps.Count). Type an app number to open it$more, or q to quit")
            if ($answer -in 'q', 'quit') { Write-Host "Exiting.."; return }
            if ($answer -eq '') {
                if (-not $more) { continue }   # everything is already on screen
                $start = if ($shown -lt $Apps.Count) { $shown } else { 0 }
                break
            }
            $number = 0
            if (-not [int]::TryParse($answer, [ref]$number) -or $number -lt 1 -or $number -gt $Apps.Count) {
                Write-Host "Please type an app number between 1 and $($Apps.Count), or q."
                continue
            }
            $picked = $Apps[$number - 1]
            # Apps of these types can never return AWS roles.
            if ($picked.WebAppType -in 'Bookmark', 'Link', 'OpenIDConnect') {
                Write-Host "'$(Get-AppDisplayName $picked)' is not a SAML application, so it has no AWS roles. Please pick another."
                continue
            }
            Open-AwsApp $Session $picked $Region $Duration $Location
            break                              # show the same page again
        }
    }
}

# Launches the app and lets the user create profiles from its roles.
function Open-AwsApp($Session, $Picked, [string]$Region, [int]$Duration, [string]$Location) {
    $saml = Get-AppSaml -Session $Session -AppKey (Get-AppKey $Picked)
    if (-not $saml) { return }
    $roles = @(Get-SamlRoles $saml)
    if ($roles.Count -eq 0) {
        Write-Host "No AWS roles available for this application." -ForegroundColor Red
        return
    }
    while ($true) {
        $role = Select-AwsRole $roles
        if (-not $role) { break }
        New-AwsProfile -RoleInfo $role -Saml $saml -Region $Region -Duration $Duration -Location $Location
        if ($roles.Count -eq 1) { break }
    }
}

function Get-HtmlElementText([string]$Html, [string]$CssClass) {
    $pattern = '<(?<tag>\w+)\b[^>]*\bclass\s*=\s*["''][^"'']*(?<![\w-])' + $CssClass + '(?![\w-])[^"'']*["''][^>]*>(?<body>.*?)</\k<tag>>'
    $match = [regex]::Match($Html, $pattern, 'Singleline, IgnoreCase')
    if (-not $match.Success) { return '' }
    $text = [System.Net.WebUtility]::HtmlDecode(($match.Groups['body'].Value -replace '<[^>]+>', ' '))
    $text = $text -replace '[\u2018\u2019]', "'" -replace '[\u201C\u201D]', '"'
    return ($text -replace '\s+', ' ').Trim()
}

# Works out why handleAppClick did not return SAML, based on what the server actually sent.
function Get-AppFailure($Response) {
    $html = [string]$Response.Content
    $title = Get-HtmlElementText $html 'error-title'
    $message = Get-HtmlElementText $html 'error-text'
    if ($title -or $message) {
        $details = Get-HtmlElementText $html 'error-details'
        $lines = @()
        if ($message) { $lines += $message }
        if ($details -and $details -notmatch 'no additional diagnostic information') { $lines += "Details: $details" }
        $hint = $null
        foreach ($entry in $script:AppErrorHints) {
            if ("$message $details" -match $entry.Pattern) { $hint = $entry.Hint; break }
        }
        if (-not $title) { $title = 'Unable to launch the application' }
        return @{ Headline = $title; Lines = $lines; Hint = $hint }
    }

    $body = $null
    try { $body = $html | ConvertFrom-Json } catch { }
    if ($body) {
        $text = @($body.Message, $body.ErrorMessage, $body.error_description, $body.error,
            $body.Result.Message, $body.Result.ErrorMessage, $body.Result.Error) |
            Where-Object { $_ } | Select-Object -First 1
        if ($text) { return @{ Headline = 'The server rejected the application launch'; Lines = @([string]$text); Hint = $null } }
    }

    $status = $Response.StatusCode
    if ($status -eq 401 -or $status -eq 403) {
        return @{ Headline = "Access to the application was denied (HTTP $status)"; Lines = @()
            Hint = 'Your session may have expired or you do not have permission. Please run the utility again.' }
    }
    if ($status -eq 404) { return @{ Headline = 'Application not found (HTTP 404)'; Lines = @(); Hint = 'The application may have been removed.' } }
    if ($status -ge 400) { return @{ Headline = "The server returned an error (HTTP $status)"; Lines = @(); Hint = $null } }
    if ($Response.Url -match 'login' -or $html -match 'standalonelogin') {
        return @{ Headline = 'Your session is no longer valid'; Lines = @(); Hint = 'Please run the utility again and log in.' }
    }
    return @{ Headline = 'The application did not return a SAML response'; Lines = @()
        Hint = 'This may not be a SAML application (e.g. OIDC, WS-Fed or a bookmark), or it is not configured for AWS sign-in.' }
}

function Get-SamlFromHtml([string]$Html) {
    foreach ($tag in [regex]::Matches($Html, '<input\b[^>]*>', 'IgnoreCase')) {
        if ($tag.Value -match '\bname\s*=\s*["'']SAMLResponse["'']' -and $tag.Value -match '\bvalue\s*=\s*["'']([^"'']*)["'']') {
            return [System.Net.WebUtility]::HtmlDecode($Matches[1])
        }
    }
    # Fallback: any other self-closing input (not TARGET) whose value really is a SAML response.
    foreach ($tag in [regex]::Matches($Html, '<input\b[^>]*/>', 'IgnoreCase')) {
        if ($tag.Value -match '\bname\s*=\s*["'']TARGET["'']') { continue }
        if ($tag.Value -match '\bvalue\s*=\s*["'']([^"'']+)["'']') {
            $value = [System.Net.WebUtility]::HtmlDecode($Matches[1])
            try {
                if ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($value)) -match 'SAML:2\.0') { return $value }
            }
            catch { }
        }
    }
    return ''
}

# Launches the application (with step-up authentication if required) and returns the SAML assertion.
function Get-AppSaml($Session, [string]$AppKey) {
    $uri = $Session.Endpoint + "/uprest/handleAppClick?appkey=" + $AppKey
    $headers = @{ Authorization = "Bearer " + $Session.BearerToken }
    $response = Invoke-CyberArkHttp -Uri $uri -Headers $headers

    if ($response.Url -match 'elevate') {
        Add-Type -AssemblyName System.Web
        $query = [System.Web.HttpUtility]::ParseQueryString(([Uri]$response.Url).Query)
        $challenge = $query['challengeId']
        $token = Elevate -Session $Session -Challenge $challenge -ElevateValue $query['elevate']
        $headers = @{ Authorization = "Bearer " + $token; 'X-CFY-CHALLENGEID' = $challenge }
        $body = ConvertTo-Json -InputObject @{ ChallengeStateId = $challenge } -Compress
        $response = Invoke-CyberArkHttp -Uri $uri -Headers $headers -Body $body
    }

    $saml = Get-SamlFromHtml $response.Content
    if (-not $saml) {
        $failure = Get-AppFailure $response
        Write-Log ("No SAML response. HTTP " + $response.StatusCode + " " + $response.Url + " : " + $failure.Headline)
        Write-Log ("App response : " + (Protect-LogText $response.Content))
        Write-Host ""
        Write-Host ("Unable to open the selected application: " + $failure.Headline) -ForegroundColor Red
        foreach ($line in $failure.Lines) { Write-Host "  $line" }
        if ($failure.Hint) { Write-Host ("  " + $failure.Hint) -ForegroundColor Yellow }
        Write-Host "  (See aws-cli.log for the server response.)"
        return ''   # the caller shows the app list again
    }
    return $saml
}

# ---------------------------------------------------------------------------
# Roles
# ---------------------------------------------------------------------------

function Get-SamlRoles([string]$Saml) {
    $xml = New-Object System.Xml.XmlDocument
    $xml.XmlResolver = $null
    $xml.LoadXml([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Saml)))
    $values = $xml.SelectNodes("//*[local-name()='Attribute'][@Name='https://aws.amazon.com/SAML/Attributes/Role']/*[local-name()='AttributeValue']")
    foreach ($value in $values) {
        # The role and provider ARNs can come in either order, so pick them by type.
        $parts = @($value.InnerText.Split(',') | ForEach-Object { $_.Trim() })
        $role = $parts | Where-Object { $_ -like '*:role/*' } | Select-Object -First 1
        $principal = $parts | Where-Object { $_ -like '*:saml-provider/*' } | Select-Object -First 1
        if ($role -and $principal) { [pscustomobject]@{ Role = $role; Principal = $principal } }
        else { Write-Log ("Ignoring unrecognised role entry in SAML: " + $value.InnerText) }
    }
}

# Partition of the AWS sign-in URL the SAML response was issued for, or $null if unknown.
function Get-SignInPartition([string]$Saml) {
    try {
        $xml = New-Object System.Xml.XmlDocument
        $xml.XmlResolver = $null
        $xml.LoadXml([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Saml)))
        $urls = @($xml.DocumentElement.GetAttribute('Destination'))
        $urls += @($xml.SelectNodes("//*[local-name()='SubjectConfirmationData']") |
                ForEach-Object { $_.GetAttribute('Recipient') })
        foreach ($url in $urls) {
            $uri = $null
            if (-not [Uri]::TryCreate($url, [UriKind]::Absolute, [ref]$uri)) { continue }
            foreach ($signIn in $script:SignInHosts.Keys) {
                if ($uri.Host -eq $signIn -or $uri.Host.EndsWith(".$signIn")) { return $script:SignInHosts[$signIn] }
            }
        }
    }
    catch { Write-Log ("Could not read the sign-in URL from the SAML response : " + $_.Exception.Message) }
    return $null
}

# Returns the chosen role, or $null if the user wants to leave the role list.
function Select-AwsRole($Roles) {
    Write-Host ('-' * 80)
    Write-Host ""
    Write-Host "Select a role to login. Choose one role at a time. This" -ForegroundColor Green
    Write-Host "selection might be displayed multiple times to facilitate" -ForegroundColor Green
    Write-Host "multiple profile creations." -ForegroundColor Green
    Write-Host "Type 'q' to exit." -ForegroundColor Green
    Write-Host ""
    Write-Host "Please choose the role you would like to assume -"

    if ($Roles.Count -eq 1) {
        Write-Host ("1: " + $Roles[0].Role)
        Write-Host "Selecting above role."
        $number = 1
    }
    else {
        for ($i = 0; $i -lt $Roles.Count; $i++) { Write-Host ("[ {0} ]:  {1}" -f ($i + 1), $Roles[$i].Role) }
        do { $choice = Read-UserInput "Please select" } while ($choice -eq '')
        $number = 0
        if (-not [int]::TryParse($choice, [ref]$number)) { return $null }
        if ($number -lt 1 -or $number -gt $Roles.Count) {
            Write-Host "You have selected a wrong role.."
            Stop-Utility
        }
    }
    Write-Host ("You Chose :  " + $Roles[$number - 1].Role)
    return $Roles[$number - 1]
}

# ---------------------------------------------------------------------------
# AWS STS and credentials file
# ---------------------------------------------------------------------------

function Get-StsTarget([string]$RoleArn, [string]$Region) {
    $partition = $RoleArn.Split(':')[1]
    $config = $script:Partitions[$partition]
    if (-not $config) {
        Write-Host "WARNING: Unknown partition '$partition' in role ARN. Falling back to standard AWS." -ForegroundColor Yellow
        $config = $script:Partitions['aws']
    }
    $Region = $Region.ToLowerInvariant()
    if ($Region -and -not (Test-RegionInPartition $config $Region)) {
        Write-Host "WARNING: Region '$Region' is not in partition '$partition'. Using $($config.Region) instead." -ForegroundColor Yellow
        $Region = ''
    }
    if (-not $Region) { $Region = $config.Region }
    $endpoint = "https://sts.$Region." + $config.Suffix
    return [pscustomobject]@{ Partition = $partition; Region = $Region; Endpoint = $endpoint }
}

function Test-RegionInPartition($Config, [string]$Region) {
    if ($Config.Prefix) { return $Region.StartsWith($Config.Prefix) }
    # Standard AWS: any region that does not belong to another partition.
    foreach ($other in $script:Partitions.Values) {
        if ($other.Prefix -and $Region.StartsWith($other.Prefix)) { return $false }
    }
    return $true
}

# AssumeRoleWithSAML needs no AWS credentials, so it is called directly (no AWS modules required).
function Request-SamlCredentials($Target, [string]$RoleArn, [string]$PrincipalArn, [string]$Saml, [int]$Duration) {
    $form = [ordered]@{
        Action          = 'AssumeRoleWithSAML'
        Version         = '2011-06-15'
        RoleArn         = $RoleArn
        PrincipalArn    = $PrincipalArn
        SAMLAssertion   = $Saml
        DurationSeconds = $Duration
    }
    $body = ($form.Keys | ForEach-Object { $_ + '=' + [System.Net.WebUtility]::UrlEncode([string]$form[$_]) }) -join '&'
    $proxy = Get-ProxyParameters
    $ProgressPreference = 'SilentlyContinue'
    Write-Log ("STS " + $Target.Endpoint + " role " + $RoleArn)

    try {
        $response = Invoke-WebRequest -Uri $Target.Endpoint -Method Post -Body $body -UseBasicParsing `
            -ContentType 'application/x-www-form-urlencoded' @proxy
    }
    catch {
        $failed = $_.Exception.Response
        $detail = if ($failed) { Get-ErrorBody $_ }
        if ($failed) {
            $reason = $_.Exception.Message
            try {
                $stsError = ([xml]$detail).ErrorResponse.Error
                if ($stsError.Code) { $reason = $stsError.Code + ": " + $stsError.Message }
            }
            catch { }
            Write-Log "STS error : $reason"
            Write-Host "Access Denied. Please check.. $reason" -ForegroundColor Red
        }
        else {
            Write-Log ("STS connection error : " + $_.Exception.Message)
            Write-Host ""
            Write-Host ("ERROR: Could not reach the AWS STS endpoint for partition '" + $Target.Partition + "':") -ForegroundColor Red
            Write-Host ("  Endpoint : " + $Target.Endpoint)
            Write-Host ("  Detail   : " + $_.Exception.Message)
            Write-Host ""
            Write-Host "This usually means one of:"
            Write-Host "  1. Your machine is not connected to a network that can reach this AWS partition."
            Write-Host "  2. A proxy or firewall is blocking the connection."
            if ($Target.Partition -eq 'aws-eusc') {
                Write-Host "  3. The AWS European Sovereign Cloud (aws-eusc) is only accessible from"
                Write-Host "     within the EU Sovereign Cloud network or through approved connectivity."
            }
        }
        return $null
    }
    return ([xml]$response.Content).AssumeRoleWithSAMLResponse.AssumeRoleWithSAMLResult.Credentials
}

# Adds or updates one profile and leaves every other line of the file as it was.
function Save-AwsProfile([string]$Path, [string]$ProfileName, $Settings) {
    $folder = Split-Path -Parent $Path
    if ($folder -and -not (Test-Path -LiteralPath $folder)) { New-Item -ItemType Directory -Path $folder | Out-Null }
    $lines = @()
    if (Test-Path -LiteralPath $Path) { $lines = @([IO.File]::ReadAllLines($Path)) }

    $output = New-Object System.Collections.Generic.List[string]
    $newLines = @($Settings.Keys | ForEach-Object { "$_ = " + $Settings[$_] })
    $inProfile = $false
    $found = $false
    foreach ($line in $lines) {
        if ($line -match '^\s*\[(.*)\]\s*$') {
            $inProfile = ($Matches[1].Trim() -ceq $ProfileName)
            $output.Add($line)
            if ($inProfile -and -not $found) {
                $found = $true
                foreach ($item in $newLines) { $output.Add($item) }
            }
            continue
        }
        # Inside our profile, drop the old values of the keys just written.
        if ($inProfile -and $line -match '^\s*([^=#;\s]+)\s*=' -and $Settings.Contains($Matches[1].ToLowerInvariant())) { continue }
        $output.Add($line)
    }
    if (-not $found) {
        if ($output.Count -gt 0 -and $output[$output.Count - 1].Trim()) { $output.Add('') }
        $output.Add("[$ProfileName]")
        foreach ($item in $newLines) { $output.Add($item) }
        $output.Add('')
    }
    # No BOM: the AWS CLI cannot read a credentials file that starts with one.
    [IO.File]::WriteAllLines($Path, $output, (New-Object System.Text.UTF8Encoding($false)))
}

function New-AwsProfile($RoleInfo, [string]$Saml, [string]$Region, [int]$Duration, [string]$Location) {
    $target = Get-StsTarget $RoleInfo.Role $Region
    $signInPartition = Get-SignInPartition $Saml
    if ($signInPartition -and $signInPartition -ne $target.Partition) {
        Write-Host ""
        Write-Host "WARNING: This application signs in to the '$signInPartition' partition, but the selected role belongs to '$($target.Partition)'." -ForegroundColor Yellow
        Write-Host "AWS is likely to reject it. Ask your administrator to check the application's role and provider ARNs." -ForegroundColor Yellow
        Write-Host ""
        Write-Log ("Partition mismatch: sign-in $signInPartition, role " + $RoleInfo.Role)
    }
    $credentials = Request-SamlCredentials -Target $target -RoleArn $RoleInfo.Role -PrincipalArn $RoleInfo.Principal `
        -Saml $Saml -Duration $Duration
    if (-not $credentials) { return }

    $profileName = $RoleInfo.Role.Split('/')[1] + '_profile'
    Save-AwsProfile -Path $Location -ProfileName $profileName -Settings ([ordered]@{
            output                = 'json'
            region                = $target.Region
            aws_access_key_id     = $credentials.AccessKeyId
            aws_secret_access_key = $credentials.SecretAccessKey
            aws_session_token     = $credentials.SessionToken
        })

    Write-Host ""
    Write-Host ('-' * 80)
    Write-Host ("Your profile is created. It will expire at " + $credentials.Expiration)
    Write-Host "Use --profile $profileName for the commands"
    Write-Host "Example - "
    Write-Host "aws s3 ls --profile $profileName"
    Write-Host ('-' * 80)
}

# ---------------------------------------------------------------------------
# Main flow
# ---------------------------------------------------------------------------

function Authenticate-AWS {
    param(
        [string]$Endpoint,
        [string]$Region,
        [int]$Duration,
        [string]$Location,
        [string]$App,
        [string]$ListScope   # '' = sign in as usual, 'aws' or 'all' = only list the apps
    )
    do { $username = Read-UserInput "Please enter your username" } while ($username -eq '')
    $session = InteractiveLogin-GetToken -Endpoint $Endpoint -Username $username

    $userApps = @(Get-UserApps $session)

    if ($ListScope) {
        if ($ListScope -eq 'all') { $listed = @($userApps | Where-Object { $_.WebAppType -ne 'UsernamePassword' }) }
        else { $listed = @($userApps | Where-Object { Test-AwsApp $_ }) }
        if ($listed.Count -eq 0) { Write-Host "No applications to list for the user $username" }
        else { Show-AppList $session $listed $Region $Duration $Location }
        return
    }

    $appHintEnd = "again with -List all to see all your apps, or with -App `"<app name>`" if you know the name."
    if ($App) { $apps = @($userApps | Where-Object { Test-AppMatch $_ $App }) }
    else { $apps = @($userApps | Where-Object { Test-AwsApp $_ }) }
    if ($apps.Count -eq 0) {
        if ($App) { Write-Host "No application matching '$App' for the user $username. Run with -List all to see your apps." }
        else {
            Write-Host "No AWS Applications to select for the user $username"
            Write-Host "Don't see your app? Run $appHintEnd" -ForegroundColor Yellow
        }
        return
    }

    while ($true) {
        Write-Host "Select the aws app to login. Type 'quit' or 'q' to exit"
        for ($i = 0; $i -lt $apps.Count; $i++) {
            Write-Host ("{0} : {1} | {2}" -f ($i + 1), (Get-AppDisplayName $apps[$i]), (Get-AppKey $apps[$i]))
        }
        if (-not $App) {
            # At the app prompt the user has to leave it before running again.
            $lead = if ($apps.Count -gt 1) { 'Type q to exit, then run' } else { 'Run' }
            Write-Host "Don't see your app? $lead $appHintEnd" -ForegroundColor Yellow
        }
        $number = 1
        if ($apps.Count -gt 1) {
            $choice = Read-UserInput "Enter Number"
            if ($choice -eq '') { continue }
            if (-not [int]::TryParse($choice, [ref]$number)) {
                Write-Host "Exiting.."
                break
            }
            if ($number -lt 1 -or $number -gt $apps.Count) { continue }
        }

        Open-AwsApp $session $apps[$number - 1] $Region $Duration $Location
        if ($apps.Count -eq 1) { break }
    }
    Write-Log "Done"
}

Export-ModuleMember -Function Authenticate-AWS
