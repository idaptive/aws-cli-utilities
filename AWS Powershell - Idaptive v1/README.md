# AWS PowerShell utility for CyberArk Identity (Windows)

`Authenticate.ps1` signs you in to CyberArk Identity, lists your AWS applications, lets you pick an AWS role, and writes temporary credentials to `%USERPROFILE%\.aws\credentials` as a profile named `<role-name>_profile`.

This utility is for Windows only. On macOS, use the Python utility.

Reference: https://identity-developer.cyberark.com/docs/aws-powershell-utility-v10

---

## 1. Prerequisites

| Item | Requirement |
|------|-------------|
| Windows | Windows 10 or 11. Windows Hello / passkey needs build 1903 or later. |
| PowerShell | Windows PowerShell 5.1, which is included with Windows. |
| Extra modules | None. AWS Tools for PowerShell and Python are not required. |
| Network | Access to your CyberArk Identity tenant and to the AWS STS endpoint of your partition. |
| AWS CLI v2 (optional) | Only needed to use the profile with `aws` commands. |

---

## 2. Set up (once)

**Step 1 - Unzip the folder** anywhere, for example `C:\Tools\AWS-Powershell`.

**Step 2 - Open PowerShell and go to the folder**

```powershell
cd "C:\Tools\AWS-Powershell"
```

**Step 3 - Allow the scripts to run**

Files that come from a download are blocked by Windows. Unblock them and allow local scripts:

```powershell
Get-ChildItem *.ps1, *.psm1 | Unblock-File
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

---

## 3. Run

```powershell
# Production, single tenant
.\Authenticate.ps1

# Multiple tenants, dev, staging
.\Authenticate.ps1 -Tenant abc1234.my.idaptive.app
```

| Argument | Description |
|----------|-------------|
| `-Tenant`, `-t` | Tenant URL or name. A name without a dot gets `.idaptive.app` appended. Optional for production users with a single tenant (defaults to `cloud.idaptive.app`). **Required** for non-production environments. |
| `-App`, `-a` | Show only the apps whose template name, app name or AppKey equals the value (case is ignored). If only one matches, it is selected and you go straight to the roles. Username/password apps are never shown. |
| `-List`, `-l` | List your AWS apps (name, template name, AppKey), 10 at a time. At every page, type an app number to open it and pick a role, press Enter for more, or `q` to quit. `-List all` also lists non-AWS apps, except username/password ones. Can't be combined with `-App`. |
| `-Region`, `-r` | AWS region. Detected from the role's partition if not given. |
| `-Duration` | Session duration in seconds. Default 3600, maximum 43200 (also limited by the role). |
| `-Location` | Credentials file. Default `%USERPROFILE%\.aws\credentials`. |
| `-Debug`, `-d` | Writes request and response details to the log. |
| `-Version`, `-v` | Prints the version. |
| `-Help`, `-h` | Prints usage. |

### Finding and selecting an app

Use a single dash. `--app` is not accepted by PowerShell.

```powershell
.\Authenticate.ps1 -List                    # your AWS apps
.\Authenticate.ps1 -List all                # all apps
.\Authenticate.ps1 -App AWSConsoleSAML      # by template name
.\Authenticate.ps1 -App "AWS Dev"           # by app name (quote names with spaces)
```

If a login without `-Tenant` fails, the utility asks you to recheck your credentials and, for non-production, to pass your tenant URL.

---

## 4. Signing in

1. Enter your username.
2. Answer each challenge. If you have more than one method, choose it from the numbered menu.
3. Choose the AWS application, then the role. Type `q` to quit.
4. Use the profile:

```powershell
aws s3 ls --profile <role-name>_profile

# AWS Tools for PowerShell, if you use them
Get-S3Bucket -ProfileName <role-name>_profile -Region us-east-1
```

| Method | What happens |
|--------|--------------|
| Password | Typed without echo. |
| Mobile Authenticator | Approve on your phone and match the number shown in the console. |
| Email / SMS | Enter the code, or open the link. |
| Windows Hello / passkey | The Windows Security prompt appears. |

Press **Ctrl+C**, or **Ctrl+Z** then Enter, to exit.

---

## 5. Proxy and troubleshooting

* **Proxy (optional):** create `proxy.properties` in this folder:

  ```ini
  [Proxy]
  proxy=yes
  http_proxy=
  https_proxy=http://proxy.example.com:8080
  proxy_user=
  proxy_password=
  ```

* **Log file:** `aws-cli.log` in this folder. Passwords, codes and tokens are masked.
* **"... cannot be loaded because running scripts is disabled" or "not digitally signed":** repeat Step 3. If it still fails, your organization may manage the execution policy.
* **"Account temporarily locked":** log in once through the browser with Mobile Authenticator, wait 5-10 minutes, and try again.
* **"Unable to open the selected application":** the message below it comes from CyberArk. Contact your administrator about the application or policy. You return to the app list and can pick another app.
