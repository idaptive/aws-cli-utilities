# AWS CLI utility for CyberArk Identity (Idaptive)

`AWSCLI.py` signs you in to CyberArk Identity from the command line, lists the AWS applications assigned to you, lets you pick an AWS role from the SAML assertion, and writes temporary credentials to `~/.aws/credentials` as a profile named `<role-name>_profile`.

Reference: https://identity-developer.cyberark.com/docs/aws-cli

---

## 1. Prerequisites

| Item | Requirement |
|------|-------------|
| Python | 3.10 or later (`fido2` 2.x needs it). Install it first; see Step 1 in section 2 (Windows) or 3 (macOS). |
| pip | Comes with Python. Used in Step 5 to install the libraries below. |
| Network | Access to your CyberArk Identity tenant and to the AWS STS endpoint of your partition (`aws`, `aws-cn`, `aws-us-gov`, `aws-eusc`, ...) |
| AWS CLI v2 (optional) | Only needed to *use* the generated profile, e.g. `aws s3 ls --profile ...` |
| Windows Hello / passkey (Windows only) | Windows 10 build 1903 or later |

### Python packages (installed in Step 5, after Python and the virtual environment)

| Package | Needed on | Purpose |
|---------|-----------|---------|
| `requests` | Windows and macOS | REST calls to CyberArk Identity |
| `boto3` (installs `botocore`) | Windows and macOS | STS `AssumeRoleWithSAML` |
| `colorama` | Windows and macOS | Coloured console output |
| `fido2>=2.0` | Windows only | Windows Hello / passkey |

The other imports (`argparse`, `json`, `configparser`, `logging`, ...) are part of the Python standard library.

---

## 2. Install and run on Windows (PowerShell)

Follow the steps in this order: Python first, then the virtual environment, then the libraries.

**Step 1 - Install Python 3.10 or later**

Download the installer from https://www.python.org/downloads/windows/ and run it. Tick **"Add python.exe to PATH"** on the first screen. Or install it from PowerShell:

```powershell
winget install Python.Python.3.12
```

Close PowerShell and open a new window, then check the install:

```powershell
py --version
```

It should print `Python 3.10` or higher. If Windows opens the Microsoft Store instead, Python isn't installed yet (or the Store shortcut is taking over): install it as above, or turn off the "python.exe" and "python3.exe" entries under *Settings > Apps > Advanced app settings > App execution aliases*.

**Step 2 - Go to the utility folder**

The utility reads `proxy.properties` from the current directory, so always run it from its own folder:

```powershell
cd "C:\path\to\AWS CLI - Idaptive V1"
```

**Step 3 - Create the virtual environment** (once)

```powershell
py -3 -m venv .venv
```

**Step 4 - Activate the virtual environment** (every new PowerShell window)

```powershell
.\.venv\Scripts\Activate.ps1
```

The prompt now starts with `(.venv)`. If PowerShell blocks the script, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once, or use `cmd` and `.venv\Scripts\activate.bat` instead.

**Step 5 - Install the libraries** (once, with the environment active)

```powershell
python -m pip install --upgrade pip
pip install requests boto3 colorama fido2
```

**Step 6 - Make sure the AWS config folder exists** (once)

```powershell
mkdir $HOME\.aws -ErrorAction SilentlyContinue
```

**Step 7 - Run**

```powershell
# Production, single tenant
python AWSCLI.py

# Multiple tenants, dev, staging
python AWSCLI.py -tenant abc1234.my.idaptive.app
```

Next time, only repeat steps 2, 4 and 7.

---

## 3. Install and run on macOS (Terminal)

Follow the steps in this order: Python first, then the virtual environment, then the libraries.

**Step 1 - Install Python 3.10 or later**

Download the installer from https://www.python.org/downloads/macos/, or use Homebrew:

```bash
brew install python
```

Open a new Terminal window and check the install:

```bash
python3 --version
```

It should print `Python 3.10` or higher. The Python that ships with older macOS versions is too old, so install a newer one if you see 3.9 or lower.

**Step 2 - Go to the utility folder**

The utility reads `proxy.properties` from the current directory, so always run it from its own folder:

```bash
cd "/path/to/AWS CLI - Idaptive V1"
```

**Step 3 - Create the virtual environment** (once)

```bash
python3 -m venv .venv
```

**Step 4 - Activate the virtual environment** (every new Terminal window)

```bash
source .venv/bin/activate
```

The prompt now starts with `(.venv)`.

**Step 5 - Install the libraries** (once, with the environment active)

```bash
python3 -m pip install --upgrade pip
pip install requests boto3 colorama
```

**Step 6 - Make sure the AWS config folder exists** (once)

```bash
mkdir -p ~/.aws
```

**Step 7 - Run**

```bash
# Production, single tenant
python3 AWSCLI.py

# Multiple tenants, dev, staging
python3 AWSCLI.py -tenant abc1234.my.idaptive.app
```

Next time, only repeat steps 2, 4 and 7.

---

## 4. Command-line arguments

| Argument | Description |
|----------|-------------|
| `-tenant`, `-t` | Tenant URL or name, e.g. `abc1234.my.idaptive.app`. A name without a dot gets `.idaptive.app` appended. **Optional** for production users with a single tenant. **Required** for non-production environments (dev, staging) and for users with more than one tenant. |
| `-region`, `-r` | AWS region. Detected from the role's partition if not given (e.g. `cn-north-1` for `aws-cn`, `us-gov-west-1` for `aws-us-gov`). |
| `--app`, `-app`, `-a` | Show only the apps whose template name, app name or AppKey equals the value (case is ignored). If only one matches, it is selected and you go straight to the roles. Username/password apps are never shown. |
| `--list`, `-list`, `-l` | List your AWS apps (name, template name, AppKey), 10 at a time. At every page, type an app number to open it and pick a role, press Enter for more, or `q` to quit. `--list all` also lists non-AWS apps, except username/password ones. Can't be combined with `--app`. |
| `-duration` | Session duration in seconds for `AssumeRoleWithSAML`. Default 3600, maximum 43200 (also limited by the role's own maximum session duration). |
| `-debug`, `-d` | Writes request bodies to the log file. |
| `-version`, `-v` | Prints the version. |

### Finding and selecting an app

On macOS, use `python3` in place of `python`.

```bash
python AWSCLI.py --list                   # your AWS apps
python AWSCLI.py --list all               # all apps
python AWSCLI.py --app AWSConsoleSAML     # by template name
python AWSCLI.py --app "AWS Dev"          # by app name (quote names with spaces)
```

### Production and non-production

* **Production, one tenant:** run `python AWSCLI.py` with no `-tenant`. The utility starts at `cloud.idaptive.app` and CyberArk redirects you to your own pod automatically.
* **Dev, staging or other non-production environments, or more than one tenant:** pass `-tenant <your-tenant-url>`.
* If you log in **without** `-tenant` and the login fails, the utility prints the usual error followed by:

  > Please recheck your credentials. If you are running against a non-production environment (e.g. dev / staging), please pass your tenant URL using the command line argument:
  > `python AWSCLI.py -tenant <your-tenant-url>`

---

## 5. What happens when you run it

1. Enter your **username**.
2. Answer each authentication challenge. If you have more than one method, a numbered menu is shown.
3. Choose the **AWS application**, then the **role**. Type `q` to quit.
4. A profile is written to `~/.aws/credentials` (`%USERPROFILE%\.aws\credentials` on Windows). Use it like this:

   ```
   aws s3 ls --profile <role-name>_profile
   ```

### MFA behaviour

| Method | Behaviour |
|--------|-----------|
| Password | Prompted without echo. |
| Mobile Authenticator | Approve the push on your phone and **match the number** shown in the console. |
| Email / SMS | Enter the code, or (SMS) open the link, as prompted. |
| Windows Hello / passkey | Supported on **Windows** only. The Windows Hello prompt appears. |
| Passkey / Touch ID / Face ID on **macOS** | **Not supported** by this utility, because the passkey dialog can't be opened from the command line on a Mac. If your account has a passkey method, the menu shows a note recommending one of the other methods **configured for your account**, with its menu number. Email is preferred, then Mobile Authenticator, then SMS. If none is configured, ask your CyberArk administrator to enable one. |

---

## 6. Proxy and troubleshooting

* Run the utility **from its own folder.** It reads `proxy.properties` from the current directory. Example (no proxy):

  ```ini
  [Proxy]
  proxy=no
  http_proxy=
  https_proxy=
  proxy_user=
  proxy_password=
  ```

  Set `proxy=yes` and fill in the other fields if you're behind a proxy.
* **Log file:** `aws-cli.log` in the same folder. Check it first when something fails. Use `-debug` for more detail.
* **"Account temporarily locked":** too many failed attempts. Log in once through the browser with Mobile Authenticator and wait 5-10 minutes.
* **"Invalid User" or "Wrong Credentials":** recheck your username and password. Without `-tenant`, the utility assumes production, so non-production users must pass `-tenant`.
* **"Unable to open the selected application":** the message below it comes from CyberArk. You return to the app list and can pick another app.
* **No AWS applications listed:** the user has no AWS (SAML) app assigned in CyberArk Identity.
* **Cannot reach STS:** check network, proxy and firewall rules for the AWS partition of your role.
* **Windows passkey error:** install `fido2` (`pip install fido2`) and use Windows 10 build 1903 or later.
* **Passkey / Touch ID / Face ID on macOS:** not supported. Choose another authentication method configured for your account (see the MFA table above).
