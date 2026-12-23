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

from core.restclient import call_rest_post
from core.authrequest import AuthRequest
from core.authresponse import AuthResponse
from core.adv_authrequest import AdvAuthRequest
from getpass import getpass
from core.authsession import AuthSession
import logging
import sys
import time
import base64
from threading import Thread
from kbread import kbinput
from queue import Queue
import platform
from core import authresponse
import urllib
from urllib import parse as urlparse
import json
from colorama import Fore, Back, Style


result = []
done = False

# True only while the initial interactive login is running (see interactive_login).
# Used so the "non-prod tenant" hint is not shown for later step-up (elevate) logins.
_initial_login = False


def _print_tenant_hint(environment):
    """If the user did not pass -tenant, remind them non-prod needs the tenant URL."""
    if _initial_login and not environment.is_tenant_provided():
        print(Fore.YELLOW + "Please recheck your credentials. If you are running against a non-production "
              "environment (e.g. dev / staging), please pass your tenant URL using the command line argument:")
        print("    python AWSCLI.py -tenant <your-tenant-url>    (e.g. -tenant abc1234.my.idaptive.app)"
              + Style.RESET_ALL)


def _mac_alternative_rank(mechanism):
    """
    Preference rank (lower = better) for a non-passkey mechanism that we would suggest on macOS.
    Order: Email, then Mobile Authenticator, then SMS.  Returns None if the mechanism is not
    one of those.  Matching is on the Name / PromptMechChosen values returned by the server.
    """
    name = mechanism.get('Name', '').upper()
    prompt = mechanism.get('PromptMechChosen', '').lower()
    if name == 'EMAIL' or 'email' in prompt:
        return 0
    if name == 'OTP' or 'mobile authenticator' in prompt:
        return 1
    if name == 'SMS' or 'sms' in prompt:
        return 2
    return None


def _mac_mfa_recommendation(mechanisms):
    """
    Passkey / Touch ID / Face ID is not supported on macOS by this utility.  When the user is on
    macOS and a passkey-type mechanism is offered, return a message recommending the best
    alternative that is actually configured for the user (taken from the authentication
    response).  Returns None when no message is needed (not macOS, or no passkey mechanism).
    """
    if platform.system() != 'Darwin':
        return None
    if not any(_is_fido2_mechanism(m) for m in mechanisms):
        return None
    best_index, best_mech, best_rank = None, None, None
    for index, m in enumerate(mechanisms, start=1):
        if _is_fido2_mechanism(m):
            continue
        rank = _mac_alternative_rank(m)
        if rank is not None and (best_rank is None or rank < best_rank):
            best_index, best_mech, best_rank = index, m, rank
    base = "Note (macOS): Passkey / Touch ID / Face ID is not supported from this utility on a Mac. "
    if best_mech is not None:
        return base + "We recommend selecting " + str(best_index) + " : " + \
            best_mech.get('PromptMechChosen', best_mech.get('Name', ''))
    return base + ("No other suitable authentication method is configured for your account. "
                   "Please ask your administrator to enable one.")


def start_authentication(username, version, proxy, environment):
    endpoint = environment.get_endpoint()
    certpath = environment.get_certpath()
    debug = environment.get_debug()
    method = "/Security/StartAuthentication"
    message = AuthRequest('', username, version)
    json_body = message.get_start_auth_json()
    headers = {}
    logging.info("Starting Authentication .. ")
    response = call_rest_post(endpoint, method, json_body, headers, certpath, proxy, debug)
    authresponse = AuthResponse(response, endpoint)
    success_result = authresponse.get_success_result()
    if (success_result == False):
        print("Invalid User")
        _print_tenant_hint(environment)
        sys.exit(0)
    if (success_result == True):
        try:
            tenant_url = authresponse.get_tenant_url()
        except KeyError as e:
            logging.error(format(e))
            logging.info('Seems we have tenant URL already ')
            return authresponse
        
    endpoint = "https://"+tenant_url
    logging.info("Redirecting to " + endpoint)
    logging.info("Authenticating on the tenant..")
    response = call_rest_post(endpoint, method, json_body, headers, certpath, proxy, environment.get_debug())
    tenant_resp = AuthResponse(response, endpoint)

    # Guard: CyberArk may return success:false with ShowCaptcha after repeated
    # failed auth attempts.  Detect it here rather than crashing later with KeyError.
    if not tenant_resp.get_success_result():
        resp_json = json.loads(response.text)
        result = resp_json.get('Result', {})
        msg = resp_json.get('Message', 'Authentication failed.')
        if result.get('ShowCaptcha'):
            print(Fore.RED + "\nAccount temporarily locked — too many failed attempts." + Style.RESET_ALL)
            print(Fore.YELLOW + "To unlock:" + Style.RESET_ALL)
            print(Fore.YELLOW + "  1. Open " + endpoint + " in a browser and log in with Mobile Authenticator." + Style.RESET_ALL)
            print(Fore.YELLOW + "  2. Wait 5–10 minutes, then re-run the CLI." + Style.RESET_ALL)
        else:
            print(Fore.RED + "\nAuthentication failed: " + msg + Style.RESET_ALL)
            _print_tenant_hint(environment)
        logging.error("StartAuthentication failed: %s", response.text)
        sys.exit(1)
    return tenant_resp
    
def advance_authentication(tenant_response, endpoint, username, version, proxy, environment):
    certpath = environment.get_certpath()
    method = "/Security/AdvanceAuthentication"
    headers = {}
    challenges = tenant_response.get_challenges()
    challenge_count = 0
    for challenge in challenges:
        logging.info("Starting Challenge " + str(challenge_count))
        challenge_count = challenge_count + 1
        total_mechanism = len(challenge['Mechanisms'])
        logging.info("There are " + str(total_mechanism) + " mechanisms")
        
        if (total_mechanism > 1):
            again = True
            while(again):
                for key, value in challenge.items():
                    count = 1
                    for mechanism in value:
                        # print(str(mechanism))
                        print(str(count) + " : " + mechanism['PromptMechChosen'])
                        count = count + 1
                    mac_note = _mac_mfa_recommendation(value)
                    if mac_note:
                        print(Fore.YELLOW + mac_note + Style.RESET_ALL)
                    choice = input("Please choose the mechanism : ")
                try:
                    if (int(choice) >= count or int(choice) <= 0):
                        continue
                except ValueError:
                    continue
                mechanism = value[int(choice)-1]
                again = False
        else:
            mechanism = challenge['Mechanisms'][0]
            mac_note = _mac_mfa_recommendation([mechanism])
            if mac_note:
                print(Fore.YELLOW + mac_note + Style.RESET_ALL)
        logging.info("Mechanism is " + str(mechanism))
        session = advance_auth_for_mech(mechanism, tenant_response, username, endpoint, method, proxy, environment)
    return session

def get_user_choice():
    print("Select from following :")
    print("1. Use OTP")
    print("2. Use URL")
    return input("Enter (1) or (2) to select: ")

def handle_unix(mechanism, tenant_response, username, endpoint, method, environment, proxy, request, json_req):
    certpath = environment.get_certpath()
    mechanism_id = mechanism['MechanismId']
    session_id = tenant_response.get_sessionid()
    tenant_id = tenant_response.get_tenantid()
    headers = {}
    choice = '2'
    if (mechanism['Name'] == 'SMS'):
        choice = get_user_choice()
    if (mechanism['Name'] == 'OATH'):
        choice = '1'
    if (choice == '1'):
        passwd = getpass(mechanism['PromptMechChosen'] + " : ")
        request = AdvAuthRequest(tenant_id, session_id, mechanism_id, passwd)
        json_req = request.get_adv_auth_json_passwd()
        authresp = call_rest_post(endpoint, method, json_req, headers, certpath, proxy, environment.get_debug())
        authresponse = AuthResponse(authresp, endpoint)
        success_result = authresponse.get_success_result()
        summary = authresponse.get_summary()
        if (success_result == False):
            print(Fore.RED + 'Wrong Credentials.. Exiting..')
            print(Style.RESET_ALL)
            _print_tenant_hint(environment)
            sys.exit(0)
    else:
        print("Waiting for completing authentication mechanism.. ")
        json_req = request.get_adv_auth_json_poll()
        number_shown = False
        while (True):
            authresp = call_rest_post(endpoint, method, json_req, headers, certpath, proxy, environment.get_debug())
            resp = AuthResponse(authresp, endpoint)
            success_result = resp.get_success_result()
            summary = resp.get_summary()
            if not number_shown:
                try:
                    json_data = json.loads(authresp.text)
                    generated_value = json_data.get('Result', {}).get('GeneratedAuthValue')
                    if generated_value:
                        print(Fore.CYAN + "\n>>> Match this number on your mobile app: " + Fore.YELLOW + str(generated_value) + Style.RESET_ALL + "\n")
                        number_shown = True
                except Exception:
                    pass
            logging.info("Success : " + str(success_result) + " Summary : " + summary)
            if (success_result == True and summary != "OobPending"):
                break
            if (success_result != True):
                break
    result.append(authresp)
    result.append(success_result)
    result.append(summary)
        

def handle_text(mechanism, tenant_response, username, endpoint, method, proxy, environment):
    certpath = environment.get_certpath()
    mechanism_id = mechanism['MechanismId']
    session_id = tenant_response.get_sessionid()
    tenant_id = tenant_response.get_tenantid()
    passwd = getpass(mechanism['PromptMechChosen'] + " : ")
    request = AdvAuthRequest(tenant_id, session_id, mechanism_id, passwd)
    json_req = request.get_adv_auth_json_passwd()
    headers = {}
    authresp = call_rest_post(endpoint, method, json_req, headers, certpath, proxy, environment.get_debug())
    authresponse = AuthResponse(authresp, endpoint)
    success_result = authresponse.get_success_result()
    logging.info("Is it Successful : " + str(success_result))
    summary = authresponse.get_summary()
    logging.info(summary)
    if (success_result == False):
        print("Wrong Credentials.. Exiting..")
        _print_tenant_hint(environment)
        sys.exit()
    global result
    result.append(authresp)
    result.append(success_result)
    result.append(summary)

            
def handle_text_oob(mechanism, tenant_response, username, endpoint, method, proxy, environment):
    certpath = environment.get_certpath()
    mechanism_id = mechanism['MechanismId']
    session_id = tenant_response.get_sessionid()
    tenant_id = tenant_response.get_tenantid()
    logging.info("Starting StartTextOob...")
    request = AdvAuthRequest(tenant_id, session_id, mechanism_id, "")
    json_req = request.get_adv_auth_json_startoob()
    headers = {}
    authresp = call_rest_post(endpoint, method, json_req, headers, certpath, proxy, environment.get_debug())
    logging.info("The response is StartOob req" + authresp.text)
    try:
        json_data = json.loads(authresp.text)
        generated_value = json_data.get('Result', {}).get('GeneratedAuthValue')
        if generated_value:
            print(Fore.CYAN + "\n>>> Match this number on your mobile app: " + Fore.YELLOW + str(generated_value) + Style.RESET_ALL + "\n")
    except Exception:
        pass
    handle_unix(mechanism, tenant_response, username, endpoint, method, environment, proxy, request, json_req)

# ---------------------------------------------------------------------------
# FIDO2 / Passkey / Windows Hello support
# ---------------------------------------------------------------------------

# Mechanism names that indicate a WebAuthn/FIDO2 flow rather than a simple poll
_FIDO2_NAMES = {'FIDO2', 'PASSKEY', 'PASSKEYS', 'WINHELLO', 'WEBAUTHN',
                'FIDOUNIVERSALSECONDFACTOR', 'FIDOU2F',
                'U2FONDEVICE',            # CyberArk on-device authenticator (passkey / Windows Hello)
                'U2F',
                'ONDEVICEAUTHENTICATOR'}  # CyberArk Type field

def _is_fido2_mechanism(mechanism):
    """Return True if this mechanism is a FIDO2/passkey/Windows Hello type."""
    name = mechanism.get('Name', '').upper().replace(' ', '').replace('-', '').replace('_', '')
    typ  = mechanism.get('Type', '').upper().replace(' ', '').replace('-', '').replace('_', '')
    return (name in _FIDO2_NAMES or typ in _FIDO2_NAMES or
            'FIDO' in name or 'PASSKEY' in name or 'WINHELLO' in name or
            'ONDEVICE' in typ)


def handle_fido2_passkey(mechanism, tenant_response, endpoint, method, proxy, environment):
    """
    FIDO2/passkey/Windows Hello flow (fido2 >= 2.x, Windows only):
      1. StartOOB  → CyberArk returns PublicKeyCredentialRequestOptions
      2. WindowsClient.get_assertion() → triggers Windows Hello dialog via webauthn.dll
      3. Answer    → send signed assertion back to CyberArk

    macOS/Linux: not supported — exits with a helpful message.
    """
    global result
    from collections.abc import Mapping as _Mapping

    certpath = environment.get_certpath()
    mechanism_id = mechanism['MechanismId']
    session_id = tenant_response.get_sessionid()
    tenant_id = tenant_response.get_tenantid()
    headers = {}

    print(Fore.CYAN + "\nInitiating passkey / " + "Windows Hello" + " authentication..." + Style.RESET_ALL)

    # ── Step 1: StartOOB – ask CyberArk for the WebAuthn challenge ───────────
    request = AdvAuthRequest(tenant_id, session_id, mechanism_id, "")
    json_req = request.get_adv_auth_json_startoob()
    authresp = call_rest_post(endpoint, method, json_req, headers, certpath, proxy, environment.get_debug())
    logging.info("FIDO2 StartOOB full response: %s", authresp.text)

    try:
        resp_json = json.loads(authresp.text)
    except Exception as e:
        print(Fore.RED + "Cannot parse CyberArk FIDO2 response: " + str(e) + Style.RESET_ALL)
        sys.exit(1)

    result_data = resp_json.get('Result', {})
    logging.info("FIDO2 Result keys: %s", list(result_data.keys()))

    # CyberArk U2FONDEVICE (on-device authenticator) returns the WebAuthn options
    # as a JSON string in Result.ChallengeInfo.  Fall back to other field names
    # used by generic FIDO2 mechanisms.
    raw_options = (
        result_data.get('ChallengeInfo') or       # U2FONDEVICE / on-device authenticator
        result_data.get('ChallengeState') or       # generic FIDO2
        result_data.get('GeneratedAuthValue') or
        result_data.get('Challenge')
    )
    if not raw_options:
        print(Fore.RED + "No WebAuthn challenge found in CyberArk response." + Style.RESET_ALL)
        print(Fore.YELLOW + "Result fields present: " + str(list(result_data.keys())) + Style.RESET_ALL)
        print(Fore.YELLOW + "Check aws-cli.log for the full API response body." + Style.RESET_ALL)
        sys.exit(1)

    # The options may be a plain JSON string or base64-encoded JSON
    try:
        options = json.loads(raw_options)
    except (ValueError, TypeError):
        try:
            options = json.loads(base64.b64decode(raw_options + '=' * (-len(raw_options) % 4)).decode())
        except Exception:
            options = {'Challenge': raw_options}
    logging.info("Parsed WebAuthn options: %s", options)

    # ── Normalise CyberArk-proprietary vs standard W3C field names ──────────
    # RpId / rpId
    rp_id = (options.get('RpId') or options.get('rpId') or
             endpoint.replace('https://', '').split('/')[0])

    # FacetId / origin (used as the WebAuthn origin in clientDataJSON)
    origin = options.get('FacetId') or options.get('facetId') or endpoint.rstrip('/')

    # Challenge: CyberArk U2FONDEVICE sends a hex string (64 chars = 32 bytes).
    # Standard FIDO2 mechanisms send base64url.
    challenge_raw = options.get('Challenge') or options.get('challenge', '')
    if (len(challenge_raw) in (32, 64) and
            all(c in '0123456789ABCDEFabcdef' for c in challenge_raw)):
        # Hex-encoded → bytes → base64url
        challenge_b64 = base64.urlsafe_b64encode(bytes.fromhex(challenge_raw)).rstrip(b'=').decode()
    else:
        challenge_b64 = challenge_raw  # already base64url

    # allowCredentials: CyberArk uses Devices[].KeyHandle; W3C uses allowCredentials[].id
    devices = options.get('Devices') or options.get('allowCredentials', [])
    allow_credentials = [
        {"type": "public-key", "id": d.get('KeyHandle') or d.get('id', '')}
        for d in devices
        if (d.get('KeyHandle') or d.get('id', ''))
    ]

    # UserVerification: CyberArk sends an integer (3=required); W3C expects a string
    uv_raw = options.get('UserVerification', options.get('userVerification', 1))
    if isinstance(uv_raw, int):
        user_verification = {0: 'discouraged', 1: 'preferred', 2: 'required', 3: 'required'}.get(uv_raw, 'preferred')
    else:
        user_verification = str(uv_raw)

    # ── Step 2: Platform authenticator dispatch ──────────────────────────────
    # Windows → webauthn.dll via fido2 WindowsClient
    # macOS   → not supported (user is steered to another MFA method)
    # other   → not supported
    _os = platform.system()

    if _os != 'Windows':
        print(Fore.RED + "\nOn-device Authenticator (passkey / Touch ID / Face ID) is not supported on " + _os + " from the CLI." + Style.RESET_ALL)
        print(Fore.YELLOW + "Please re-run and choose one of the other authentication methods configured for your account." + Style.RESET_ALL)
        sys.exit(1)

    # ── Windows only from here ─────────────────────────────────────────────────
    # (all code below is unchanged from the working Windows implementation)

    try:
        from fido2.client.windows import WindowsClient
        from fido2.client import ClientDataCollector, CollectedClientData
    except (ImportError, AttributeError, OSError) as e:
        print(Fore.RED + "\nCould not load Windows WebAuthn API: " + str(e) + Style.RESET_ALL)
        print(Fore.YELLOW + "Requires Windows 10 build 1903+ with the fido2 package installed." + Style.RESET_ALL)
        print(Fore.YELLOW + "Install fido2 with:  pip install fido2" + Style.RESET_ALL)
        sys.exit(1)

    if not WindowsClient.is_available():
        print(Fore.RED + "Windows WebAuthn API unavailable (requires Windows 10 build 1903 or later)." + Style.RESET_ALL)
        sys.exit(1)

    # ── Step 3: Build PublicKeyCredentialRequestOptions dict ─────────────────
    request_options = {
        "rpId": rp_id,
        "challenge": challenge_b64,   # base64url of bytes, used by fido2 internally
        "timeout": options.get('timeout', 60000),
        "userVerification": user_verification,
    }
    if allow_credentials:
        request_options["allowCredentials"] = allow_credentials
    logging.info("WebAuthn request_options: %s", request_options)

    # ── Custom ClientDataCollector ────────────────────────────────────────────
    # HAR analysis confirms CyberArk's browser JS builds clientDataJSON with:
    #   - "challenge": <HEX string directly from ChallengeInfo.Challenge>  (NOT base64url)
    #   - "crossOrigin": false
    # The signature covers these exact bytes, so we must match this format.
    _challenge_for_cdj = challenge_raw   # HEX string (e.g. "67DB2365F9DA...")
    _origin_for_cdj    = origin
    _rp_id_for_cdj     = rp_id

    class _CyberArkCollector(ClientDataCollector):
        def collect_client_data(self, opts):
            cdj_bytes = json.dumps({
                "type":        "webauthn.get",
                "challenge":   _challenge_for_cdj,   # HEX — matches browser & CyberArk server check
                "origin":      _origin_for_cdj,
                "crossOrigin": False,                 # browser always includes this
            }, separators=(',', ':')).encode('utf-8')
            logging.info("clientDataJSON (sent to WinHello): %s", cdj_bytes.decode())
            return CollectedClientData(cdj_bytes), _rp_id_for_cdj

    # ── Step 4: Invoke Windows Hello via webauthn.dll ────────────────────────
    print(Fore.CYAN + "Windows Hello / passkey prompt will appear — please authenticate..." + Style.RESET_ALL)
    try:
        client = WindowsClient(_CyberArkCollector())
        selection = client.get_assertion(request_options)
        auth_response = selection.get_response(0)
    except Exception as e:
        print(Fore.RED + "Windows Hello authentication failed: " + str(e) + Style.RESET_ALL)
        logging.error("Windows Hello error: %s", e)
        sys.exit(1)

    print(Fore.GREEN + "Windows Hello authentication succeeded." + Style.RESET_ALL)

    # ── Step 5: Serialize assertion to JSON ──────────────────────────────────
    # HAR confirms CyberArk's browser sends:
    #   - Answer as a JSON-encoded STRING  (not a nested object)
    #   - id       : base64url  (no padding, - and _)
    #   - rawId    : standard base64  (with padding, + and /)
    #   - challenge: HEX string  (top-level, matching ChallengeInfo.Challenge)
    #   - response fields: ALL standard base64  (with +, /, = padding)
    #
    # fido2's _JsonDataObject returns all bytes as base64url.
    # We must convert rawId + all response fields to standard base64.

    def _b64url_to_b64(s):
        """base64url (no padding, - and _)  →  standard base64 (with =, + and /)."""
        if s is None:
            return None
        s = str(s).replace('-', '+').replace('_', '/')
        padding = (4 - len(s) % 4) % 4
        return s + '=' * padding

    def _jsonify(obj):
        if isinstance(obj, _Mapping):
            return {k: _jsonify(obj[k]) for k in obj.keys()}
        return obj

    full_dict = _jsonify(auth_response)

    resp = full_dict["response"]
    answer_dict = {
        "id":        full_dict["id"],                            # base64url  (browser uses base64url for id)
        "rawId":     _b64url_to_b64(full_dict["rawId"]),         # standard base64
        "challenge": challenge_raw,                              # HEX string from ChallengeInfo
        "type":      full_dict["type"],
        "response": {
            "clientDataJSON":    _b64url_to_b64(resp["clientDataJSON"]),    # standard base64
            "authenticatorData": _b64url_to_b64(resp["authenticatorData"]), # standard base64
            "signature":         _b64url_to_b64(resp["signature"]),         # standard base64
            "userHandle":        _b64url_to_b64(resp.get("userHandle")),    # standard base64 or None
        }
    }
    answer_str = json.dumps(answer_dict, separators=(',', ':'))
    logging.info("WebAuthn assertion payload: %s", answer_str)

    # ── Step 6: Submit the signed assertion to CyberArk ──────────────────────
    # Answer must be a JSON-encoded STRING (matching what the browser's
    # advanceAuthentication JS sends), not a nested object.
    adv_body = {
        "TenantId":    tenant_id,
        "SessionId":   session_id,
        "MechanismId": mechanism_id,
        "Action":      "Answer",
        "Answer":      answer_str,   # JSON string — exactly as browser sends
    }
    json_req2 = json.dumps(adv_body)
    logging.info("FIDO2 AdvanceAuthentication Answer body: %s", json_req2)
    authresp2 = call_rest_post(endpoint, method, json_req2, headers, certpath, proxy, environment.get_debug())
    logging.info("FIDO2 Answer response: %s", authresp2.text)

    resp2_obj = AuthResponse(authresp2, endpoint)
    success_result = resp2_obj.get_success_result()
    summary = resp2_obj.get_summary()

    if not success_result:
        print(Fore.RED + "Passkey assertion rejected by CyberArk: " + str(summary) + Style.RESET_ALL)
        logging.error("Passkey assertion rejected. Response: %s", authresp2.text)

    result.append(authresp2)
    result.append(success_result)
    result.append(summary)


def advance_auth_for_mech(mechanism, tenant_response, username, endpoint, method, proxy, environment):
    certpath = environment.get_certpath()
    mechanism_id = mechanism['MechanismId']
    session_id = tenant_response.get_sessionid()
    tenant_id = tenant_response.get_tenantid()
    logging.info("The AnswerType is : " + mechanism['AnswerType'])
    logging.info("Mechanism Name is  : " + mechanism.get('Name', '(unknown)'))

    # ── FIDO2 / Passkey / Windows Hello ─────────────────────────────────────
    # Must be checked BEFORE AnswerType because FIDO2 also uses AnswerType="StartOob"
    # but requires WebAuthn signing — not just polling.
    if _is_fido2_mechanism(mechanism):
        logging.info("Routing to FIDO2/passkey handler for mechanism: %s", mechanism.get('Name'))
        handle_fido2_passkey(mechanism, tenant_response, endpoint, method, proxy, environment)
        authresp = result[0]
        success_result = result[1]
        summary = result[2]
        del result[:]
        if not success_result:
            print(Fore.RED + "Passkey authentication was not successful." + Style.RESET_ALL)
            sys.exit()

    elif (mechanism['AnswerType'] == "Text" or mechanism['AnswerType'] == "StartTextOob"):
        if (mechanism['AnswerType'] == 'Text'):
            handle_text(mechanism, tenant_response, username, endpoint, method, proxy, environment)
        if (mechanism['AnswerType'] == "StartTextOob"):
            handle_text_oob(mechanism, tenant_response, username, endpoint, method, proxy, environment)
        authresp = result[0]
        success_result = result[1]
        summary = result[2]
        logging.info("success_result: %s summary: %s", success_result, summary)
        del result[:]
        if (success_result == False):
            logging.info("Authentication is not successful..")
            print("Authentication is not successful..")
            _print_tenant_hint(environment)
            sys.exit()
    elif (mechanism['AnswerType'] == "StartOob"):
        logging.info("StartOob..")
        request = AdvAuthRequest(tenant_id, session_id, mechanism_id, "")
        json_req = request.get_adv_auth_json_startoob()
        headers = {}
        authresp = call_rest_post(endpoint, method, json_req, headers, certpath, proxy, environment.get_debug())
        print(mechanism['PromptMechChosen'] + " Waiting ......")
        json_req = request.get_adv_auth_json_poll()
        while (True):
            sys.stdout.write(".")
            authresp = call_rest_post(endpoint, method, json_req, headers, certpath, proxy, environment.get_debug())
            resp = AuthResponse(authresp, endpoint)
            success_result = resp.get_success_result()
            summary = resp.get_summary()
            if (success_result == True and summary != "OobPending"):
                break
            if (success_result != True):
                break
            time.sleep(2)
        print()
        logging.info("Is it Successful : " + str(success_result))
        logging.info(summary)
    if (success_result == True and summary == "LoginSuccess"):
        session_token = authresp.cookies['.ASPXAUTH']
        logging.info(session_token)
        session = AuthSession(endpoint, username, session_id, session_token)
        return session
    
def elevate(session, appkey, headers, response, version, environment, proxy):
    url = response.url
    parsed_url = urlparse.urlparse(url)
    elav = urlparse.parse_qs(parsed_url.query)['elevate'][0]
    chal = urlparse.parse_qs(parsed_url.query)['challengeId'][0]
    method = "/security/startchallenge"
    message={}
    message['Version']="1.0"
    message['elevate']=elav
    message['ChallengeStateId']=chal
    json_body=json.dumps(message)
    chal_resp = call_rest_post(session.endpoint, method, json_body, headers, environment.get_certpath(), proxy, environment.get_debug())
    auth_resp = AuthResponse(chal_resp, session.endpoint)
    return advance_authentication(auth_resp, session.endpoint, "", "1.0", proxy, environment)
        
def interactive_login(user, version, proxy, environment):
    global _initial_login
    _initial_login = True
    try:
        response = start_authentication(user, version, proxy, environment)
        session = advance_authentication(response, response.tenant_url, user, version, proxy, environment)
    finally:
        _initial_login = False
    return session
