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

from core import restclient, auth
from core.htmlresponse import HtmlResponse
from core.htmlparser import AppErrorHtmlParser
import base64
import xml.etree.ElementTree as ET
import sys
from core.awsinputs import AwsInputs
from core.util import printline
import logging
from _operator import contains
import urllib
from urllib import parse as urlparse
import json
from core.authresponse import AuthResponse
from colorama import Fore, Style


def handle_app_click(session, appkey, version, environment, proxy):
    method = "/uprest/handleAppClick?appkey=" + appkey
    body = {}
    headers = {}
    session_token = "Bearer "+session.session_token
    headers['Authorization'] = session_token
    response = restclient.call_rest_post(session.endpoint, method, body, headers, environment.get_certpath(), proxy, environment.get_debug())
    logging.info("Call App Response URL : " + response.url)
    if ('elevate' in response.url):
        url = response.url
        parsed_url = urlparse.urlparse(url)
        elav = urlparse.parse_qs(parsed_url.query)['elevate'][0]
        chal = urlparse.parse_qs(parsed_url.query)['challengeId'][0]
        ele_session = auth.elevate(session, appkey, headers, response, version, environment, proxy)
        ele_token = "Bearer "+ele_session.session_token
        headers['Authorization'] = ele_token
        headers['X-CFY-CHALLENGEID'] = chal
        body['ChallengeStateId'] = chal
        json_body = json.dumps(body)
        response = restclient.call_rest_post(session.endpoint, method, json_body, headers, environment.get_certpath(), proxy, environment.get_debug())
        logging.info("Call App Response URL - After Elevate : " + response.url)
    return response

# (text found in the server message, hint to show). Checked in order against the lower-cased message.
_APP_ERROR_HINTS = [
    (("have permission", "not authorized", "access denied", "not allowed"),
     "You may not be assigned to this application, or an access policy is blocking you."),
    (("not found", "does not exist", "no longer", "deleted", "removed"),
     "The application may have been removed or is no longer available."),
    (("disabled", "inactive", "not active"),
     "The application may be disabled."),
    (("policy",),
     "An access policy appears to be blocking this launch."),
    (("mfa", "multi-factor", "authentication", "challenge"),
     "Additional authentication may be required by policy."),
]


def _describe_app_failure(response):
    """
    Work out why handleAppClick did not return a SAML response, based on what the server
    actually sent.  Returns (headline, detail_lines, hint).
    """
    # 1. CyberArk "Unable to Launch Application" error page
    parser = AppErrorHtmlParser()
    try:
        parser.feed(response.text or '')
    except Exception:
        logging.exception("Could not parse the app error page")
    err = parser.get_error()
    if err.get('title') or err.get('text'):
        message = err.get('text', '')
        details = err.get('details', '')
        lines = [message] if message else []
        if details and 'no additional diagnostic information' not in details.lower():
            lines.append("Details: " + details)
        hint = None
        lowered = (message + ' ' + details).lower()
        for needles, text in _APP_ERROR_HINTS:
            if any(n in lowered for n in needles):
                hint = text
                break
        return err.get('title', 'Unable to launch the application'), lines, hint

    # 2. JSON error body
    try:
        body = response.json()
    except Exception:
        body = None
    if isinstance(body, dict):
        result = body.get('Result')
        message = body.get('Message') or body.get('ErrorMessage') or body.get('error_description') or body.get('error')
        if not message and isinstance(result, dict):
            message = result.get('Message') or result.get('ErrorMessage') or result.get('Error')
        if not message and isinstance(result, str):
            message = result
        if message:
            return "The server rejected the application launch", [str(message)], None

    # 3. HTTP status
    status = response.status_code
    if status in (401, 403):
        return "Access to the application was denied (HTTP %d)" % status, [], \
            "Your session may have expired or you do not have permission. Please run the utility again."
    if status == 404:
        return "Application not found (HTTP 404)", [], "The application may have been removed."
    if status >= 400:
        return "The server returned an error (HTTP %d)" % status, [], None

    # 4. Sent back to a login page (session no longer valid)
    final_url = (response.url or '').lower()
    if 'login' in final_url or 'standalonelogin' in (response.text or '').lower():
        return "Your session is no longer valid", [], "Please run the utility again and log in."

    # 5. Success page but no SAML: not a SAML app, or nothing usable in the page
    return "The application did not return a SAML response", [], \
        "This may not be a SAML application (e.g. OIDC, WS-Fed or a bookmark), or it is not configured for AWS sign-in."


def call_app(session, appkey, version, environment, proxy):
    response = handle_app_click(session, appkey, version, environment, proxy)
    html_response = HtmlResponse(response.text)
    logging.info("------------------- App Response ----------------")
    logging.info(html_response)
    encoded_saml = html_response.get_saml()
    if (encoded_saml == ''):
        headline, lines, hint = _describe_app_failure(response)
        logging.info("Did not receive SAML response. HTTP %s, url %s, reason: %s | %s | %s",
                     response.status_code, response.url, headline, lines, hint)
        print(Fore.RED + "\nUnable to open the selected application: " + headline + Style.RESET_ALL)
        for line in lines:
            print("  " + line)
        if hint:
            print(Fore.YELLOW + "  " + hint + Style.RESET_ALL)
        print("  (See aws-cli.log for the full server response.)")
        return ''   # the caller shows the app list again
    return encoded_saml

def choose_role(encoded_saml, appkey):
    logging.info("Decoding SAML ....")
    decoded_saml = base64.b64decode(encoded_saml)
    logging.info(decoded_saml)
    root = ET.fromstring(decoded_saml)
    awsroles = []
    for saml2attribute in root.iter('{urn:oasis:names:tc:SAML:2.0:assertion}Attribute'):
        if (saml2attribute.get('Name') == 'https://aws.amazon.com/SAML/Attributes/Role'):
            for saml2attributevalue in saml2attribute.iter('{urn:oasis:names:tc:SAML:2.0:assertion}AttributeValue'):
                awsroles.append(saml2attributevalue.text)
    
    allroles = []
    saml_provider = []
    for awsrole in awsroles:
        # The role and provider ARNs can come in either order, so pick them by type.
        chunks = [chunk.strip() for chunk in (awsrole or '').split(',')]
        role_arn = next((c for c in chunks if ':role/' in c), None)
        provider_arn = next((c for c in chunks if ':saml-provider/' in c), None)
        if role_arn and provider_arn:
            allroles.append(role_arn)
            saml_provider.append(provider_arn)
        else:
            logging.warning("Ignoring unrecognised role entry in SAML: %s", awsrole)
    if len(allroles) == 0:
        print(Fore.RED + "No AWS roles available for this application.")
        print(Style.RESET_ALL)
        return 'q', None
    printline()
    print(Fore.GREEN)
    print("Select a role to login. Choose one role at a time. This")
    print("selection might be displayed multiple times to facilitate")
    print("multiple profile creations. ")
    print("Type 'q' to exit.")
    print(Style.RESET_ALL)
    print('Please choose the role you would like to assume -')
    if (len(allroles) > 1):
        i = 1
        for role in allroles:
            print('[',i,']: ', role)
            i = i+1
        try:
            inputstring = ""
            while (inputstring == ""):
                inputstring = input('Please select : ')
            selection = int (inputstring)
        except ValueError:
            return 'q', None
        if (selection > len(allroles)):
            print('You have selected a wrong role..')
            sys.exit(0)
    else:
        print('1: ' + allroles[0])
        print("Selecting above role. ")
        selection = 1
        
    role = allroles[selection-1]
    principle = saml_provider[selection-1]
    
    print('You Chose : ', role)
    logging.info('Your SAML Provider : %s', principle)

    awsinputs = AwsInputs(role, principle, encoded_saml)

    if (len(allroles) == 1):
        return 'one_role_quit', awsinputs
    return 'go', awsinputs