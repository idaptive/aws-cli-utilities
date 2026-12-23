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

#Version 8.1
from core import auth
from core import samlapp
from aws import assumerolesaml
import logging
from config import readconfig
from core import uprest
import re
import sys
import signal
import argparse
from config import environment
import traceback

def get_environment(args):
    tenant_provided = args.tenant is not None
    tenant = args.tenant or "cloud"   # no -tenant given -> production default (cloud.idaptive.app)
    if "." not in tenant:
        tenant = tenant + ".idaptive.app"
    name = tenant.split(".")[0]
    tenant = "https://" + tenant
    #cert = "cacerts_" + name + ".pem"  
    cert = True    # comment this line and uncomment above line to add certificate pinning. Please refer url https://identity-developer.cyberark.com/docs/making-cacertspem
    debug = args.debug
    env = environment.Environment(name, tenant, cert, debug, tenant_provided)
    return env
    


def login_instance(proxy, environment):
    user = input('Please enter your username : ')
    version = "1.0"
    session = auth.interactive_login(user, version, proxy, environment)
    return session, user

def set_logging():
    logging.basicConfig(handlers=[logging.FileHandler('aws-cli.log', 'w', 'utf-8')], level=logging.INFO, format='%(asctime)s %(filename)s %(funcName)s %(lineno)d %(message)s')
    logging.info('Starting App..')
    print("Logfile - aws-cli.log")
    

def _get_app_key(app):
    return app.get("AppKey") or app.get("_RowKey") or ""


def _get_app_display_name(app):
    return app.get("DisplayName") or app.get("Name") or ""


def _is_aws_app(app):
    try:
        return (("AWS" in app["TemplateName"] or "AWS" in app["Name"] or "Amazon" in app["TemplateName"])
                and app["WebAppType"] != 'UsernamePassword')
    except KeyError:
        return False


def _matches_app(app, requested):
    """--app value: the app's TemplateName, or its exact name or AppKey. Case is ignored."""
    target = requested.strip().lower()
    values = (app.get("TemplateName"), app.get("DisplayName"), app.get("Name"), _get_app_key(app))
    return (bool(target) and app.get("WebAppType") != 'UsernamePassword'
            and any((value or "").strip().lower() == target for value in values))


# Apps of these types can never return AWS roles.
_NOT_SAML_TYPES = ('Bookmark', 'Link', 'OpenIDConnect')


def list_apps(apps, open_selected, page_size=10):
    """Show the apps a page at a time. At every page the user can pick an app, go on, or quit."""
    start = 0
    while True:
        shown = min(start + page_size, len(apps))
        for number, app in enumerate(apps[start:shown], start + 1):
            print("{} : {} | {} | {}".format(number, _get_app_display_name(app),
                                             app.get("TemplateName") or "", _get_app_key(app)))
        if shown < len(apps):
            more = ", press Enter for more"
        elif len(apps) > page_size:
            more = ", press Enter to start again"
        else:
            more = ""
        while True:
            answer = input("Showing {}-{} of {}. Type an app number to open it{}, or q to quit : ".format(
                start + 1, shown, len(apps), more)).strip().lower()
            if answer in ('q', 'quit'):
                print("Exiting..")
                return
            if answer == "":
                if not more:
                    continue        # everything is already on screen
                start = shown if shown < len(apps) else 0
                break
            if not (answer.isdecimal() and 1 <= int(answer) <= len(apps)):
                print("Please type an app number between 1 and {}, or q.".format(len(apps)))
                continue
            app = apps[int(answer) - 1]
            if app.get("WebAppType") in _NOT_SAML_TYPES:
                print("'{}' is not a SAML application, so it has no AWS roles. Please pick another.".format(
                    _get_app_display_name(app)))
                continue
            open_selected(app)
            break                   # show the same page again


def open_app(session, app, environment, proxy, region, duration, profile_counts):
    """Launch the app and let the user create profiles from its roles."""
    appkey = _get_app_key(app)
    display_name = _get_app_display_name(app)
    logging.info("Calling app with key : " + appkey)
    encoded_saml = samlapp.call_app(session, appkey, "1.0", environment, proxy)
    if not encoded_saml:
        return
    while(True):
        _quit, awsinputs = samlapp.choose_role(encoded_saml, appkey)
        if (_quit == 'q'):
            break
        count = profile_counts.get(appkey, 0)
        logging.info("AWS Input Values: role=%s provider=%s count=%s app=%s region=%s duration=%s",
                     awsinputs.role, awsinputs.provider, count, display_name, region, duration)
        assumed = assumerolesaml.assume_role_with_saml(awsinputs.role, awsinputs.provider, awsinputs.saml, count, display_name, region, duration)
        if (assumed):
            profile_counts[appkey] = count + 1
        if (_quit == 'one_role_quit'):
            break


def app_hint(can_quit):
    # can_quit: the user is at the app prompt, so has to leave it before running again.
    lead = "Type q to exit, then run" if can_quit else "Run"
    return ("Don't see your app? " + lead + " again with --list all to see all your apps, "
            'or with --app "<app name>" if you know the name.')


def select_app(awsapps, show_hint=False):
    print("Select the aws app to login. Type 'quit' or 'q' to exit")
    count = 1
    for app in awsapps:
        print(str(count) + " : " + _get_app_display_name(app) + " | " + _get_app_key(app))
        count = count+1
    if show_hint:
        print(app_hint(can_quit=len(awsapps) > 1))
    if len(awsapps) == 1:
        return "1"
    return input("Enter Number : ")

             
def client_main():
    parser = argparse.ArgumentParser(prog="AWSCLI", description="Enter your Identity Provider Credentials and choose AWS Role to create AWS Profile. Use this AWS Profile to run AWS commands.")

    parser.add_argument("-tenant", "-t", help="Enter tenant url or name e.g. abc1234.my.idaptive.app. Optional for production users with a single tenant (defaults to cloud.idaptive.app). Required for non-production environments such as dev or staging.", default=None)
    parser.add_argument("-region", "-r", help="Enter AWS region. Auto-detected from partition if not specified (e.g. cn-north-1 for aws-cn, us-gov-west-1 for aws-us-gov). Override only if needed.", default=None)
    app_group = parser.add_mutually_exclusive_group()
    app_group.add_argument("--app", "-app", "-a", help="Show only the apps whose template name (e.g. AWSConsoleSAML), app name or AppKey matches. If only one matches, it is selected automatically.", default=None)
    app_group.add_argument("--list", "-list", "-l", nargs="?", const="aws", choices=["aws", "all"], help="List your AWS apps (or every app with '--list all'), 10 at a time. Type an app number to open it, or q to quit.")
    parser.add_argument("-duration", help="Session duration in seconds for AssumeRoleWithSAML. Default is 3600, max is 43200.", type=int, default=3600)
    parser.add_argument("-debug", "-d", help="This will make debug on", action="store_true")
    parser.add_argument("-version", "-v", action='version', version='Idaptive AWS CLI V1')
    args = parser.parse_args()

    if not (0 <= args.duration):
        parser.error("-duration must be greater than 0 seconds (got {}).".format(args.duration))

    set_logging()
    
    try:
        proxy_obj = readconfig.read_config()
    except:
        logging.info("proxy.properties file not found. Please make sure the files are at home dir of the script.")
        print("proxy.properties file not found. Please make sure the files are at home dir of the script.")
        sys.exit()
    proxy = {}
    if proxy_obj.is_proxy() == 'yes':
        proxy={ 'http':proxy_obj.get_http(), 'https':proxy_obj.get_https(), 'username':proxy_obj.get_user(), 'password':proxy_obj.get_password() }
    environment = get_environment(args)
    session, user = login_instance(proxy, environment)
    
    region = args.region
    duration = args.duration
    
    response = uprest.get_applications(user, session, environment, proxy)
    result = response["Result"]
    logging.info("Result " + str(result))
    apps = result["Apps"]
    logging.info("Apps : " + str(apps))

    profile_counts = {}

    def open_selected(app):
        open_app(session, app, environment, proxy, region, duration, profile_counts)

    if args.list:
        if args.list == "all":
            listed = [app for app in apps if app.get("WebAppType") != 'UsernamePassword']
        else:
            listed = [app for app in apps if _is_aws_app(app)]
        if listed:
            list_apps(listed, open_selected)
        else:
            print("No applications to list for the user " + user)
        return

    if args.app:
        awsapps = [app for app in apps if _matches_app(app, args.app)]
    else:
        awsapps = [app for app in apps if _is_aws_app(app)]

    logging.info("AWSapps : " + str(awsapps))
    
    if len(awsapps) == 0:
        if args.app:
            print("No application matching '" + args.app + "' for the user " + user + ". Run with --list all to see your apps.")
        else:
            print("No AWS Applications to select for the user " + user)
            print(app_hint(can_quit=False))
        return
    
    pattern = re.compile("[^0-9.]")
    while(True):
        number = select_app(awsapps, show_hint=not args.app)
        if (number == ""):
            continue
        if (re.match(pattern, number)):
            print("Exiting..")
            break
        if (int(number) - 1 >= len(awsapps)):
            continue

        open_selected(awsapps[int(number)-1])

        if (len(awsapps) == 1):
            break

    logging.info("Done")
    logging.shutdown()

def _handle_suspend(signum, frame):
    # Ctrl+Z on macOS/Linux would normally suspend the process; treat it as an exit request instead.
    raise KeyboardInterrupt


if hasattr(signal, "SIGTSTP"):
    signal.signal(signal.SIGTSTP, _handle_suspend)

try:
    client_main()
except SystemExit as se:
    print("Program Exited..")
    exc_type, exc_value, exc_traceback = sys.exc_info()
except (KeyboardInterrupt, EOFError):
    # Ctrl+C, or Ctrl+Z (+Enter) on Windows, at any prompt: exit cleanly without a stack trace.
    print("\nYou have exited the utility (Ctrl+C / Ctrl+Z). Run it again whenever you are ready.")
    logging.info("Program exited by user (KeyboardInterrupt/EOF).")
except:
    print("Program Exited due to some error..")
    logging.exception("Program Exited..")
    exc_type, exc_value, exc_traceback = sys.exc_info()
    traceback.print_exception(exc_type, exc_value, exc_traceback)
finally:
    logging.shutdown()

