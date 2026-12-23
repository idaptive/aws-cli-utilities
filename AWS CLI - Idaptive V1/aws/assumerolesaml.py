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

import boto3
from botocore.exceptions import ClientError, EndpointConnectionError
from os.path import expanduser
import configparser
import sys
import logging
import base64
import xml.etree.ElementTree as ET
from urllib.parse import urlparse

# ---------------------------------------------------------------------------
# AWS Partition → STS endpoint + default region mapping
# Add new partitions here as needed.
# ---------------------------------------------------------------------------
#
# endpoint_url None -> boto3 resolves the endpoint from the region.
# Otherwise {region} is filled in, so -region also selects the endpoint.
# region_prefix is how the region names of that partition start (None for standard AWS).
PARTITION_CONFIG = {
    'aws': {
        'endpoint_url': None,                                          # boto3 resolves automatically
        'default_region': 'us-east-1',
        'region_prefix': None,
    },
    'aws-cn': {
        'endpoint_url': 'https://sts.{region}.amazonaws.com.cn',
        'default_region': 'cn-north-1',
        'region_prefix': 'cn-',
    },
    'aws-us-gov': {
        'endpoint_url': None,                                          # boto3 resolves GovCloud automatically
        'default_region': 'us-gov-west-1',
        'region_prefix': 'us-gov-',
    },
    'aws-eusc': {
        # botocore knows this partition natively (dnsSuffix = "amazonaws.eu").
        # Let boto3 resolve the correct endpoint automatically.
        'endpoint_url': None,
        'default_region': 'eusc-de-east-1',
        'region_prefix': 'eusc-',
    },
    'aws-iso': {
        'endpoint_url': 'https://sts.{region}.c2s.ic.gov',
        'default_region': 'us-iso-east-1',
        'region_prefix': 'us-iso-',
    },
    'aws-iso-b': {
        'endpoint_url': 'https://sts.{region}.sc2s.sgov.gov',
        'default_region': 'us-isob-east-1',
        'region_prefix': 'us-isob-',
    },
    'aws-iso-e': {
        'endpoint_url': 'https://sts.{region}.cloud.adc-e.uk',
        'default_region': 'eu-isoe-west-1',
        'region_prefix': 'eu-isoe-',
    },
    'aws-iso-f': {
        'endpoint_url': 'https://sts.{region}.csp.hci.ic.gov',
        'default_region': 'us-isof-east-1',
        'region_prefix': 'us-isof-',
    },
}

# AWS sign-in host (where the SAML response is addressed) -> partition.
# The ISO partitions are not listed, so no mismatch check is done for them.
_SIGNIN_HOSTS = {
    'signin.aws.amazon.com': 'aws',
    'signin.amazonaws.cn': 'aws-cn',
    'signin.amazonaws-us-gov.com': 'aws-us-gov',
    'signin.amazonaws-eusc.eu': 'aws-eusc',
    'signin.amazonaws.eu': 'aws-eusc',
}

def get_partition(role_arn):
    """Extract partition from a role ARN.
    ARN format: arn:<partition>:<service>:<region>:<account>:<resource>
    Returns 'aws' as default if ARN is malformed.
    """
    try:
        return role_arn.split(':')[1]
    except (IndexError, AttributeError):
        logging.warning("Could not determine partition from role ARN: " + str(role_arn))
        return 'aws'

def get_signin_partition(saml):
    """Partition of the AWS sign-in URL the SAML response was issued for, or None if unknown."""
    try:
        root = ET.fromstring(base64.b64decode(saml))
        urls = [root.get('Destination')]
        urls += [e.get('Recipient') for e in
                 root.iter('{urn:oasis:names:tc:SAML:2.0:assertion}SubjectConfirmationData')]
        for url in urls:
            host = urlparse(url or '').hostname or ''
            for signin_host, partition in _SIGNIN_HOSTS.items():
                if host == signin_host or host.endswith('.' + signin_host):
                    return partition
    except Exception:
        logging.warning("Could not read the sign-in URL from the SAML response", exc_info=True)
    return None

def _region_in_partition(config, region):
    if config['region_prefix']:
        return region.startswith(config['region_prefix'])
    # Standard AWS: any region that does not belong to another partition.
    return not any(region.startswith(other['region_prefix'])
                   for other in PARTITION_CONFIG.values() if other['region_prefix'])

def get_sts_client(role_arn, region=None):
    """Build a boto3 STS client for the correct partition.
    Uses PARTITION_CONFIG to pick the right endpoint and default region.
    Returns (client, effective_region).
    """
    partition = get_partition(role_arn)
    config = PARTITION_CONFIG.get(partition)

    if config is None:
        print("WARNING: Unknown partition '{}' in role ARN. Falling back to standard AWS.".format(partition))
        logging.warning("Unknown partition: " + partition)
        config = PARTITION_CONFIG['aws']

    if region and not _region_in_partition(config, region.lower()):
        print("WARNING: Region '{}' is not in partition '{}'. Using {} instead.".format(
            region, partition, config['default_region']))
        logging.warning("Region %s is not in partition %s", region, partition)
        region = None

    effective_region = region.lower() if region else config['default_region']

    client_kwargs = {'region_name': effective_region}
    if config['endpoint_url']:
        client_kwargs['endpoint_url'] = config['endpoint_url'].format(region=effective_region)

    client = boto3.client('sts', **client_kwargs)
    logging.info("Partition: %s | Region: %s | Endpoint: %s", partition, effective_region, client.meta.endpoint_url)

    return client, effective_region

def write_cred(cred, count, display_name, region, role):
    home = expanduser("~")
    cred_file = home + "/.aws/credentials"
    config = configparser.RawConfigParser()
    config.read(cred_file)
    logging.info("Display Name : " + display_name)
    rolesplit = role.split('/')
    profile_name = rolesplit[1] + '_profile'
    section = profile_name 
    if not config.has_section(section):
        config.add_section(section)
    config.set(section, 'output', 'json')
    config.set(section, 'region', region)
    config.set(section, 'aws_access_key_id', cred['Credentials']['AccessKeyId'])
    config.set(section, 'aws_secret_access_key', cred['Credentials']['SecretAccessKey'])
    config.set(section, 'aws_session_token', cred['Credentials']['SessionToken'])
    with open(cred_file, 'w+') as credentials:
        config.write(credentials)
    print('\n\n')
    print('-' * 80)
    print('Your profile is created. It will expire at ' + str(cred['Credentials']['Expiration']))
    print('Use --profile ' + section + ' for the commands')
    print('Example - ')
    print('aws s3 ls --profile ' + section)
    print('-' * 80)

    

def assume_role_with_saml(role, principle, saml, count, display_name, region, duration=3600):
    # region=None means auto-detect from partition; a real value means user overrode it.
    stsclient, effective_region = get_sts_client(role, region)
    signin_partition = get_signin_partition(saml)
    if signin_partition and signin_partition != get_partition(role):
        print("\nWARNING: This application signs in to the '{}' partition, but the selected role "
              "belongs to '{}'.".format(signin_partition, get_partition(role)))
        print("AWS is likely to reject it. Ask your administrator to check the application's role and "
              "provider ARNs.\n")
        logging.warning("Partition mismatch: sign-in %s, role %s", signin_partition, role)
    try:
        cred = stsclient.assume_role_with_saml(
            RoleArn=role,
            PrincipalArn=principle,
            SAMLAssertion=saml,
            DurationSeconds=duration
        )
    except EndpointConnectionError as e:
        partition = get_partition(role)
        print("\nERROR: Could not reach the AWS STS endpoint for partition '{}':".format(partition))
        print("  Endpoint : {}".format(stsclient.meta.endpoint_url))
        print("  Detail   : {}".format(str(e)))
        print("\nThis usually means one of:")
        print("  1. Your machine is not connected to a network that can reach this AWS partition.")
        print("  2. A proxy or firewall is blocking the connection.")
        if partition == 'aws-eusc':
            print("  3. The AWS European Sovereign Cloud (aws-eusc) is only accessible from")
            print("     within the EU Sovereign Cloud network or through approved connectivity.")
        logging.error("EndpointConnectionError for partition %s: %s", partition, str(e))
        return False
    except ClientError as e:
        print("Access Denied. Please check.. " + str(e))
        logging.info(str(e))
        return False
    write_cred(cred, count, display_name, effective_region, role)
    return True
    