#!/usr/bin/env python3

"""
Exploit template. Copy to spl_<service>.py and fill in attack().

Contract (see README section 6):
  * argv[1] is the victim host; with --service, argv[2] is the port.
  * Attack that ONE host and exit -- start_sploit.py loops over the teams.
  * print(flag, flush=True), one flag per line.
  * Exit 0 on success, non-zero on failure -> the SUCCESS/FAILED line.

Run it by hand first:
    python3 client/spl_example.py <TARGET_IP> <SERVICE_PORT>

Then through the farm, against every enemy team (--attack-period sets both the
round interval and this script's time budget -- see TIMEOUT below):
    python3 client/start_sploit.py client/spl_example.py --service <SERVICE>
"""

import os
import re
import sys

import requests

# Must match FLAG_FORMAT in server/app/config.py.
FLAG_RE = re.compile(r'polriCTF26\{[^}]+}')

# Keep well under the farm's per-instance limit, which start_sploit.py computes as
#   --attack-period / ceil(targets / --pool-size)
# (~55s for up to 50 teams with the defaults). Anything slower is killed and
# reported as TIMEOUT, so budget for the slowest team, not the fastest.
TIMEOUT = 5

HOST = sys.argv[1] if len(sys.argv) > 1 else os.getenv('SPLOIT_TARGET_HOST')
PORT = sys.argv[2] if len(sys.argv) > 2 else os.getenv('SPLOIT_TARGET_PORT', '8080')

# Also available: SPLOIT_TARGET_TEAM, SPLOIT_TARGET_SERVICE.
BASE_URL = 'http://{}:{}'.format(HOST, PORT)


def attack():
    """Steal flags from one host. Return whatever the responses contain."""
    session = requests.Session()

    # ---- replace this with the real exploit -------------------------------
    response = session.get(BASE_URL + '/api/notes', timeout=TIMEOUT)
    response.raise_for_status()
    return FLAG_RE.findall(response.text)
    # -----------------------------------------------------------------------


def main():
    if not HOST:
        print('usage: {} <host> [port]'.format(sys.argv[0]), file=sys.stderr, flush=True)
        return 2

    try:
        flags = attack()
    except requests.RequestException as e:
        # Network/HTTP problems are this team's failure, not the farm's:
        # exit non-zero and let start_sploit.py move on to the next team.
        print('{}: {}'.format(BASE_URL, e), file=sys.stderr, flush=True)
        return 1

    for flag in flags:
        print(flag, flush=True)

    # No flags is not an error -- the service may simply be patched or empty.
    return 0


if __name__ == '__main__':
    sys.exit(main())
