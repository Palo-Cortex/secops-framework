#!/usr/bin/env python3
"""Print the risk score of one user or endpoint from a lab tenant.

Read-only: one call to POST /public_api/v1/get_risk_score with the povkit key.
A user is its netBIOS/samAccount name (or the bare account); an endpoint is its
agent id. The API takes one id per call.

    povkit exec deathstar -- python3 tools/get_risk_score.py 'SKT\\gunter'
    povkit exec deathstar -- python3 tools/get_risk_score.py <agent id>

The tenant needs the identity risk licence (XSIAM Premium, or the Threat Intel
Management add-on); without it the call is refused and the reply is printed.
"""

from __future__ import annotations

import json
import re
import sys
import urllib.error
import urllib.request

from run_readonly import RefusedError
from tenant_env import tenant_credentials

PLAIN_ID = re.compile(r"[^\s]{1,256}")
ARGS = 2  # the script name and one id


def request_body(entity: str) -> dict:
    """The request for one user or endpoint id, refusing anything but one plain id."""
    if not PLAIN_ID.fullmatch(entity or ""):
        raise RefusedError("give one user or endpoint id, no spaces, at most 256 characters")
    return {"request_data": {"id": entity}}


def main() -> int:
    """Call the endpoint once and print the status and reply."""
    if len(sys.argv) != ARGS:
        print(__doc__, file=sys.stderr)
        return 1
    try:
        body = request_body(sys.argv[1])
    except RefusedError as e:
        print(f"refused: {e}", file=sys.stderr)
        return 1
    creds = tenant_credentials()
    base = creds["DEMISTO_BASE_URL"].rstrip("/")
    if not base.startswith("https://"):
        print("refused: the tenant URL must be https://", file=sys.stderr)
        return 1
    request = urllib.request.Request(  # noqa: S310 - scheme checked above
        base + "/public_api/v1/get_risk_score", data=json.dumps(body).encode(),
        headers={"Authorization": creds["DEMISTO_API_KEY"], "x-xdr-auth-id": str(creds["XSIAM_AUTH_ID"]),
                 "Content-Type": "application/json", "Accept": "application/json"},
        method="POST")
    try:
        with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310 - scheme checked above
            print(response.status)
            print(json.dumps(json.loads(response.read() or b"null"), indent=2))
    except urllib.error.HTTPError as e:
        print(e.code)
        print(e.read().decode(errors="replace")[:2000])
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
