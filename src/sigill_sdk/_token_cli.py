# Licensed to Sigill under the Apache License, Version 2.0.
# SPDX-License-Identifier: Apache-2.0
"""``sigill-access-token``: prints 15 minutes of access to Sigill's API, for curl and scripts. Reads the key from SIGILL_KEY."""

from __future__ import annotations

import sys

from sigill_sdk._client import SigillClient
from sigill_sdk._errors import SigillKeyRefused, SigillUnreachable


def main() -> int:
    """0 and the token · 1 the key is missing or refused: a person has to do something · 3 not reached: try later."""
    if len(sys.argv) > 1:
        print("usage: SIGILL_KEY=... sigill-access-token", file=sys.stderr)
        return 0 if sys.argv[1] in ("-h", "--help") else 2
    try:
        print(SigillClient().access_token())
        return 0
    except (SigillKeyRefused, ValueError) as e:
        print(e, file=sys.stderr)
        return 1
    except SigillUnreachable as e:
        print(e, file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
