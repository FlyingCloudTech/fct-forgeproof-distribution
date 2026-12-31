"""Read-only FCT-ForgeProof receipt lookup. Retrieval is not verification."""
import argparse
import http.client
import json
import re
import sys
import time
import urllib.error
import urllib.request

ORIGIN = "https://forgeproof.flyingcloudtech.com"
TIMEOUT = 10
MAX_BYTES = 1024 * 1024
NOTE = "Retrieved only. No signature, ledger status or claim was verified."


class LookupFailed(Exception):
    pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def parse_query(value):
    if re.fullmatch(r"[0-9a-fA-F]{64}", value):
        return "entryHash", value.lower()
    if re.fullmatch(r"[1-9][0-9]{0,15}", value) and int(value) < 2**53:
        return "id", int(value)
    raise ValueError("expected a positive receipt ID or full 64-character hex hash")


def read_limited(response, deadline):
    body = b""
    while chunk := response.read1(65536):
        body += chunk
        if len(body) > MAX_BYTES:
            raise LookupFailed("response is too large")
        if time.monotonic() > deadline:
            raise LookupFailed("request timed out")
    return body


def lookup(value, opener=None):
    field, expected = parse_query(value)
    opener = opener or urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    url = f"{ORIGIN}/api/lookup?q={expected}"
    deadline = time.monotonic() + TIMEOUT
    try:
        with opener.open(url, timeout=TIMEOUT) as response:
            receipt = json.loads(read_limited(response, deadline))
    except urllib.error.HTTPError as error:
        error.close()
        raise LookupFailed(f"HTTP status {error.code}") from None
    except (OSError, http.client.HTTPException):
        raise LookupFailed("request failed or timed out") from None
    except (ValueError, RecursionError):
        raise LookupFailed("response is not valid JSON") from None
    actual = receipt.get(field) if isinstance(receipt, dict) else None
    if isinstance(actual, str):
        actual = actual.lower()
    if type(actual) is not type(expected) or actual != expected:
        raise LookupFailed("response does not match the requested receipt")
    return receipt


def main(argv=None):
    parser = argparse.ArgumentParser(prog="fct-forgeproof")
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("lookup", help="retrieve a receipt without verifying it")
    command.add_argument("query", help="receipt ID or full entry hash")
    args = parser.parse_args(argv)
    try:
        receipt = lookup(args.query)
    except ValueError as error:
        parser.error(str(error))
    except LookupFailed as error:
        print(f"fct-forgeproof: {error}", file=sys.stderr)
        return 1
    print(json.dumps({"verified": False, "note": NOTE, "receipt": receipt}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
