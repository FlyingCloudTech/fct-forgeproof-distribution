import io
import json
import unittest
from unittest import mock
from urllib.error import HTTPError

import fct_forgeproof as cli

HASH = "ab" * 32


def opener(body):
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()
    return mock.Mock(**{"open.return_value": io.BytesIO(raw)})


class LookupTests(unittest.TestCase):
    def test_matches(self):
        fake = opener({"id": 1017})
        self.assertEqual(cli.lookup("1017", fake), {"id": 1017})
        fake.open.assert_called_once_with(cli.ORIGIN + "/api/lookup?q=1017", timeout=cli.TIMEOUT)
        self.assertEqual(cli.lookup(HASH.upper(), opener({"entryHash": HASH})), {"entryHash": HASH})

    def test_bad_queries(self):
        for value in ("", "0", "-1", "1&q=2", "1\n", "9" * 16, "a" * 63):
            with self.subTest(value=value), self.assertRaises(ValueError):
                cli.lookup(value, mock.Mock(**{"open.side_effect": AssertionError}))

    def test_bad_responses(self):
        for body in ({"id": 2}, {"id": True}, {"id": "1"}, [], b"{", b"\xff", b" " * (cli.MAX_BYTES + 1)):
            with self.subTest(body=body[:9] if isinstance(body, bytes) else body):
                self.assertRaises(cli.LookupFailed, cli.lookup, "1", opener(body))
        self.assertRaises(cli.LookupFailed, cli.lookup, HASH, opener({"entryHash": "cd" * 32}))

    def test_deadline(self):
        with mock.patch.object(cli.time, "monotonic", side_effect=[0, cli.TIMEOUT + 1]):
            self.assertRaises(cli.LookupFailed, cli.lookup, "1", opener({"id": 1}))

    def test_redirects_and_errors(self):
        self.assertIsNone(cli.NoRedirect().redirect_request(None, None, 302, "", {}, "https://x.test"))
        for code in (302, 404):
            fake = mock.Mock(**{"open.side_effect": HTTPError(cli.ORIGIN, code, "", {}, io.BytesIO())})
            self.assertRaises(cli.LookupFailed, cli.lookup, "1", fake)

    def test_output_is_unverified(self):
        with mock.patch.object(cli, "lookup", return_value={"id": 1}), mock.patch("sys.stdout", io.StringIO()) as out:
            self.assertEqual(cli.main(["lookup", "1"]), 0)
        self.assertIs(json.loads(out.getvalue())["verified"], False)
