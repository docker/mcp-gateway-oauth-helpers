import json
import unittest
from pathlib import Path

from mcp_gateway_oauth_helpers import grant_status


class GrantStatusTest(unittest.TestCase):
    def test_shared_grant_status_cases(self):
        path = Path(__file__).resolve().parents[2] / "testdata" / "grant_status.json"
        fixture = json.loads(path.read_text(encoding="utf-8"))
        for case in fixture["cases"]:
            with self.subTest(name=case["name"]):
                status = grant_status(at=fixture["at"], **case["grant"])
                self.assertEqual(status.value, case["status"])
                self.assertEqual(status.authorized, case["authorized"])
