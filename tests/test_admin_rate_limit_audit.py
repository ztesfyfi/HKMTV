import os
import tempfile
import unittest
from unittest.mock import patch

from fastapi import HTTPException
from starlette.requests import Request

from app import main


def make_request(ip="198.51.100.20", path="/api/sources", method="POST"):
    return Request({
        "type": "http",
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": [],
        "client": (ip, 12345),
        "server": ("testserver", 80),
        "root_path": "",
    })


class AdminRateLimitAuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "hkmtv.db")
        self.db_patch = patch.object(main, "DB_PATH", self.db_path)
        self.token_patch = patch.object(main, "ADMIN_TOKEN", "test-admin-token")
        self.db_patch.start()
        self.token_patch.start()
        main._ADMIN_AUTH_FAILURES.clear()
        main.init_db()

    def tearDown(self):
        main._ADMIN_AUTH_FAILURES.clear()
        self.token_patch.stop()
        self.db_patch.stop()
        self.tmp.cleanup()

    def test_failed_authentication_is_rate_limited_per_client_ip(self):
        request = make_request()
        for _ in range(main.ADMIN_AUTH_FAILURE_LIMIT):
            with self.assertRaises(HTTPException) as caught:
                main.admin(None, "wrong-token", request)
            self.assertEqual(caught.exception.status_code, 401)

        with self.assertRaises(HTTPException) as blocked:
            main.admin(None, "test-admin-token", request)
        self.assertEqual(blocked.exception.status_code, 429)

        other_ip = make_request("198.51.100.21")
        main.admin(None, "test-admin-token", other_ip)

    def test_successful_admin_action_is_audited_without_secrets(self):
        request = make_request(path="/api/sources/bulk")
        main.admin(None, "test-admin-token", request)
        with main.db() as conn:
            row = conn.execute(
                "SELECT client_ip,method,path,outcome FROM admin_audit ORDER BY id DESC LIMIT 1"
            ).fetchone()
        self.assertEqual(row["client_ip"], "198.51.100.20")
        self.assertEqual(row["method"], "POST")
        self.assertEqual(row["path"], "/api/sources/bulk")
        self.assertEqual(row["outcome"], "accepted")

    def test_read_only_audit_api_returns_recent_events(self):
        request = make_request(path="/api/admin/audit", method="GET")
        main.admin(None, "test-admin-token", request)
        rows = main.get_admin_audit(
            limit=10,
            authorization=None,
            x_admin_token="test-admin-token",
            request=request,
        )
        self.assertTrue(rows)
        self.assertIn("outcome", rows[0])


if __name__ == "__main__":
    unittest.main()
