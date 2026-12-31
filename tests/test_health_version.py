import json
import os
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from app import main


class HealthAndVersionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "hkmtv.db")
        self.db_patch = patch.object(main, "DB_PATH", self.db_path)
        self.db_patch.start()
        main.init_db()

    def tearDown(self):
        self.db_patch.stop()
        self.tmp.cleanup()

    def test_health_reports_database_writable_and_collector_state(self):
        with patch.dict(main.collector_state, {
            "running": True,
            "stage": "检测媒体分片",
            "last_error": "最近一次失败",
            "finished_at": "2026-12-31T00:00:00+00:00",
            "next_run": "2027-01-01T00:00:00+00:00",
            "last_result": {"feeds": 3, "checked": 12, "available": 10, "failed": 2, "added": 4},
        }):
            response = main.health()
        body = json.loads(response.body)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(body["ok"])
        self.assertTrue(body["database"]["writable"])
        self.assertTrue(body["collector"]["running"])
        self.assertEqual(body["collector"]["last_error"], "最近一次失败")
        self.assertEqual(body["collector"]["last_result"]["checked"], 12)

    def test_health_returns_503_when_database_is_unavailable(self):
        with patch("app.main.db", side_effect=sqlite3.OperationalError("database unavailable")):
            response = main.health()
        body = json.loads(response.body)
        self.assertEqual(response.status_code, 503)
        self.assertFalse(body["ok"])
        self.assertFalse(body["database"]["writable"])
        self.assertIn("unavailable", body["database"]["error"])

    def test_version_reports_build_sha(self):
        with patch.object(main, "APP_VERSION", "build-version"), patch.object(main, "BUILD_SHA", "1234567890abcdef"):
            result = main.version()
        self.assertEqual(result["version"], "build-version")
        self.assertEqual(result["build"], "1234567890abcdef")
        self.assertEqual(result["build_short"], "1234567890ab")


if __name__ == "__main__":
    unittest.main()
