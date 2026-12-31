import os
import tempfile
import unittest
from unittest.mock import patch

from app import collector, main


class JSONChannelRestoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "hkmtv.db")
        self.db_patch = patch.object(main, "DB_PATH", self.path)
        self.collector_db_patch = patch.object(collector, "DB_PATH", self.path)
        self.token_patch = patch.object(main, "ADMIN_TOKEN", "test-token")
        self.host_patch = patch.object(main, "host_set", side_effect=lambda url, extra: [url.split("/")[2]])
        self.validate_patch = patch.object(main, "validate_url", return_value=None)
        self.db_patch.start()
        self.collector_db_patch.start()
        self.token_patch.start()
        self.host_patch.start()
        self.validate_patch.start()
        main.init_db()

    def tearDown(self):
        self.validate_patch.stop()
        self.host_patch.stop()
        self.token_patch.stop()
        self.collector_db_patch.stop()
        self.db_patch.stop()
        self.tmp.cleanup()

    def call_import(self, sources):
        return main.import_sources_json(
            {"sources": sources},
            authorization=None,
            x_admin_token="test-token",
            request=None,
        )

    def item(self, **overrides):
        data = {
            "name": "测试频道",
            "region": "香港",
            "url": "https://stream.example/live/abc?token=xyz",
            "logo": "https://logo.example/tv.png",
            "user_agent": "okhttp/3.12.13",
            "referer": "",
            "enabled": 1,
            "allowed_hosts": ["attacker.example"],
            "status": "分片可访问",
        }
        data.update(overrides)
        return data

    def test_restores_channel_and_rebuilds_allowed_hosts(self):
        result = self.call_import([self.item()])
        self.assertEqual(result["added"], 1)
        with main.db() as conn:
            row = conn.execute("SELECT name,region,url,allowed_hosts,status,enabled FROM sources").fetchone()
        self.assertEqual(row["name"], "测试频道")
        self.assertEqual(row["region"], "香港")
        self.assertEqual(row["status"], "未检测")
        self.assertEqual(row["enabled"], 1)
        self.assertEqual(row["allowed_hosts"], '["stream.example"]')
        self.assertNotIn("attacker.example", row["allowed_hosts"])

    def test_duplicate_urls_are_skipped(self):
        result = self.call_import([self.item(), self.item(name="另一个名称")])
        self.assertEqual(result["added"], 1)
        self.assertEqual(result["duplicates"], 1)
        with main.db() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM sources").fetchone()[0], 1)

    def test_invalid_rows_are_reported_without_aborting_valid_rows(self):
        result = self.call_import([
            self.item(),
            self.item(name="", url="https://bad.example/live"),
            self.item(region="未知地区"),
            self.item(name="非法启用值", enabled="false"),
        ])
        self.assertEqual(result["added"], 1)
        self.assertEqual(result["invalid"], 3)
        self.assertEqual(len(result["errors"]), 3)

    def test_rejects_missing_sources_array(self):
        with self.assertRaises(Exception):
            main.import_sources_json(
                {}, authorization=None, x_admin_token="test-token", request=None
            )

    def test_rejects_payload_over_two_megabytes(self):
        with self.assertRaises(Exception):
            main.import_sources_json(
                {"sources": [], "extra": "x" * (2 * 1024 * 1024)},
                authorization=None, x_admin_token="test-token", request=None
            )


if __name__ == "__main__":
    unittest.main()
