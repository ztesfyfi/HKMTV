import os
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from app import collector, main


class RegionKeywordRuleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "hkmtv.db")
        self.main_db = patch.object(main, "DB_PATH", self.path)
        self.collector_db = patch.object(collector, "DB_PATH", self.path)
        self.token = patch.object(main, "ADMIN_TOKEN", "test-token")
        self.main_db.start()
        self.collector_db.start()
        self.token.start()
        with sqlite3.connect(self.path) as c:
            c.execute("""CREATE TABLE region_keyword_rules(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                keyword TEXT NOT NULL UNIQUE,
                region TEXT NOT NULL,
                priority INTEGER NOT NULL DEFAULT 0
            )""")

    def tearDown(self):
        self.token.stop()
        self.collector_db.stop()
        self.main_db.stop()
        self.tmp.cleanup()

    def test_custom_keyword_overrides_builtin_region_detection(self):
        result = main.update_region_rules(
            {"rules": [{"keyword": "凤凰卫视", "region": "香港"}]},
            authorization=None,
            x_admin_token="test-token",
        )
        self.assertEqual(result["count"], 1)
        playlist = """#EXTM3U
#EXTINF:-1 tvg-country="CN",凤凰卫视中文台
https://example.com/live.m3u8
"""
        self.assertEqual(collector.parse_m3u(playlist)[0]["region"], "香港")

    def test_rules_apply_in_priority_order(self):
        main.update_region_rules(
            {"rules": [
                {"keyword": "凤凰", "region": "香港"},
                {"keyword": "凤凰卫视", "region": "澳门"},
            ]},
            authorization=None,
            x_admin_token="test-token",
        )
        playlist = """#EXTM3U
#EXTINF:-1,凤凰卫视中文台
https://example.com/live.m3u8
"""
        self.assertEqual(collector.parse_m3u(playlist)[0]["region"], "香港")

    def test_invalid_duplicate_and_region_are_rejected(self):
        with self.assertRaises(main.HTTPException):
            main.update_region_rules(
                {"rules": [
                    {"keyword": "same", "region": "香港"},
                    {"keyword": "SAME", "region": "澳门"},
                ]},
                authorization=None,
                x_admin_token="test-token",
            )
        with self.assertRaises(main.HTTPException):
            main.update_region_rules(
                {"rules": [{"keyword": "keyword", "region": "其他"}]},
                authorization=None,
                x_admin_token="test-token",
            )

    def test_manual_channel_region_edit_remains_available(self):
        # Keyword rules only affect newly parsed collection data; existing
        # channel region can still be edited independently in the channel UI/API.
        self.assertIn("region", main.SourceUpdate.model_fields)


if __name__ == "__main__":
    unittest.main()
