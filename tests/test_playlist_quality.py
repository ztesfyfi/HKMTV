import os
import tempfile
import unittest
from unittest.mock import patch

from app import main


class PlaylistQualityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "hkmtv.db")
        self.db_patch = patch.object(main, "DB_PATH", self.db_path)
        self.db_patch.start()
        main.init_db()
        with main.db() as conn:
            rows = [
                ("新闻", "香港", "https://one.example/live", "分片可访问", 100, 1),
                ("新闻", "香港", "https://two.example/live", "分片可访问", 40, 1),
                ("新闻", "香港", "https://grace.example/live", "复检失败", 5, 1),
                ("财经", "香港", "https://finance.example/live", "分片可访问", 60, 1),
                ("停用", "香港", "https://disabled.example/live", "分片可访问", 1, 0),
            ]
            for name, region, url, status, latency, enabled in rows:
                conn.execute(
                    """INSERT INTO sources
                       (name,region,url,allowed_hosts,enabled,status,latency_ms,created_at)
                       VALUES(?,?,?,?,?,?,?,?)""",
                    (name, region, url, '["example"]', enabled, status, latency, main.now()),
                )

    def tearDown(self):
        self.db_patch.stop()
        self.tmp.cleanup()

    def test_default_playlist_only_includes_verified_channels(self):
        playlist = main.playlist(mode="direct", grace=False, duplicates="all")
        self.assertIn("https://one.example/live", playlist)
        self.assertIn("https://two.example/live", playlist)
        self.assertNotIn("https://grace.example/live", playlist)
        self.assertNotIn("https://disabled.example/live", playlist)

    def test_grace_option_includes_recheck_failed_channels(self):
        playlist = main.playlist(mode="direct", grace=True, duplicates="all")
        self.assertIn("https://grace.example/live", playlist)

    def test_fastest_policy_keeps_lowest_latency_verified_route_per_name(self):
        playlist = main.playlist(mode="direct", grace=True, duplicates="fastest")
        self.assertNotIn("https://one.example/live", playlist)
        self.assertIn("https://two.example/live", playlist)
        self.assertNotIn("https://grace.example/live", playlist)
        self.assertIn("https://finance.example/live", playlist)


if __name__ == "__main__":
    unittest.main()
