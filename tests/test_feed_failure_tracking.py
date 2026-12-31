import os
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

from app import collector, main


class FeedFailureTrackingTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "hkmtv.db")
        self.main_db = patch.object(main, "DB_PATH", self.db_path)
        self.collector_db = patch.object(collector, "DB_PATH", self.db_path)
        self.defaults = patch.object(collector, "DEFAULT_FEEDS", [])
        self.token = patch.object(main, "ADMIN_TOKEN", "test-token")
        self.main_db.start()
        self.collector_db.start()
        self.defaults.start()
        self.token.start()
        main.init_db()
        collector.init_collector_db()
        with collector._db() as conn:
            cur = conn.execute(
                """INSERT INTO collection_feeds(name,url,region,created_at,source_type)
                   VALUES(?,?,?,?, 'fixed')""",
                ("Test feed", "https://feed.example/list.m3u", "全部", collector._now()),
            )
            self.feed_id = cur.lastrowid

    def tearDown(self):
        self.token.stop()
        self.defaults.stop()
        self.collector_db.stop()
        self.main_db.stop()
        self.tmp.cleanup()

    async def test_five_consecutive_failures_auto_disable_feed(self):
        with patch.object(collector, "_fetch_feed", new=AsyncMock(side_effect=ValueError("DNS failure"))):
            for attempt in range(5):
                result = await collector.collect_feed(self.feed_id)
                self.assertIn("error", result)
                with collector._db() as conn:
                    row = conn.execute(
                        "SELECT enabled,failure_count,auto_disabled,last_error FROM collection_feeds WHERE id=?",
                        (self.feed_id,),
                    ).fetchone()
                self.assertEqual(row["failure_count"], attempt + 1)
                self.assertEqual(bool(row["enabled"]), attempt < 4)
        self.assertTrue(row["auto_disabled"])
        self.assertIn("DNS failure", row["last_error"])

    async def test_manual_reenable_resets_feed_failure_state(self):
        with collector._db() as conn:
            conn.execute(
                "UPDATE collection_feeds SET enabled=0,auto_disabled=1,failure_count=5,last_error='old error' WHERE id=?",
                (self.feed_id,),
            )
        result = main.set_feed_enabled(
            self.feed_id,
            {"enabled": True},
            authorization=None,
            x_admin_token="test-token",
        )
        self.assertTrue(result["enabled"])
        with collector._db() as conn:
            row = conn.execute(
                "SELECT enabled,failure_count,auto_disabled,last_error FROM collection_feeds WHERE id=?",
                (self.feed_id,),
            ).fetchone()
        self.assertEqual(row["failure_count"], 0)
        self.assertFalse(row["auto_disabled"])
        self.assertEqual(row["last_error"], "")

    async def test_successful_collection_resets_consecutive_failures(self):
        with collector._db() as conn:
            conn.execute(
                "UPDATE collection_feeds SET failure_count=3,last_error='old error' WHERE id=?",
                (self.feed_id,),
            )
        with patch.object(collector, "_fetch_feed", new=AsyncMock(return_value="#EXTM3U\n")):
            result = await collector.collect_feed(self.feed_id)
        self.assertEqual(result["added"], 0)
        with collector._db() as conn:
            row = conn.execute(
                "SELECT failure_count,auto_disabled,last_error FROM collection_feeds WHERE id=?",
                (self.feed_id,),
            ).fetchone()
        self.assertEqual(row["failure_count"], 0)
        self.assertFalse(row["auto_disabled"])
        self.assertEqual(row["last_error"], "")

    async def test_builtin_feed_is_registered_even_when_dns_validation_would_fail(self):
        other_id = self.feed_id + 1
        with patch.object(collector, "DEFAULT_FEEDS", [
            ("Built-in", "https://builtin.example/list.m3u", "全部")
        ]), patch.object(collector, "validate_feed_url", side_effect=ValueError("DNS failure")):
            collector.init_collector_db()
        with collector._db() as conn:
            row = conn.execute(
                "SELECT name,enabled FROM collection_feeds WHERE url=?",
                ("https://builtin.example/list.m3u",),
            ).fetchone()
        self.assertEqual(row["name"], "Built-in")
        self.assertTrue(row["enabled"])


if __name__ == "__main__":
    unittest.main()
