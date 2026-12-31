import asyncio
import os
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

from app import collector


class FeedSourceTypeTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "feeds.db")
        self.db_patch = patch.object(collector, "DB_PATH", self.db_path)
        self.db_patch.start()
        self.defaults_patch = patch.object(collector, "DEFAULT_FEEDS", [])
        self.defaults_patch.start()
        self.validate_patch = patch.object(collector, "validate_feed_url", return_value="ok")
        self.validate_patch.start()
        collector.init_collector_db()

    def tearDown(self):
        self.validate_patch.stop()
        self.defaults_patch.stop()
        self.db_patch.stop()
        self.tmp.cleanup()

    async def test_feed_collection_runs_with_bounded_concurrency(self):
        feed_ids = []
        with collector._db() as c:
            for index in range(8):
                cur = c.execute(
                    "INSERT INTO collection_feeds(name,url,region,created_at,source_type) VALUES(?,?,?,?,?)",
                    (f"Fixed {index}", f"https://fixed{index}.example/list.m3u", "全部",
                     collector._now(), "fixed"),
                )
                feed_ids.append(cur.lastrowid)

        active = 0
        max_active = 0

        async def collect(feed_id):
            nonlocal active, max_active
            active += 1
            max_active = max(max_active, active)
            await asyncio.sleep(0.005)
            active -= 1
            return {"feed_id": feed_id, "added": 0}

        with patch.object(collector, "collect_feed", side_effect=collect), \
             patch.object(collector, "verify_and_import_candidates",
                          new=AsyncMock(return_value={"checked": 0})):
            result = await collector.collect_all(mode="fixed")

        self.assertEqual(result["feeds"], 8)
        self.assertGreater(max_active, 1)
        self.assertLessEqual(max_active, collector.COLLECTION_FEED_CONCURRENCY)
        self.assertEqual([item["feed_id"] for item in result["results"]], feed_ids)

    async def test_fixed_mode_skips_discovered_feeds(self):
        with collector._db() as c:
            c.execute(
                "INSERT INTO collection_feeds(name,url,region,created_at,source_type) VALUES(?,?,?,?,?)",
                ("Manual fixed", "https://fixed.example/list.m3u", "全部", collector._now(), "fixed"),
            )
            c.execute(
                "INSERT INTO collection_feeds(name,url,region,created_at,source_type) VALUES(?,?,?,?,?)",
                ("GitHub发现：owner/repo/list.m3u", "https://discovered.example/list.m3u", "全部", collector._now(), "discovery"),
            )

        with patch.object(collector, "collect_feed", new=AsyncMock(return_value={"added": 0})) as collect, \
             patch.object(collector, "verify_and_import_candidates", new=AsyncMock(return_value={"checked": 0})) as verify:
            result = await collector.collect_all(mode="fixed")

        self.assertEqual(result["feeds"], 1)
        collect.assert_awaited_once_with(1)
        verify.assert_awaited_once_with(feed_ids=[1])

    async def test_migration_marks_legacy_discovery_rows(self):
        # Recreate the old schema without source_type and confirm migration.
        with collector._db() as c:
            c.execute("DROP TABLE collection_feeds")
            c.execute("""CREATE TABLE collection_feeds(
                id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, url TEXT NOT NULL UNIQUE,
                region TEXT NOT NULL DEFAULT '全部', enabled INTEGER NOT NULL DEFAULT 1,
                last_run TEXT DEFAULT '', last_count INTEGER NOT NULL DEFAULT 0,
                last_error TEXT DEFAULT '', created_at TEXT NOT NULL)""")
            c.execute(
                "INSERT INTO collection_feeds(name,url,created_at) VALUES(?,?,?)",
                ("GitHub发现：owner/repo", "https://legacy.example/list.m3u", collector._now()),
            )

        collector.init_collector_db()
        with collector._db() as c:
            row = c.execute("SELECT source_type FROM collection_feeds WHERE id=1").fetchone()
        self.assertEqual(row["source_type"], "discovery")


if __name__ == "__main__":
    unittest.main()
