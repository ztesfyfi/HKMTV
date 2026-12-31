import os
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException

from app import collector, main


class P0HardeningTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "hkmtv.db")
        self.main_db = patch.object(main, "DB_PATH", self.db_path)
        self.collector_db = patch.object(collector, "DB_PATH", self.db_path)
        self.main_db.start()
        self.collector_db.start()
        main.init_db()

    def tearDown(self):
        self.collector_db.stop()
        self.main_db.stop()
        self.tmp.cleanup()

    def test_parse_m3u_accepts_extensionless_and_tokenized_hls_urls(self):
        playlist = (
            '#EXTM3U\n'
            '#EXTINF:-1 tvg-country="hk",凤凰卫视\n'
            'https://stream.example/live/12345\n'
            '#EXTINF:-1 tvg-country="hk",香港新闻\n'
            'https://stream.example/play?id=abc&token=secret\n'
        )
        with patch.object(collector, "_load_region_rules", return_value=[]):
            items = collector.parse_m3u(playlist, "香港")
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0]["url"], "https://stream.example/live/12345")
        self.assertEqual(items[1]["url"], "https://stream.example/play?id=abc&token=secret")

    def test_parse_m3u_requires_m3u_document_and_http_host(self):
        with patch.object(collector, "_load_region_rules", return_value=[]):
            self.assertEqual(collector.parse_m3u("not a playlist\nhttps://a.example/live", "香港"), [])
            parsed = collector.parse_m3u(
                '#EXTM3U\n#EXTINF:-1 tvg-country="hk",bad\nfile:///etc/passwd\n',
                "香港",
            )
        self.assertEqual(parsed, [])

    def test_sqlite_uses_wal_and_unique_source_urls(self):
        with main.db() as conn:
            self.assertEqual(conn.execute("PRAGMA journal_mode").fetchone()[0].lower(), "wal")
            conn.execute(
                "INSERT INTO sources(name,region,url,allowed_hosts,created_at) VALUES(?,?,?,?,?)",
                ("one", "香港", "https://stream.example/live/1", '["stream.example"]', "now"),
            )
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO sources(name,region,url,allowed_hosts,created_at) VALUES(?,?,?,?,?)",
                    ("two", "香港", "https://stream.example/live/1", '["stream.example"]', "now"),
                )

    def test_legacy_duplicate_sources_are_migrated_and_history_preserved(self):
        legacy_path = os.path.join(self.tmp.name, "legacy.db")
        with patch.object(main, "DB_PATH", legacy_path):
            self._create_legacy_duplicate_database(legacy_path)

    def _create_legacy_duplicate_database(self, legacy_path):
        with sqlite3.connect(legacy_path) as conn:
            conn.execute("""CREATE TABLE sources(
                id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL,region TEXT NOT NULL,url TEXT NOT NULL,
                logo TEXT DEFAULT '',user_agent TEXT DEFAULT '',referer TEXT DEFAULT '',allowed_hosts TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,status TEXT NOT NULL DEFAULT '未检测',status_code INTEGER,
                latency_ms INTEGER,resolution TEXT DEFAULT '',last_check TEXT DEFAULT '',last_error TEXT DEFAULT '',
                created_at TEXT NOT NULL,failure_count INTEGER NOT NULL DEFAULT 0,
                auto_disabled INTEGER NOT NULL DEFAULT 0)""")
            conn.execute("""CREATE TABLE probe_history(
                id INTEGER PRIMARY KEY AUTOINCREMENT,source_id INTEGER NOT NULL,checked_at REAL NOT NULL,
                success INTEGER NOT NULL,status TEXT NOT NULL,latency_ms INTEGER NOT NULL DEFAULT 0,
                error TEXT NOT NULL DEFAULT '')""")
            for name in ("first", "duplicate"):
                cur = conn.execute(
                    "INSERT INTO sources(name,region,url,allowed_hosts,created_at) VALUES(?,?,?,?,?)",
                    (name, "香港", "https://stream.example/live/2", '["stream.example"]', "now"),
                )
                if name == "duplicate":
                    duplicate_id = cur.lastrowid
            conn.execute(
                "INSERT INTO probe_history(source_id,checked_at,success,status) VALUES(?,?,1,?)",
                (duplicate_id, time.time(), "分片可访问"),
            )
        with patch.object(main, "DB_PATH", legacy_path):
            main.init_db()
            with main.db() as conn:
                rows = conn.execute("SELECT id FROM sources").fetchall()
                history = conn.execute("SELECT source_id FROM probe_history").fetchone()
                self.assertEqual(len(rows), 1)
                self.assertEqual(history["source_id"], rows[0]["id"])

    async def test_collection_refuses_to_overlap_probe_operation(self):
        async with main.probe_operation_lock:
            with self.assertRaises(HTTPException) as raised:
                await main.execute_collection()
        self.assertEqual(raised.exception.status_code, 409)

    async def test_full_check_retains_only_latest_result_details(self):
        with main.db() as conn:
            for index in range(105):
                conn.execute(
                    "INSERT INTO sources(name,region,url,allowed_hosts,created_at) VALUES(?,?,?,?,?)",
                    (f"channel-{index}", "香港", f"https://stream.example/live/{index}",
                     '["stream.example"]', main.now()),
                )

        async def fake_check_sources(ids, concurrency, progress_callback, cancel_event):
            for completed, source_id in enumerate(ids, start=1):
                progress_callback({"id": source_id, "status": "分片可访问"}, completed, len(ids))
            return []

        with patch.object(main, "check_sources", new=AsyncMock(side_effect=fake_check_sources)):
            await main.run_check_all()

        self.assertEqual(main.check_state["completed"], 105)
        self.assertEqual(main.check_state["available"], 105)
        self.assertEqual(len(main.check_state["results"]), main.MAX_CHECK_RESULT_DETAILS)
        self.assertTrue(main.check_state["results_truncated"])

    async def test_check_all_waits_for_shared_probe_lock(self):
        probe = AsyncMock(return_value=[])
        with patch.object(main, "check_sources", new=probe):
            async with main.probe_operation_lock:
                task = __import__("asyncio").create_task(main.run_check_all())
                await __import__("asyncio").sleep(0)
                probe.assert_not_awaited()
            await task
        probe.assert_awaited_once()


if __name__ == "__main__":
    unittest.main()
