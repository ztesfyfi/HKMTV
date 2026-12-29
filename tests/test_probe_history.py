import os
import tempfile
import time
import unittest
from unittest.mock import AsyncMock, patch

from app import main


class ProbeHistoryTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "hkmtv.db")
        self.db_patch = patch.object(main, "DB_PATH", self.path)
        self.token_patch = patch.object(main, "ADMIN_TOKEN", "test-token")
        self.db_patch.start()
        self.token_patch.start()
        main.init_db()
        with main.db() as c:
            c.execute(
                """INSERT INTO sources(name,region,url,allowed_hosts,created_at,status,enabled)
                   VALUES(?,?,?,?,?,?,?)""",
                ("Test TV", "香港", "https://example.com/live.m3u8",
                 '["example.com"]', main.now(), "未检测", 1),
            )

    def tearDown(self):
        self.token_patch.stop()
        self.db_patch.stop()
        self.tmp.cleanup()

    async def test_successful_probe_is_recorded(self):
        with patch.object(main, "upstream_bytes", new=AsyncMock(return_value=(
            b"#EXTM3U\n#EXTINF:-1,Test\nhttps://example.com/seg.ts\n",
            {}, "https://example.com/live.m3u8", 200,
        ))), patch.object(main, "_probe_hls_segment", new=AsyncMock(return_value="分片可访问")):
            result = await main.check_one(1)
        self.assertEqual(result["status"], "分片可访问")
        with main.db() as c:
            row = c.execute("SELECT success,status FROM probe_history WHERE source_id=1").fetchone()
        self.assertEqual(tuple(row), (1, "分片可访问"))

    async def test_failed_probe_is_recorded_with_reason(self):
        with patch.object(main, "upstream_bytes", new=AsyncMock(side_effect=TimeoutError("连接超时"))):
            result = await main.check_one(1)
        self.assertEqual(result["status"], "检测失败")
        with main.db() as c:
            row = c.execute("SELECT success,status,error FROM probe_history WHERE source_id=1").fetchone()
        self.assertEqual(row["success"], 0)
        self.assertEqual(row["status"], "检测失败")
        self.assertIn("连接超时", row["error"])

    async def test_source_list_reports_seven_day_rate_and_ignores_old_history(self):
        now = time.time()
        with main.db() as c:
            c.executemany(
                "INSERT INTO probe_history(source_id,checked_at,success,status,latency_ms,error) VALUES(?,?,?,?,?,?)",
                [
                    (1, now - 3600, 1, "分片可访问", 100, ""),
                    (1, now - 7200, 0, "检测失败", 200, "timeout"),
                    (1, now - 8 * 86400, 1, "分片可访问", 100, ""),
                ],
            )
        result = main.list_sources(authorization=None, x_admin_token="test-token")
        self.assertEqual(result[0]["checks_7d"], 2)
        self.assertEqual(result[0]["successes_7d"], 1)
        self.assertEqual(result[0]["success_rate_7d"], 50.0)


if __name__ == "__main__":
    unittest.main()
