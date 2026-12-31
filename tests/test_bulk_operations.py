import os
import sqlite3
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

from app import main


class BulkOperationResultTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "hkmtv.db")
        self.db_patch = patch.object(main, "DB_PATH", self.db_path)
        self.token_patch = patch.object(main, "ADMIN_TOKEN", "test-token")
        self.db_patch.start()
        self.token_patch.start()
        main.init_db()
        with main.db() as c:
            for index, name in enumerate(("One", "Two"), start=1):
                c.execute(
                    """INSERT INTO sources(name,region,url,allowed_hosts,created_at,status,enabled)
                       VALUES(?,?,?,?,?,?,?)""",
                    (name, "香港", f"https://example.com/live/{index}.m3u8",
                     '["example.com"]', main.now(), "分片可访问", 1),
                )

    def tearDown(self):
        self.token_patch.stop()
        self.db_patch.stop()
        self.tmp.cleanup()

    async def test_enable_returns_per_item_success_and_missing(self):
        result = await main.bulk_sources(
            {"action": "disable", "source_ids": [1, 999]},
            authorization=None,
            x_admin_token="test-token",
        )
        self.assertEqual(result["succeeded"], 1)
        self.assertEqual(result["failed"], 1)
        self.assertEqual(result["results"], [
            {"id": 1, "status": "已停用"},
            {"id": 999, "status": "频道不存在"},
        ])
        with main.db() as c:
            self.assertEqual(c.execute("SELECT enabled FROM sources WHERE id=1").fetchone()[0], 0)

    async def test_enable_preserves_recently_verified_statuses(self):
        with main.db() as c:
            c.execute("UPDATE sources SET status='分片可访问' WHERE id=1")
            c.execute("UPDATE sources SET status='复检失败' WHERE id=2")
        result = await main.bulk_sources(
            {"action": "enable", "source_ids": [1, 2]},
            authorization=None,
            x_admin_token="test-token",
        )
        self.assertEqual(result["succeeded"], 2)
        with main.db() as c:
            statuses = [r[0] for r in c.execute(
                "SELECT status FROM sources ORDER BY id"
            ).fetchall()]
        self.assertEqual(statuses, ["分片可访问", "复检失败"])

    async def test_delete_returns_per_item_success_and_missing(self):
        result = await main.bulk_sources(
            {"action": "delete", "source_ids": [2, 999]},
            authorization=None,
            x_admin_token="test-token",
        )
        self.assertEqual(result["deleted"], 1)
        self.assertEqual(result["succeeded"], 1)
        self.assertEqual(result["failed"], 1)
        self.assertEqual([x["status"] for x in result["results"]], ["已删除", "频道不存在"])

    async def test_check_returns_item_errors_and_counts(self):
        with patch.object(main, "check_sources", new=AsyncMock(return_value=[
            {"id": 1, "status": "分片可访问"},
            {"id": 2, "status": "检测失败", "error": "连接超时"},
        ])):
            result = await main.bulk_sources(
                {"action": "check", "source_ids": [1, 2]},
                authorization=None,
                x_admin_token="test-token",
            )
        self.assertEqual(result["succeeded"], 1)
        self.assertEqual(result["failed"], 1)
        self.assertEqual(result["results"][1]["error"], "连接超时")

    async def test_rejects_boolean_ids(self):
        with self.assertRaises(main.HTTPException) as caught:
            await main.bulk_sources(
                {"action": "enable", "source_ids": [True]},
                authorization=None,
                x_admin_token="test-token",
            )
        self.assertEqual(caught.exception.status_code, 400)


if __name__ == "__main__":
    unittest.main()
