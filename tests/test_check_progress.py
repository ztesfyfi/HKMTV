import asyncio
import unittest
from unittest.mock import patch

from app import main


class CheckProgressTests(unittest.IsolatedAsyncioTestCase):
    async def test_check_sources_reports_each_completed_item(self):
        progress = []

        async def fake_check_one(source_id):
            await asyncio.sleep(0)
            return {"id": source_id, "status": "分片可访问"}

        with patch("app.main.check_one", side_effect=fake_check_one):
            results = await main.check_sources(
                [1, 2, 3],
                concurrency=2,
                progress_callback=lambda result, completed, total: progress.append(
                    (result["id"], completed, total)
                ),
            )

        self.assertEqual(len(results), 3)
        self.assertEqual([item[1] for item in progress], [1, 2, 3])
        self.assertTrue(all(item[2] == 3 for item in progress))

    async def test_check_sources_skips_pending_items_after_cancel(self):
        cancel_event = asyncio.Event()
        cancel_event.set()

        async def should_not_run(source_id):
            self.fail("cancelled check must not start")

        with patch("app.main.check_one", side_effect=should_not_run):
            results = await main.check_sources(
                [1, 2],
                concurrency=1,
                cancel_event=cancel_event,
            )

        self.assertEqual([item["status"] for item in results], ["已取消", "已取消"])


if __name__ == "__main__":
    unittest.main()
