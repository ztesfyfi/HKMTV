import os
import tempfile
import unittest
from unittest.mock import patch

from fastapi import HTTPException

from app import collector, main


class ManualM3UImportExportTests(unittest.TestCase):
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
        self.collector_db_patch.stop()
        self.token_patch.stop()
        self.db_patch.stop()
        self.tmp.cleanup()

    def call_import(self, content, fallback_region="中国大陆"):
        return main.import_m3u_text(
            {"content": content, "fallback_region": fallback_region},
            authorization=None,
            x_admin_token="test-token",
            request=None,
        )

    def test_imports_extensionless_live_urls_and_deduplicates(self):
        text = (
            "#EXTM3U\n"
            '#EXTINF:-1 tvg-logo="https://logo.example/a.png",测试频道\n'
            "https://stream.example/live/abc?token=secret\n"
            "#EXTINF:-1,测试频道重复\n"
            "https://stream.example/live/abc?token=secret\n"
        )
        result = self.call_import(text)
        self.assertEqual(result["parsed"], 1)
        self.assertEqual(result["added"], 1)
        self.assertEqual(result["duplicates"], 0)
        with main.db() as conn:
            row = conn.execute("SELECT name,region,url,logo,status FROM sources").fetchone()
        self.assertEqual(row["name"], "测试频道")
        self.assertEqual(row["region"], "中国大陆")
        self.assertEqual(row["url"], "https://stream.example/live/abc?token=secret")
        self.assertEqual(row["status"], "未检测")

    def test_fallback_region_does_not_filter_recognized_regions(self):
        text = (
            "#EXTM3U\\n"
            "#EXTINF:-1,CCTV-1\\n"
            "https://stream.example/live/cctv\\n"
            "#EXTINF:-1,香港翡翠台\\n"
            "https://stream.example/live/hk\\n"
            "#EXTINF:-1,未知频道\\n"
            "https://stream.example/live/unknown\\n"
        )
        result = self.call_import(text, fallback_region="澳门")
        self.assertEqual(result["added"], 3)
        with main.db() as conn:
            rows = {
                row["name"]: row["region"]
                for row in conn.execute("SELECT name,region FROM sources")
            }
        self.assertEqual(rows["CCTV-1"], "中国大陆")
        self.assertEqual(rows["香港翡翠台"], "香港")
        self.assertEqual(rows["未知频道"], "澳门")

    def test_reimport_reports_duplicate_without_creating_second_row(self):
        text = "#EXTM3U\n#EXTINF:-1,测试频道\nhttps://stream.example/live/abc\n"
        self.call_import(text)
        result = self.call_import(text)
        self.assertEqual(result["added"], 0)
        self.assertEqual(result["duplicates"], 1)
        with main.db() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM sources").fetchone()[0], 1)

    def test_rejects_non_m3u_content(self):
        with self.assertRaises(HTTPException) as caught:
            self.call_import("https://stream.example/live/abc")
        self.assertEqual(caught.exception.status_code, 400)

    def test_rejects_payload_over_two_megabytes(self):
        with self.assertRaises(HTTPException) as caught:
            self.call_import("#EXTM3U\n" + ("x" * (2 * 1024 * 1024)))
        self.assertEqual(caught.exception.status_code, 413)

    def test_json_export_contains_channel_records(self):
        self.call_import("#EXTM3U\n#EXTINF:-1,测试频道\nhttps://stream.example/live/abc\n")
        result = main.export_sources(
            authorization=None, x_admin_token="test-token", request=None
        )
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["sources"][0]["name"], "测试频道")
        self.assertIn("exported_at", result)


if __name__ == "__main__":
    unittest.main()
