import os
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException

from app import main


class DeepProbeTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_patch = patch.object(main, "DB_PATH", os.path.join(self.tmp.name, "hkmtv.db"))
        self.token_patch = patch.object(main, "ADMIN_TOKEN", "test-token")
        self.db_patch.start()
        self.token_patch.start()
        main.init_db()

    def tearDown(self):
        self.token_patch.stop()
        self.db_patch.stop()
        self.tmp.cleanup()

    async def test_samples_configured_number_of_media_segments(self):
        playlist = "#EXTM3U\n#EXTINF:6,\nseg1.ts\n#EXTINF:6,\nseg2.ts\n#EXTINF:6,\nseg3.ts\n"
        probe = AsyncMock(return_value=200)
        with patch.object(main, "probe_config", return_value={"segment_samples": 2}), \
             patch.object(main, "_probe_media_segment", new=probe):
            result = await main._probe_hls_segment(
                {}, playlist, "https://example.com/live/index.m3u8",
                {"example.com"}, {},
            )
        self.assertEqual(probe.await_count, 2)
        self.assertEqual(
            [call.args[0] for call in probe.await_args_list],
            ["https://example.com/live/seg1.ts", "https://example.com/live/seg2.ts"],
        )
        self.assertIn("2个", result)

    async def test_follows_variant_playlist_before_sampling(self):
        master = "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=1000000\nvariant/index.m3u8\n"
        child = "#EXTM3U\n#EXTINF:6,\npart1.m4s\n#EXTINF:6,\npart2.m4s\n"
        fetch_child = AsyncMock(return_value=(child, "https://cdn.example.net/channel/index.m3u8"))
        probe = AsyncMock(return_value=206)
        with patch.object(main, "probe_config", return_value={"segment_samples": 2}), \
             patch.object(main, "_fetch_playlist_child", new=fetch_child), \
             patch.object(main, "_probe_media_segment", new=probe), \
             patch.object(main, "public_ip_check"):
            result = await main._probe_hls_segment(
                {}, master, "https://example.com/master.m3u8",
                {"example.com"}, {},
            )
        fetch_child.assert_awaited_once()
        self.assertEqual(fetch_child.await_args.args[0], "https://example.com/variant/index.m3u8")
        self.assertEqual(fetch_child.await_args.args[2], {})
        self.assertIn("cdn.example.net", fetch_child.await_args.args[1])
        self.assertEqual(probe.await_count, 2)
        self.assertIn("2个", result)

    async def test_default_depth_is_lightweight(self):
        self.assertEqual(main.probe_config()["segment_samples"], 1)

    async def test_settings_reject_out_of_range_segment_count(self):
        with self.assertRaises(HTTPException) as raised:
            main.update_settings(
                {"segment_samples": 6},
                authorization=None,
                x_admin_token="test-token",
            )
        self.assertEqual(raised.exception.status_code, 400)

    async def test_settings_persist_segment_count(self):
        result = main.update_settings(
            {"segment_samples": 4},
            authorization=None,
            x_admin_token="test-token",
        )
        self.assertEqual(result["segment_samples"], 4)
        self.assertEqual(main.probe_setting("probe_segment_samples", 1), 4)


if __name__ == "__main__":
    unittest.main()
