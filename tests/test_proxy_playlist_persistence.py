import unittest
import httpx
from fastapi import HTTPException
from unittest.mock import AsyncMock, Mock, patch

from app import main


class FakeDB:
    def __init__(self, writes):
        self.writes = writes

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return None

    def execute(self, sql, params):
        self.writes.append((sql, params))


class ProxyPlaylistPersistenceTests(unittest.IsolatedAsyncioTestCase):
    async def test_proxy_playlist_cache_reuses_upstream_bytes_but_rewrites_each_request(self):
        main._PROXY_PLAYLIST_CACHE.clear()
        source = {
            "id": 11,
            "enabled": True,
            "allowed_hosts": ["origin.example"],
            "user_agent": "",
            "referer": "",
        }
        target = "https://origin.example/master.m3u8"
        key = "test-proxy-signing-key"
        exp = int(main.time.time()) + main.PROXY_URL_TTL_SECONDS
        signature = main.hmac.new(
            key.encode(), f"11|{target}|{exp}".encode(), main.hashlib.sha256,
        ).hexdigest()
        upstream = AsyncMock(return_value=(
            b"#EXTM3U\\n#EXTINF:6,\\nsegment.ts\\n", {}, target, 200,
        ))
        rewrite = Mock(return_value="#EXTM3U\\n/proxy/11?u=refreshed\\n")
        with patch("app.main.get_source", return_value=source), \\
             patch("app.main.proxy_signing_key", return_value=key), \\
             patch("app.main.validate_url", return_value=target), \\
             patch("app.main.upstream_bytes", new=upstream), \\
             patch("app.main.rewrite_playlist", new=rewrite), \\
             patch("app.main.db", side_effect=lambda: FakeDB([])):
            first = await main.proxy(11, main.enc(target), signature, exp=exp, pl=1)
            second = await main.proxy(11, main.enc(target), signature, exp=exp, pl=1)

        self.assertEqual(first.body, second.body)
        self.assertEqual(upstream.await_count, 1)
        self.assertEqual(rewrite.call_count, 2)
        main._PROXY_PLAYLIST_CACHE.clear()

    async def test_playlist_proxy_preserves_upstream_http_status(self):
        source = {
            "id": 10,
            "enabled": True,
            "allowed_hosts": ["origin.example"],
            "user_agent": "",
            "referer": "",
        }
        target = "https://origin.example/master.m3u8"
        key = "test-proxy-signing-key"
        exp = int(main.time.time()) + main.PROXY_URL_TTL_SECONDS
        signature = main.hmac.new(
            key.encode(), f"10|{target}|{exp}".encode(), main.hashlib.sha256,
        ).hexdigest()
        request = httpx.Request("GET", target)
        response = httpx.Response(416, headers={"content-range": "bytes */50"}, request=request)
        error = httpx.HTTPStatusError("range not satisfiable", request=request, response=response)

        with patch("app.main.get_source", return_value=source), patch(
            "app.main.proxy_signing_key", return_value=key
        ), patch("app.main.validate_url", return_value=target), patch(
            "app.main.upstream_bytes", side_effect=error
        ):
            with self.assertRaises(HTTPException) as caught:
                await main.proxy(10, main.enc(target), signature, exp=exp, pl=1)

        self.assertEqual(caught.exception.status_code, 416)
        self.assertEqual(caught.exception.headers.get("Content-Range"), "bytes */50")

    async def test_proxy_persists_hosts_discovered_while_rewriting_playlist(self):
        writes = []
        source = {
            "id": 9,
            "enabled": True,
            "allowed_hosts": ["origin.example"],
            "user_agent": "",
            "referer": "",
        }
        target = "https://origin.example/master.m3u8"
        key = "test-proxy-signing-key"
        exp = int(main.time.time()) + main.PROXY_URL_TTL_SECONDS
        signature = main.hmac.new(
            key.encode(), f"9|{target}|{exp}".encode(), main.hashlib.sha256,
        ).hexdigest()

        def rewrite(text, sid, base, hosts):
            hosts.add("cdn.example")
            return "#EXTM3U\\n"

        with patch("app.main.get_source", return_value=source), patch(
            "app.main.proxy_signing_key", return_value=key
        ), patch("app.main.validate_url", return_value=target), patch(
            "app.main.upstream_bytes",
            return_value=(b"#EXTM3U", {}, target, 200),
        ), patch("app.main.rewrite_playlist", side_effect=rewrite), patch(
            "app.main.db", side_effect=lambda: FakeDB(writes)
        ):
            response = await main.proxy(9, main.enc(target), signature, exp=exp, pl=1)

        self.assertEqual(response.media_type, "application/vnd.apple.mpegurl")
        self.assertEqual(len(writes), 1)
        self.assertEqual(writes[0][1][0], '["cdn.example", "origin.example"]')
        self.assertEqual(writes[0][1][1], 9)


if __name__ == "__main__":
    unittest.main()
