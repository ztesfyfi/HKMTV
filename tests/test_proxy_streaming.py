import unittest
from unittest.mock import patch

from app import main


class FakeResponse:
    status_code = 200
    headers = {
        "content-type": "video/mp2t",
        "accept-ranges": "bytes",
        "content-range": "bytes 0-12/1000",
    }

    async def aiter_bytes(self):
        yield b"media-segment"

    async def aclose(self):
        self.closed = True


class FakeClient:
    instance = None
    last_request = None

    def __init__(self, *args, **kwargs):
        self.closed = False
        self.response = FakeResponse()
        FakeClient.instance = self

    def build_request(self, method, url, headers=None):
        FakeClient.last_request = (method, url, headers)
        return FakeClient.last_request

    async def send(self, request, stream=False):
        return self.response

    async def aclose(self):
        self.closed = True



class FakeErrorResponse(FakeResponse):
    status_code = 416
    headers = {
        "content-type": "text/plain",
        "accept-ranges": "bytes",
        "content-range": "bytes */1000",
    }


class FakeErrorClient(FakeClient):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.response = FakeErrorResponse()


class RedirectResponse:
    def __init__(self, status_code, url, headers=None, content=b"#EXTM3U"):
        self.status_code = status_code
        self.url = url
        self.headers = headers or {}
        self.content = content

    async def aiter_bytes(self):
        yield self.content

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError("HTTP error")


class ResponseContext:
    def __init__(self, response):
        self.response = response

    async def __aenter__(self):
        return self.response

    async def __aexit__(self, *args):
        self.response.closed = True


class RedirectClient:
    def __init__(self, *args, **kwargs):
        self.calls = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return None

    def stream(self, method, url, headers=None):
        self.calls.append(url)
        if len(self.calls) == 1:
            response = RedirectResponse(302, url, {"location": "https://cdn.example/master.m3u8"})
        else:
            response = RedirectResponse(200, url, content=b"#EXTM3U\\n#EXTINF:-1,Test\\nsegment.ts")
        return ResponseContext(response)


class ProxyStreamingTests(unittest.IsolatedAsyncioTestCase):

    def test_stream_headers_use_tvbox_style_default_user_agent(self):
        with patch("app.main.DEFAULT_STREAM_USER_AGENT", "okhttp/3.12.13"):
            headers = main.headers_for({"user_agent": "", "referer": ""})
        self.assertEqual(headers["User-Agent"], "okhttp/3.12.13")

    def test_source_specific_user_agent_overrides_default(self):
        with patch("app.main.DEFAULT_STREAM_USER_AGENT", "okhttp/3.12.13"):
            headers = main.headers_for({
                "user_agent": "CustomPlayer/9.0",
                "referer": "https://portal.example/",
            })
        self.assertEqual(headers["User-Agent"], "CustomPlayer/9.0")
        self.assertEqual(headers["Referer"], "https://portal.example/")

    async def test_playlist_fetch_allows_public_cdn_redirect(self):
        hosts = {"origin.example"}
        with patch("app.main.httpx.AsyncClient", RedirectClient), patch(
            "app.main.public_ip_check"
        ):
            body, _, final_url, status = await main.upstream_bytes(
                "https://origin.example/master.m3u8", hosts, {}
            )

        self.assertEqual(status, 200)
        self.assertEqual(final_url, "https://cdn.example/master.m3u8")
        self.assertIn("cdn.example", hosts)
        self.assertTrue(body.startswith(b"#EXTM3U"))


    async def test_playlist_size_limit_is_enforced_during_streaming(self):
        class OversizedResponse:
            status_code = 200
            url = "https://origin.example/list.m3u8"
            headers = {}
            closed = False

            async def aiter_bytes(self):
                yield b"1234"
                yield b"5678"

            def raise_for_status(self):
                return None

        response = OversizedResponse()

        class OversizedClient:
            def __init__(self, *args, **kwargs):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return None

            def stream(self, method, url, headers=None):
                return ResponseContext(response)

        with patch("app.main.httpx.AsyncClient", OversizedClient), patch(
            "app.main.allow_public_url", return_value="https://origin.example/list.m3u8"
        ), patch("app.main.MAX_BYTES", 5):
            with self.assertRaisesRegex(ValueError, "超过大小限制"):
                await main.upstream_bytes("https://origin.example/list.m3u8", {"origin.example"}, {}, limit=5)

        self.assertTrue(response.closed)

    async def test_non_playlist_proxy_returns_streaming_response(self):
        with patch("app.main.httpx.AsyncClient", FakeClient), patch(
            "app.main.allow_public_url", return_value="https://media.example/video.ts"
        ):
            response = await main.stream_response(
                "https://media.example/video.ts",
                {"media.example"},
                {},
            )
            chunks = [chunk async for chunk in response.body_iterator]

        self.assertEqual(b"".join(chunks), b"media-segment")
        self.assertEqual(response.media_type, "video/mp2t")
        self.assertTrue(FakeClient.instance.response.closed)
        self.assertTrue(FakeClient.instance.closed)

    async def test_proxy_slot_is_released_after_stream_body_finishes(self):
        released = []
        with patch("app.main.httpx.AsyncClient", FakeClient), patch(
            "app.main.allow_public_url", return_value="https://media.example/video.ts"
        ):
            response = await main.stream_response(
                "https://media.example/video.ts",
                {"media.example"},
                {},
                on_close=lambda: released.append(True),
            )
            self.assertEqual(released, [])
            chunks = [chunk async for chunk in response.body_iterator]

        self.assertEqual(b"".join(chunks), b"media-segment")
        self.assertEqual(released, [True])

    async def test_range_header_and_content_range_are_forwarded(self):
        with patch("app.main.httpx.AsyncClient", FakeClient), patch(
            "app.main.allow_public_url", return_value="https://media.example/video.ts"
        ):
            response = await main.stream_response(
                "https://media.example/video.ts",
                {"media.example"},
                {"User-Agent": "HKMTV-Test"},
                "bytes=100-199",
            )
            chunks = [chunk async for chunk in response.body_iterator]

        self.assertEqual(FakeClient.last_request[2]["Range"], "bytes=100-199")
        self.assertEqual(FakeClient.last_request[2]["User-Agent"], "HKMTV-Test")
        self.assertEqual(response.headers.get("content-range"), "bytes 0-12/1000")
        self.assertEqual(b"".join(chunks), b"media-segment")

    async def test_upstream_http_status_and_range_headers_are_preserved(self):
        from fastapi import HTTPException

        with patch("app.main.httpx.AsyncClient", FakeErrorClient), patch(
            "app.main.allow_public_url", return_value="https://media.example/video.ts"
        ):
            with self.assertRaises(HTTPException) as caught:
                await main.stream_response(
                    "https://media.example/video.ts",
                    {"media.example"},
                    {},
                    "bytes=2000-3000",
                )

        self.assertEqual(caught.exception.status_code, 416)
        self.assertEqual(caught.exception.headers.get("Content-Range"), "bytes */1000")
        self.assertTrue(FakeClient.instance.response.closed)
        self.assertTrue(FakeClient.instance.closed)

    def test_nested_playlist_proxy_url_preserves_query_and_playlist_flag(self):
        from urllib.parse import unquote
        import base64

        nested = "https://cdn.example/variant.m3u8?token=a%2Fb&quality=hd"
        with patch("app.main.proxy_signing_key", return_value="test-proxy-key"):
            proxied = main.proxy_url(7, nested)
        encoded = proxied.split("u=", 1)[1].split("&sig=", 1)[0]
        decoded = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)).decode()
        self.assertEqual(decoded, nested)
        self.assertIn("&pl=1", proxied)

    def test_playlist_rewrites_relative_segment_and_uri_attribute_on_cdn_host(self):
        playlist = """#EXT-X-MAP:URI="https://cdn.example/init.mp4"
#EXTINF:6,
https://cdn.example/segment001.ts"""
        with patch("app.main.public_ip_check"), patch(
            "app.main.proxy_signing_key", return_value="test-proxy-key"
        ):
            rewritten = main.rewrite_playlist(
                playlist, 7, "https://origin.example/path/master.m3u8",
                {"origin.example"},
            )
        self.assertEqual(rewritten.count("/proxy/7?u="), 2)
        self.assertIn("URI=", rewritten)
        self.assertNotIn("segment001.ts", rewritten)


if __name__ == "__main__":
    unittest.main()
