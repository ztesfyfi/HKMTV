import unittest
from unittest.mock import patch

from app import main


class FakeResponse:
    status_code = 200
    headers = {
        "content-type": "video/mp2t",
        "accept-ranges": "bytes",
    }

    async def aiter_bytes(self):
        yield b"media-segment"

    async def aclose(self):
        self.closed = True


class FakeClient:
    instance = None

    def __init__(self, *args, **kwargs):
        self.closed = False
        self.response = FakeResponse()
        FakeClient.instance = self

    def build_request(self, method, url, headers=None):
        return (method, url, headers)

    async def send(self, request, stream=False):
        return self.response

    async def aclose(self):
        self.closed = True


class ProxyStreamingTests(unittest.IsolatedAsyncioTestCase):
    async def test_non_playlist_proxy_returns_streaming_response(self):
        with patch("app.main.httpx.AsyncClient", FakeClient), patch(
            "app.main.validate_url", return_value="https://media.example/video.ts"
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


if __name__ == "__main__":
    unittest.main()
