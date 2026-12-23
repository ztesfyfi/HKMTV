import unittest
from unittest.mock import patch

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
        signature = main.hmac.new(
            main.ADMIN_TOKEN.encode(),
            ("9|" + target).encode(),
            main.hashlib.sha256,
        ).hexdigest()

        def rewrite(text, sid, base, hosts):
            hosts.add("cdn.example")
            return "#EXTM3U\\n"

        with patch("app.main.get_source", return_value=source), patch(
            "app.main.validate_url", return_value=target
        ), patch(
            "app.main.upstream_bytes",
            return_value=(b"#EXTM3U", {}, target, 200),
        ), patch("app.main.rewrite_playlist", side_effect=rewrite), patch(
            "app.main.db", side_effect=lambda: FakeDB(writes)
        ):
            response = await main.proxy(9, main.enc(target), signature, pl=1)

        self.assertEqual(response.media_type, "application/vnd.apple.mpegurl")
        self.assertEqual(len(writes), 1)
        self.assertEqual(writes[0][1][0], '["cdn.example", "origin.example"]')
        self.assertEqual(writes[0][1][1], 9)


if __name__ == "__main__":
    unittest.main()
