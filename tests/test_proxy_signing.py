import os
import tempfile
import time
import unittest
from unittest.mock import patch

from fastapi import HTTPException

from app import main


class ProxySigningTests(unittest.IsolatedAsyncioTestCase):
    async def test_expired_proxy_url_is_rejected(self):
        source = {"id": 4, "enabled": True, "allowed_hosts": ["origin.example"],
                  "user_agent": "", "referer": ""}
        exp = int(time.time()) - 1
        with patch("app.main.get_source", return_value=source):
            with self.assertRaises(HTTPException) as caught:
                await main.proxy(4, main.enc("https://origin.example/live"), "bad", exp=exp)
        self.assertEqual(caught.exception.status_code, 400)
        self.assertIn("过期", caught.exception.detail)

    async def test_signature_is_bound_to_expiration(self):
        source = {"id": 4, "enabled": True, "allowed_hosts": ["origin.example"],
                  "user_agent": "", "referer": ""}
        key = "independent-test-key"
        target = "https://origin.example/live"
        exp = int(time.time()) + main.PROXY_URL_TTL_SECONDS
        signature = main.hmac.new(
            key.encode(), f"4|{target}|{exp}".encode(), main.hashlib.sha256
        ).hexdigest()
        with patch("app.main.get_source", return_value=source), \
             patch("app.main.proxy_signing_key", return_value=key), \
             patch("app.main.validate_url", return_value=target), \
             patch("app.main.stream_response", side_effect=RuntimeError("stop after validation")):
            with self.assertRaises(RuntimeError):
                await main.proxy(4, main.enc(target), signature, exp=exp)
        bad_signature = main.hmac.new(
            key.encode(), f"4|{target}|{exp + 1}".encode(), main.hashlib.sha256
        ).hexdigest()
        with patch("app.main.get_source", return_value=source), \
             patch("app.main.proxy_signing_key", return_value=key):
            with self.assertRaises(HTTPException) as caught:
                await main.proxy(4, main.enc(target), bad_signature, exp=exp)
        self.assertEqual(caught.exception.status_code, 400)
        self.assertEqual(caught.exception.detail, "代理签名无效")

    def test_persistent_signing_key_is_independent_of_admin_token(self):
        tmp = tempfile.TemporaryDirectory()
        path = os.path.join(tmp.name, "hkmtv.db")
        main._PROXY_SIGNING_KEY_CACHE.pop(path, None)
        try:
            with patch.object(main, "DB_PATH", path), patch.dict(os.environ, {"PROXY_SIGNING_KEY": ""}):
                with patch.object(main, "ADMIN_TOKEN", "admin-token-one"):
                    first = main.proxy_signing_key()
                main._PROXY_SIGNING_KEY_CACHE.pop(path, None)
                with patch.object(main, "ADMIN_TOKEN", "admin-token-two"):
                    second = main.proxy_signing_key()
                self.assertEqual(first, second)
                self.assertGreaterEqual(len(first), 40)
        finally:
            main._PROXY_SIGNING_KEY_CACHE.pop(path, None)
            tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
