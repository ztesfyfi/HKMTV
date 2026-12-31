import unittest
from unittest.mock import patch

from app import main


class ProxyHostLimitTests(unittest.TestCase):
    def test_dynamic_host_is_rejected_after_limit(self):
        hosts = {"origin.example"}
        with patch("app.main.MAX_ALLOWED_HOSTS_PER_SOURCE", 1), patch(
            "app.main.public_ip_check"
        ) as check:
            with self.assertRaisesRegex(ValueError, "动态域名数量已达上限"):
                main.allow_public_url("https://cdn.example/segment.ts", hosts)
        check.assert_not_called()
        self.assertEqual(hosts, {"origin.example"})

    def test_dynamic_host_is_added_when_capacity_remains(self):
        hosts = {"origin.example"}
        with patch("app.main.MAX_ALLOWED_HOSTS_PER_SOURCE", 2), patch(
            "app.main.public_ip_check"
        ):
            result = main.allow_public_url("https://cdn.example/segment.ts", hosts)
        self.assertEqual(result, "https://cdn.example/segment.ts")
        self.assertEqual(hosts, {"origin.example", "cdn.example"})

    def test_manual_host_allowlist_cannot_exceed_limit(self):
        with patch("app.main.MAX_ALLOWED_HOSTS_PER_SOURCE", 2):
            with self.assertRaisesRegex(ValueError, "域名数量不能超过2"):
                main.host_set(
                    "https://origin.example/live",
                    "cdn-a.example cdn-b.example",
                )


if __name__ == "__main__":
    unittest.main()
