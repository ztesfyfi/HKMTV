import unittest

from app.collector import discovery_result_status


class DiscoveryOutcomeTests(unittest.TestCase):
    def test_fixed_only_mode_is_explicitly_skipped(self):
        result = discovery_result_status(
            {"discovered": 0, "new_sources": 0},
            skipped=True,
        )
        self.assertTrue(result["skipped"])
        self.assertEqual(result["status"], "skipped")
        self.assertIn("未执行", result["reason"])

    def test_successful_discovery_is_completed(self):
        result = discovery_result_status({"discovered": 4, "new_sources": 2, "errors": []})
        self.assertFalse(result["skipped"])
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["reason"], "")

    def test_errors_without_results_are_failed(self):
        result = discovery_result_status(
            {"discovered": 0, "new_sources": 0, "errors": ["网页搜索超时", "GitHub 限流"]}
        )
        self.assertEqual(result["status"], "failed")
        self.assertIn("网页搜索超时", result["reason"])
        self.assertIn("GitHub 限流", result["reason"])

    def test_results_with_errors_are_partial(self):
        result = discovery_result_status(
            {"discovered": 3, "new_sources": 1, "errors": ["GitHub 限流"]}
        )
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["discovered"], 3)


if __name__ == "__main__":
    unittest.main()
