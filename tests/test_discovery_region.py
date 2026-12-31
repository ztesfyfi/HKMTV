import unittest
from unittest.mock import patch

from app import collector, discovery


class DiscoveryRegionTests(unittest.TestCase):
    def test_discovery_uses_custom_region_keyword_rules(self):
        rules = [("customfeed", "香港")]
        with patch("app.discovery._load_region_rules", return_value=rules):
            self.assertEqual(discovery._region("https://example.com/customfeed/list"), "香港")

    def test_discovery_and_collector_share_builtin_region_heuristics(self):
        samples = [
            "Hong Kong TV",
            "Macau live",
            "Taiwan news",
            "CCTV-1",
        ]
        for sample in samples:
            with self.subTest(sample=sample):
                self.assertEqual(
                    discovery._region(sample),
                    collector._region("", sample, [] ) or "全部",
                )


if __name__ == "__main__":
    unittest.main()
