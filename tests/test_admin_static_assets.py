import unittest
from pathlib import Path

from app import main


class AdminStaticAssetsTests(unittest.TestCase):
    def test_admin_shell_references_external_assets(self):
        self.assertIn('/static/admin.css', main.HTML)
        self.assertIn('/static/admin.js', main.HTML)
        self.assertNotIn('<style>', main.HTML)
        self.assertNotIn('<script>', main.HTML)

    def test_static_assets_are_packaged(self):
        static_dir = Path(main.STATIC_DIR)
        self.assertTrue((static_dir / "index.html").is_file())
        self.assertTrue((static_dir / "admin.css").is_file())
        self.assertTrue((static_dir / "admin.js").is_file())

    def test_static_mount_is_registered(self):
        routes = {getattr(route, "path", "") for route in main.app.routes}
        self.assertIn("/static", routes)


if __name__ == "__main__":
    unittest.main()
