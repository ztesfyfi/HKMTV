import os
import tempfile
import unittest
from unittest.mock import patch

from app import main


class CollectorSchedulePersistenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "hkmtv.db")
        self.db_patch = patch.object(main, "DB_PATH", self.db_path)
        self.token_patch = patch.object(main, "ADMIN_TOKEN", "test-token")
        self.db_patch.start()
        self.token_patch.start()
        main.init_db()

    def tearDown(self):
        self.token_patch.stop()
        self.db_patch.stop()
        self.tmp.cleanup()

    def test_next_run_is_persisted_and_restored(self):
        expected = "2027-01-01T12:30:00+00:00"
        main.set_collector_next_run(expected)
        self.assertEqual(main.collector_next_run(), expected)

    def test_updating_interval_persists_new_next_run(self):
        result = main.update_collector_settings(
            {"interval_days": 7},
            authorization=None,
            x_admin_token="test-token",
        )
        self.assertEqual(result["interval_days"], 7)
        self.assertEqual(main.collector_next_run(), result["next_run"])
        self.assertEqual(main.collector_state["next_run"], result["next_run"])


if __name__ == "__main__":
    unittest.main()
