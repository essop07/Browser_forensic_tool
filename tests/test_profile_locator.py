import tempfile
import unittest
from pathlib import Path
from discovery.profile_locator import validate_profile_path


class TestProfileLocator(unittest.TestCase):
    def test_validate_existing_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            res = validate_profile_path(tmp)
            self.assertTrue(res["exists"])
            self.assertEqual(res["access_status"], "accessible")

    def test_validate_missing_dir(self):
        res = validate_profile_path(str(Path(tempfile.gettempdir()) / "definitely_missing_profile_xyz"))
        self.assertFalse(res["exists"])
        self.assertEqual(res["access_status"], "missing")


if __name__ == "__main__":
    unittest.main()
