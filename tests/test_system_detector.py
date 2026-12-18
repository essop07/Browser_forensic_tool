import unittest
from discovery.system_detector import collect_system_profile, get_os_info, get_runtime_context


class TestSystemDetector(unittest.TestCase):
    def test_os_info_fields(self):
        info = get_os_info()
        for key in ("os_name", "os_edition", "architecture_bits", "windows_build"):
            self.assertIn(key, info)

    def test_runtime_context_utc(self):
        ctx = get_runtime_context()
        self.assertIn("collection_start_utc", ctx)
        self.assertIn("current_user", ctx)

    def test_collect_system_profile_structure(self):
        profile = collect_system_profile()
        self.assertIn("os_info", profile)
        self.assertIn("machine_info", profile)
        self.assertIn("runtime_context", profile)


if __name__ == "__main__":
    unittest.main()
