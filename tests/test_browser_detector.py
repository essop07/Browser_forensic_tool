import unittest
from discovery.browser_detector import detect_installed_browsers, get_browser_version


class TestBrowserDetector(unittest.TestCase):
    def test_detect_returns_list(self):
        result = detect_installed_browsers()
        self.assertIsInstance(result, list)

    def test_missing_executable_version_unknown(self):
        self.assertEqual(get_browser_version("C:/nonexistent/path/browser.exe"), "Unknown")


if __name__ == "__main__":
    unittest.main()
