import tempfile
import unittest
from pathlib import Path
from core.chromium_parser import parse_chromium_bookmarks
from analysis.search_extractor import extract_search_queries
from analysis.account_activity import identify_gmail_related_urls


class TestParsersAndAnalysis(unittest.TestCase):
    def test_chromium_bookmarks_synthetic(self):
        sample = """{
          "roots": {
            "bookmark_bar": {
              "type": "folder",
              "name": "Bookmarks bar",
              "children": [
                {"type": "url", "name": "Gmail", "url": "https://mail.google.com/mail/u/0/", "date_added": "13300000000000000"}
              ]
            }
          }
        }"""
        with tempfile.TemporaryDirectory() as tmp:
            bm_path = Path(tmp) / "Bookmarks"
            bm_path.write_text(sample, encoding="utf-8")
            records = parse_chromium_bookmarks(
                str(bm_path), "TEST-001", "Google Chrome", "1.0", "Default", tmp, "abc123"
            )
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0]["artefact_type"], "bookmarks")
            gmail = identify_gmail_related_urls(records)
            self.assertEqual(len(gmail), 1)

    def test_search_extractor(self):
        records = [
            {
                "browser": "Google Chrome",
                "profile_name": "Default",
                "artefact_type": "history",
                "source_file": "History",
                "source_sha256": "deadbeef",
                "record_timestamp_utc": "2026-10-01T12:00:00+00:00",
                "record_data": {"url": "https://www.google.com/search?q=browser+forensics"},
            }
        ]
        found = extract_search_queries(records)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["query"], "browser forensics")


if __name__ == "__main__":
    unittest.main()
