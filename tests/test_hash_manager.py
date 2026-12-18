import tempfile
import unittest
from pathlib import Path
from core.forensic_copy import compute_sha256
from analysis.hash_manager import generate_hash_summary


class TestHashManager(unittest.TestCase):
    def test_verify_manifest_integrity(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample_file = Path(tmp) / "evidence.bin"
            sample_file.write_bytes(b"synthetic-forensic-data")
            digest = compute_sha256(str(sample_file))

            manifest = [
                {
                    "destination_path": str(sample_file),
                    "acquired_sha256": digest,
                    "acquisition_status": "acquired",
                }
            ]
            summary = generate_hash_summary(manifest)
            self.assertTrue(summary["all_verified"])
            self.assertEqual(summary["verified_count"], 1)


if __name__ == "__main__":
    unittest.main()
