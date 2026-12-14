import io
import os
import struct
import tempfile
import unittest
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest.mock import patch

import forensics_app


class ArtifactTriageTests(unittest.TestCase):
    def test_extracts_common_indicators_from_text(self):
        text = "Contact analyst@example.test at https://example.test/login from 198.51.100.42; token was exposed."
        indicators = forensics_app.extract_indicators(text)

        self.assertIn("198.51.100.42", indicators["ips"])
        self.assertIn("analyst@example.test", indicators["emails"])
        self.assertIn("https://example.test/login", indicators["urls"])
        self.assertIn("token", indicators["keywords"])

    def test_png_header_yields_dimensions_without_decoding_pixels(self):
        png_header = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\x0dIHDR" + struct.pack(">II", 640, 480)
        metadata = forensics_app.extract_artifact_metadata(png_header, "image.png", "image/png")

        self.assertEqual(metadata["format"], "PNG image")
        self.assertEqual(metadata["image"], {"width": 640, "height": 480})
        self.assertFalse(metadata["suspicious"])

    def test_zip_manifest_is_listed_but_not_extracted(self):
        payload = io.BytesIO()
        with zipfile.ZipFile(payload, "w") as archive:
            archive.writestr("../outside.txt", "not extracted by triage")
            archive.writestr("readme.txt", "case notes")

        metadata = forensics_app.extract_artifact_metadata(payload.getvalue(), "bundle.zip")

        self.assertEqual(metadata["format"], "ZIP-compatible archive")
        self.assertEqual(metadata["archive_count"], 2)
        self.assertIn("../outside.txt", [entry["name"] for entry in metadata["archive_entries"]])

    def test_executable_signature_is_flagged_for_examiner_review(self):
        metadata = forensics_app.extract_artifact_metadata(b"MZ" + b"\x00" * 128, "sample.exe")

        self.assertEqual(metadata["format"], "Windows executable")
        self.assertTrue(metadata["suspicious"])
        self.assertIn("executable signature", metadata["suspicious_reasons"])

    def test_timeline_event_key_is_stable_for_same_record(self):
        event = {"time": "10:30", "title": "Evidence registered", "detail": "file.txt added", "source": "vault"}
        self.assertEqual(forensics_app.timeline_event_key(event), forensics_app.timeline_event_key(dict(event)))

    def test_docx_report_is_a_valid_openxml_package(self):
        data = {
            "case": {"id": "CASE-TEST", "title": "Test case", "status": "Open", "priority": "High", "lead": "Examiner", "summary": "Test scope"},
            "generated_at": "2026-12-06T12:00:00Z",
            "scan_message": "Review the evidence.",
            "evidence": [{"id": "EV-1", "name": "sample.txt", "kind": "Text", "hash_full": "abc123", "status": "Verified"}],
            "timeline": [], "findings": [], "custody": [], "notes": [],
        }
        with patch.object(forensics_app, "Document", None):
            encoded = forensics_app.build_docx_report(data)

        with zipfile.ZipFile(io.BytesIO(encoded)) as archive:
            self.assertIsNone(archive.testzip())
            document = ET.fromstring(archive.read("word/document.xml"))
        text = " ".join(node.text or "" for node in document.iter() if node.tag.rsplit("}", 1)[-1] == "t")
        self.assertIn("ForensiQ Investigation Brief", text)
        self.assertIn("SHA-256", text)
        self.assertIn("sample.txt", text)

    def test_login_required_mode_seeds_only_the_configured_admin(self):
        password = "Smoke-Test-Only-Password-2026"
        with tempfile.TemporaryDirectory(prefix="forensiq-auth-test-") as directory:
            with patch.multiple(
                forensics_app,
                DATA_ROOT=Path(directory),
                DB_FILE=Path(directory) / "forensiq.db",
                DATABASE_READY=False,
                ALLOW_DEMO_ACCESS=False,
                SEED_DEMO_USERS=False,
                ADMIN_USERNAME="smoke-admin",
                ADMIN_PASSWORD=password,
            ), patch.dict(os.environ, {"FORENSIQ_AUDIT_KEY": "a" * 64}):
                user = forensics_app.authenticate_user("smoke-admin", password)
                directory_users = forensics_app.ForensicsHandler.user_directory()
                demo_user = forensics_app.authenticate_user("analyst", "forensiq-demo")
                forensics_app.ALLOW_DEMO_ACCESS = True
                forensics_app.SEED_DEMO_USERS = True
                forensics_app.DATABASE_READY = False
                restored_demo_user = forensics_app.authenticate_user("analyst", "forensiq-demo")

        self.assertEqual(user["role"], "Administrator")
        self.assertEqual([item["username"] for item in directory_users], ["smoke-admin"])
        self.assertIsNone(demo_user)
        self.assertEqual(restored_demo_user["role"], "Lead examiner")


if __name__ == "__main__":
    unittest.main()
