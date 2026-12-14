"""Exercise the real HTTP API with isolated accounts, evidence, and state."""
import base64
from copy import deepcopy
import hashlib
import http.client
import io
import json
from pathlib import Path
import tempfile
from threading import Thread
import unittest
from unittest.mock import patch
import zipfile

import forensics_app as app
from forensiq_backup import restore_backup


class WorkspaceFlowTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="forensiq-workflow-")
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name).resolve()
        self.root = root
        self.overrides = patch.multiple(app, DATA_ROOT=root, VAULT_ROOT=root / "vault", STATE_FILE=root / "state.json",
            DB_FILE=root / "forensiq.db", AUDIT_KEY_FILE=root / "audit.key", PDF_OUTPUT_ROOT=root / "reports",
            DATABASE_READY=False, DATABASE_URL="", ALLOW_DEMO_ACCESS=True, SEED_DEMO_USERS=True,
            ADMIN_USERNAME="", ADMIN_PASSWORD="", S3_BUCKET="", STATE=deepcopy(app.STATE), SESSIONS={})
        self.overrides.start()
        self.addCleanup(self.overrides.stop)
        for record in app.STATE.get("case_data", {}).values():
            for item in record.get("evidence", []):
                item["file_available"] = False
        self.server = app.ThreadingHTTPServer(("127.0.0.1", 0), app.ForensicsHandler)
        self.thread = Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.cookie = ""

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.overrides.stop()
        self.temporary.cleanup()

    def request(self, method, path, body=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=10)
        headers = {"Content-Type": "application/json"}
        if self.cookie:
            headers["Cookie"] = self.cookie
        connection.request(method, path, json.dumps(body) if body is not None else None, headers)
        response = connection.getresponse()
        cookie = response.getheader("Set-Cookie")
        if cookie is not None:
            self.cookie = cookie.split(";", 1)[0]
        payload = response.read()
        status = response.status
        content_type = response.getheader("Content-Type", "")
        connection.close()
        return status, json.loads(payload) if "application/json" in content_type else payload

    def login(self, username="analyst", password="forensiq-demo"):
        status, result = self.request("POST", "/api/auth/login", {"username": username, "password": password})
        self.assertEqual(status, 200, result)

    def test_admin_case_deletion_is_confirmed_recoverable_and_hold_aware(self):
        payload = {"case_id": "missing", "confirmation": "missing", "acknowledged": True}
        self.assertEqual(self.request("POST", "/api/cases/delete", payload)[0], 401)
        self.login()
        self.assertEqual(self.request("POST", "/api/cases/delete", payload)[0], 403)
        self.login("admin", "admin-demo")
        self.assertEqual(self.request("POST", "/api/cases/delete", payload)[0], 404)
        _, data = self.request("POST", "/api/cases", {"title": "Disposable deletion test"})
        case_id = data["case"]["id"]
        payload = {"case_id": case_id, "confirmation": "wrong", "acknowledged": True}
        self.assertEqual(self.request("POST", "/api/cases/delete", payload)[0], 400)
        payload["confirmation"] = case_id
        payload["acknowledged"] = False
        self.assertEqual(self.request("POST", "/api/cases/delete", payload)[0], 400)
        payload["acknowledged"] = True
        app.case_record(case_id)["evidence"].append({"legal_hold": True})
        self.assertEqual(self.request("POST", "/api/cases/delete", payload)[0], 409)
        app.case_record(case_id)["evidence"].clear()
        status, result = self.request("POST", "/api/cases/delete", payload)
        self.assertEqual(status, 200)
        self.assertNotEqual(result["case"]["id"], case_id)
        self.assertFalse(any(c["id"] == case_id for c in app.STATE["cases"]))
        self.assertNotIn(case_id, app.STATE["case_data"])
        archived = app.STATE["deleted_cases"][case_id]
        self.assertEqual(archived["deleted_by"], "admin")
        self.assertEqual(archived["record"]["audit"][0]["action"], "Case deleted")
        saved = json.loads(app.STATE_FILE.read_text())
        self.assertIn(case_id, saved["deleted_cases"])
        _, new = self.request("POST", "/api/cases", {"title": "No identifier reuse"})
        self.assertNotEqual(new["case"]["id"], case_id)
        active = app.STATE["active_case_id"]
        app.STATE["cases"] = [c for c in app.STATE["cases"] if c["id"] == active]
        payload.update(case_id=active, confirmation=active)
        self.assertEqual(self.request("POST", "/api/cases/delete", payload)[0], 409)

    def test_login_evidence_analysis_reports_backup_restore_and_logout(self):
        self.assertEqual(self.request("GET", "/api/dashboard")[0], 401)
        self.assertEqual(self.request("POST", "/api/auth/login", ["invalid"])[0], 400)
        self.assertEqual(self.request("POST", "/api/cases", {"title": "Unauthorized"})[0], 401)
        self.login()
        status, data = self.request("POST", "/api/cases", {"title": "Workflow verification", "priority": "High"})
        self.assertEqual(status, 201)
        self.assertTrue(data["auth"]["authenticated"])
        case_id = data["case"]["id"]
        raw = b"Suspicious token transfer from 198.51.100.42 to https://example.test/upload"
        status, data = self.request("POST", "/api/evidence/acquire", {"name": "activity.log", "kind": "Log export", "file_content": base64.b64encode(raw).decode(), "mime_type": "text/plain"})
        self.assertEqual(status, 201)
        artifact = data["evidence"][0]
        evidence_id = artifact["id"]
        self.assertEqual(artifact["hash_full"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(self.request("GET", f"/api/evidence/{evidence_id}/download"), (200, raw))
        status, preview = self.request("GET", f"/api/evidence/{evidence_id}/preview")
        self.assertEqual(status, 200)
        self.assertIn("198.51.100.42", json.dumps(preview))
        self.assertEqual(self.request("POST", f"/api/evidence/{evidence_id}/verify", {})[0], 200)
        self.assertEqual(self.request("POST", "/api/analysis/artifact", {"evidence_id": evidence_id})[0], 200)
        status, data = self.request("GET", "/api/dashboard")
        key = data["timeline"][0]["event_key"]
        self.assertEqual(self.request("POST", "/api/timeline/bookmark", {"event_key": key})[0], 200)
        self.assertEqual(self.request("POST", "/api/findings", {"title": "Review indicator", "description": "Validate source", "severity": "High"})[0], 201)
        self.assertEqual(self.request("POST", f"/api/evidence/{evidence_id}/transfer", {"receiver": "Reviewer", "location": "Review vault"})[0], 200)
        status, data = self.request("POST", "/api/tasks", {"title": "Validate source"})
        self.assertEqual(status, 201)
        task_id = data["tasks"][0]["id"]
        self.assertEqual(self.request("POST", f"/api/tasks/{task_id}/complete", {})[0], 200)
        self.assertEqual(self.request("POST", "/api/notes", {"content": "Source reviewed"})[0], 201)
        self.assertEqual(self.request("POST", "/api/cases/status", {"status": "Review"})[0], 200)
        self.assertEqual(self.request("POST", "/api/import", {"source": "Test connector", "raw": json.dumps({"timestamp": "2026-12-06T10:00:00Z", "eventType": "login", "user": "user@example.test", "ip": "198.51.100.42"})})[0], 201)
        self.assertEqual(self.request("POST", "/api/notifications/read", {})[0], 200)
        status, audit = self.request("GET", "/api/audit")
        self.assertEqual(status, 200)
        self.assertEqual(audit["verified"], audit["total"])
        status, package = self.request("GET", "/api/export/package")
        self.assertEqual(status, 200)
        with zipfile.ZipFile(io.BytesIO(package)) as bundle:
            self.assertIsNone(bundle.testzip())
        self.assertEqual(self.request("GET", "/api/admin/backup")[0], 403)
        for format_name in ("html", "markdown", "docx"):
            status, report = self.request("GET", f"/api/report?format={format_name}")
            self.assertEqual(status, 200, format_name)
            self.assertTrue(report)
        if app.SimpleDocTemplate is not None:
            status, pdf = self.request("GET", "/api/report?format=pdf")
            self.assertEqual(status, 200)
            self.assertTrue(pdf.startswith(b"%PDF"))
        self.login("reviewer", "review-demo")
        status, data = self.request("GET", "/api/dashboard")
        finding_id = data["findings"][0]["id"]
        self.assertEqual(self.request("POST", f"/api/findings/{finding_id}/review", {"decision": "approve"})[0], 200)
        self.login("admin", "admin-demo")
        status, backup = self.request("GET", "/api/admin/backup")
        self.assertEqual(status, 200)
        archive = self.root / "backup.zip"
        archive.write_bytes(backup)
        restored = self.root / "restored"
        result = restore_backup(archive, restored)
        self.assertGreaterEqual(result["verified_files"], 1)
        restored_state = json.loads((restored / "state.json").read_text())
        restored_item = restored_state["case_data"][case_id]["evidence"][0]
        self.assertEqual((restored / restored_item["storage"]).read_bytes(), raw)
        tampered = self.root / "tampered.zip"
        with zipfile.ZipFile(io.BytesIO(backup)) as source, zipfile.ZipFile(tampered, "w") as target:
            for member in source.namelist():
                target.writestr(member, b"changed evidence" if member == restored_item["storage"] else source.read(member))
        with self.assertRaisesRegex(ValueError, "fingerprint"):
            restore_backup(tampered, self.root / "tampered-restore")
        with self.assertRaises(ValueError):
            restore_backup(archive, restored)
        original_file = self.root / artifact["storage"]
        original_file.write_bytes(b"altered evidence")
        self.assertEqual(self.request("POST", f"/api/evidence/{evidence_id}/verify", {})[0], 409)
        self.assertEqual(self.request("POST", f"/api/evidence/{evidence_id}/verify", {})[0], 409)
        original_file.write_bytes(raw)
        self.assertEqual(self.request("POST", f"/api/evidence/{evidence_id}/verify", {})[0], 200)
        status, verified = self.request("GET", "/api/dashboard")
        self.assertEqual(verified["evidence"][0]["hash_full"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(self.request("POST", "/api/auth/logout", {})[0], 200)
        self.assertEqual(self.request("GET", "/api/dashboard")[0], 401)

    def test_restore_rejects_tampered_evidence_and_path_traversal(self):
        for member in ("../outside", "/absolute"):
            archive = self.root / "unsafe.zip"
            with zipfile.ZipFile(archive, "w") as bundle:
                bundle.writestr(member, "unsafe")
            with self.assertRaises(ValueError):
                restore_backup(archive, self.root / "unsafe-restore")


if __name__ == "__main__":
    unittest.main()
