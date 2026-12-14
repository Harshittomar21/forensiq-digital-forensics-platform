"""Run inside the validation Compose network against real PostgreSQL and S3."""
import argparse
import base64
import hashlib
import http.cookiejar
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile

import boto3
import psycopg

sys.path.insert(0, "/app")
from forensiq_backup import restore_backup


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--persistence-only", action="store_true")
    args = parser.parse_args()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    passed = []

    def request(path, body=None, expected=200):
        encoded = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request("http://forensiq:8088" + path, data=encoded, headers={"Content-Type": "application/json"})
        try:
            response = opener.open(req, timeout=30)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            payload = response.read()
            assert response.status == expected, (path, response.status, payload[:300])
            return json.loads(payload) if "application/json" in response.headers.get("Content-Type", "") else payload

    def check(name):
        passed.append(name)
        print("PASS " + name, flush=True)

    request("/api/dashboard", expected=401)
    request("/api/auth/login", {"username": os.environ["VALIDATION_ADMIN_USERNAME"], "password": os.environ["VALIDATION_ADMIN_PASSWORD"]})
    health = request("/api/health/detailed")
    assert health["checks"]["database_backend"] == "postgresql"
    assert health["checks"]["storage_backend"] == "s3"
    check("authenticated PostgreSQL/S3 container configuration")
    run_id = os.environ["VALIDATION_RUN_ID"]
    title = "Integration verification " + run_id
    s3 = boto3.client("s3", endpoint_url="http://object-store:9000", aws_access_key_id="validation-store", aws_secret_access_key=os.environ["VALIDATION_S3_PASSWORD"], region_name="us-east-1")
    if args.persistence_only:
        dashboard = request("/api/dashboard")
        assert dashboard["case"]["title"] == title
        item = dashboard["evidence"][0]
        payload = request(f"/api/evidence/{item['id']}/download")
        assert hashlib.sha256(payload).hexdigest() == item["hash_full"]
        check("case metadata and S3 evidence survive app container restart")
        print(json.dumps({"passed": passed}))
        return
    for attempt in range(60):
        try:
            s3.list_buckets()
            break
        except Exception:
            if attempt == 59:
                raise
            time.sleep(1)
    s3.create_bucket(Bucket="validation-evidence")
    request("/api/cases", {"title": title, "priority": "High"}, expected=201)
    payload = b"Integration evidence: token at 198.51.100.42 and https://example.test/review"
    dashboard = request("/api/evidence/acquire", {"name": "validation.log", "kind": "Log export", "mime_type": "text/plain", "file_content": base64.b64encode(payload).decode()}, expected=201)
    item = dashboard["evidence"][0]
    reference = item["id"]
    digest = hashlib.sha256(payload).hexdigest()
    assert item["storage_backend"] == "s3" and item["hash_full"] == digest
    stored = s3.get_object(Bucket="validation-evidence", Key=item["storage"])
    assert stored["Body"].read() == payload
    stored["Body"].close()
    assert stored["Metadata"]["sha256"] == digest
    check("evidence upload reaches S3 with byte-for-byte data and SHA-256 metadata")
    assert request(f"/api/evidence/{reference}/download") == payload
    assert "198.51.100.42" in json.dumps(request(f"/api/evidence/{reference}/preview"))
    result = request("/api/analysis/artifact", {"evidence_id": reference})
    assert "198.51.100.42" in result["ips"]
    request(f"/api/evidence/{reference}/verify", {})
    check("S3 preview, download, artifact analysis, and integrity verification")
    s3.put_object(Bucket="validation-evidence", Key=item["storage"], Body=b"tampered")
    request(f"/api/evidence/{reference}/verify", {}, expected=409)
    s3.put_object(Bucket="validation-evidence", Key=item["storage"], Body=payload, Metadata={"sha256": digest})
    request(f"/api/evidence/{reference}/verify", {})
    check("modified S3 evidence is detected and recovered against the original fingerprint")
    with psycopg.connect(os.environ["VALIDATION_DATABASE_URL"]) as database:
        snapshot = database.execute("SELECT state_json FROM state_snapshots ORDER BY id DESC LIMIT 1").fetchone()
        state = json.loads(snapshot[0])
        assert state["active_case_id"] == dashboard["case"]["id"]
        assert state["case_data"][state["active_case_id"]]["evidence"][0]["hash_full"] == digest
        assert database.execute("SELECT COUNT(*) FROM users WHERE active=1").fetchone()[0] >= 3
    check("PostgreSQL stores and reloads case snapshots and enabled accounts")
    for format_name in ("markdown", "html", "pdf", "docx"):
        report = request("/api/report?format=" + format_name)
        assert report
        if format_name == "pdf":
            assert report.startswith(b"%PDF")
        if format_name == "docx":
            with zipfile.ZipFile(io.BytesIO(report)) as document:
                assert "word/document.xml" in document.namelist()
    check("Markdown, HTML, PDF, and DOCX exports inside the built image")
    package = request("/api/export/package")
    with zipfile.ZipFile(io.BytesIO(package)) as archive:
        assert archive.testzip() is None
        assert any(archive.read(name) == payload for name in archive.namelist() if name.startswith("evidence/"))
    backup = request("/api/admin/backup")
    with tempfile.TemporaryDirectory(prefix="forensiq-cloud-restore-") as temporary:
        archive = Path(temporary) / "backup.zip"
        archive.write_bytes(backup)
        target = Path(temporary) / "restored"
        result = restore_backup(archive, target)
        assert result["verified_files"] == 1
        restored = json.loads((target / "state.json").read_text())
        evidence = restored["case_data"][dashboard["case"]["id"]]["evidence"][0]
        assert (target / evidence["storage"]).read_bytes() == payload
    check("S3 case package and PostgreSQL/S3 logical backup restore to verified local files")
    audit = request("/api/audit")
    assert audit["verified"] == audit["total"] and audit["total"] > 0
    request("/api/auth/logout", {})
    request("/api/dashboard", expected=401)
    check("audit signatures and session revocation")
    print(json.dumps({"passed": passed}))


if __name__ == "__main__":
    main()
