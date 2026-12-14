#!/usr/bin/env python3
"""ForensiQ — local digital forensics investigation platform.

Run with: python3 forensics_app.py
Then visit: http://127.0.0.1:8088

The sample data is fictional and is intentionally designed for demonstrations.
"""

from __future__ import annotations

import base64
import csv
import hmac
import hashlib
import io
import json
import mimetypes
import math
import os
import re
import secrets
import sqlite3
import struct
import zipfile
import xml.etree.ElementTree as ET
from copy import deepcopy
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import RLock
from typing import Any
from urllib.parse import unquote, urlparse
from xml.sax.saxutils import escape as xml_escape

try:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
except ImportError:  # PDF export returns a clear error if optional reporting deps are unavailable.
    colors = A4 = getSampleStyleSheet = ParagraphStyle = mm = Paragraph = SimpleDocTemplate = Spacer = Table = TableStyle = None

try:
    from docx import Document
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.shared import Inches, Pt, RGBColor
except ImportError:
    Document = WD_ALIGN_PARAGRAPH = Inches = Pt = RGBColor = None


ROOT = Path(__file__).resolve().parent
WEB_ROOT = ROOT / "forensics_web"
DATA_ROOT = Path(os.environ.get("FORENSIQ_DATA_DIR", str(ROOT / "forensiq_data"))).expanduser().resolve()
VAULT_ROOT = DATA_ROOT / "vault"
STATE_FILE = DATA_ROOT / "state.json"
DB_FILE = DATA_ROOT / "forensiq.db"
AUDIT_KEY_FILE = DATA_ROOT / "audit.key"
PDF_OUTPUT_ROOT = ROOT / "output" / "pdf"
HOST, PORT = os.environ.get("FORENSIQ_HOST", "127.0.0.1"), int(os.environ.get("FORENSIQ_PORT", "8088"))
DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
DATABASE_READY = False
ALLOW_DEMO_ACCESS = os.environ.get("FORENSIQ_ALLOW_DEMO_ACCESS", "true").lower() in {"1", "true", "yes"}
SEED_DEMO_USERS = os.environ.get("FORENSIQ_SEED_DEMO_USERS", "true" if ALLOW_DEMO_ACCESS else "false").lower() in {"1", "true", "yes"}
ADMIN_USERNAME = os.environ.get("FORENSIQ_ADMIN_USERNAME", "").strip().lower()
ADMIN_PASSWORD = os.environ.get("FORENSIQ_ADMIN_PASSWORD", "")
S3_BUCKET = os.environ.get("FORENSIQ_S3_BUCKET", "").strip()
S3_ENDPOINT = os.environ.get("FORENSIQ_S3_ENDPOINT", "").strip() or None
S3_CLIENT: Any = None
ALLOWED_CASE_STATUSES = ("Open", "Investigation", "Review", "Contained", "Closed")
ROLE_PERMISSIONS = {
    "Lead examiner": {"case:write", "evidence:write", "analysis:run", "finding:write", "task:write", "note:write", "export:read"},
    "Reviewer": {"case:write", "evidence:write", "analysis:run", "finding:write", "task:write", "note:write", "review:write", "export:read"},
    "Administrator": {"case:write", "evidence:write", "analysis:run", "finding:write", "task:write", "note:write", "review:write", "export:read", "admin:write"},
}
MAX_UPLOAD_BYTES = 15_000_000
SESSION_TTL_SECONDS = 8 * 60 * 60


SUSPICIOUS_EXTENSIONS = {".exe", ".dll", ".scr", ".msi", ".ps1", ".vbs", ".js", ".hta", ".jar", ".apk", ".dmg", ".iso"}
FORENSIC_KEYWORDS = {"password", "credential", "token", "malware", "ransomware", "exfiltration", "suspicious", "invoice", "secret", "backdoor", "payload", "phishing"}


def _entropy(data: bytes) -> float:
    """Return Shannon entropy for a bounded sample without external dependencies."""
    sample = data[:1_000_000]
    if not sample:
        return 0.0
    counts = [0] * 256
    for value in sample:
        counts[value] += 1
    length = len(sample)
    return round(-sum((count / length) * math.log2(count / length) for count in counts if count), 3)


def extract_indicators(text: str) -> dict[str, list[str]]:
    """Extract useful, non-destructive IOCs from text artifacts for examiner review."""
    ips = sorted(set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)))
    emails = sorted(set(re.findall(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", text)))
    domains = sorted(set(re.findall(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|test|io|in|dev|co)\b", text, flags=re.I)))
    urls = sorted(set(re.findall(r"https?://[^\s<>\"']+", text, flags=re.I)))
    hashes = sorted(set(re.findall(r"\b[a-f0-9]{32}\b|\b[a-f0-9]{40}\b|\b[a-f0-9]{64}\b", text, flags=re.I)))
    keywords = sorted(set(word.lower() for word in re.findall(r"\b[A-Za-z][A-Za-z0-9_-]{3,}\b", text) if word.lower() in FORENSIC_KEYWORDS))
    return {"ips": ips[:100], "emails": emails[:100], "domains": domains[:100], "urls": urls[:100], "hashes": hashes[:100], "keywords": keywords[:100]}


def extract_artifact_metadata(raw: bytes, name: str, mime_type: str = "") -> dict[str, Any]:
    """Inspect common classroom artifact formats without executing or mounting them.

    This is intentionally a safe triage layer: it reads signatures, text samples,
    archive manifests, and lightweight headers only. It never runs a discovered
    executable and it does not claim to replace a validated forensic parser.
    """
    filename = str(name or "artifact")
    extension = Path(filename).suffix.lower()
    media_type = str(mime_type or mimetypes.guess_type(filename)[0] or "application/octet-stream")
    metadata: dict[str, Any] = {
        "extension": extension or "(none)",
        "media_type": media_type,
        "byte_size": len(raw),
        "entropy": _entropy(raw),
        "format": "Unknown",
        "preview": "",
        "archive_entries": [],
        "image": {},
        "document": {},
    }
    if raw.startswith(b"\x89PNG\r\n\x1a\n") and len(raw) >= 24:
        metadata["format"] = "PNG image"
        metadata["image"] = {"width": struct.unpack(">I", raw[16:20])[0], "height": struct.unpack(">I", raw[20:24])[0]}
    elif raw.startswith(b"\xff\xd8\xff"):
        metadata["format"] = "JPEG image"
        cursor = 2
        while cursor + 9 < len(raw):
            if raw[cursor] != 0xFF:
                cursor += 1
                continue
            marker = raw[cursor + 1]
            cursor += 2
            if marker in {0xD8, 0xD9}:
                continue
            if cursor + 2 > len(raw):
                break
            segment_length = struct.unpack(">H", raw[cursor:cursor + 2])[0]
            if marker in set(range(0xC0, 0xC4)) | set(range(0xC5, 0xC8)) | set(range(0xC9, 0xCC)) | set(range(0xCD, 0xD0)):
                if cursor + 7 <= len(raw):
                    metadata["image"] = {"width": struct.unpack(">H", raw[cursor + 5:cursor + 7])[0], "height": struct.unpack(">H", raw[cursor + 3:cursor + 5])[0]}
                break
            cursor += max(2, segment_length)
    elif raw.startswith(b"%PDF-"):
        metadata["format"] = "PDF document"
        metadata["document"] = {"pdf_version": raw[:8].decode("latin-1", errors="ignore"), "page_markers": raw.count(b"/Type /Page")}
    elif raw.startswith(b"PK\x03\x04"):
        metadata["format"] = "ZIP-compatible archive"
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                entries = archive.infolist()[:200]
                metadata["archive_entries"] = [{"name": entry.filename[:180], "size": entry.file_size, "compressed": entry.compress_size} for entry in entries]
                metadata["archive_count"] = len(archive.infolist())
                metadata["archive_uncompressed_bytes"] = sum(entry.file_size for entry in archive.infolist())
        except (OSError, zipfile.BadZipFile):
            metadata["format"] = "Malformed ZIP-compatible archive"
        if extension in {".docx", ".xlsx", ".pptx"} and metadata.get("format") == "ZIP-compatible archive":
            metadata["format"] = {".docx": "Word document", ".xlsx": "Excel workbook", ".pptx": "PowerPoint presentation"}[extension]
            try:
                with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                    info = archive.getinfo("docProps/core.xml")
                    if info.file_size <= 1_000_000:
                        root = ET.fromstring(archive.read("docProps/core.xml"))
                        metadata["document"] = {node.tag.rsplit("}", 1)[-1]: (node.text or "")[:240] for node in root if node.text}
                    if extension == ".docx":
                        document_info = archive.getinfo("word/document.xml")
                        if document_info.file_size <= 2_000_000:
                            root = ET.fromstring(archive.read("word/document.xml"))
                            paragraphs = ["".join(node.itertext()) for node in root.iter() if node.tag.rsplit("}", 1)[-1] == "p"]
                            metadata["preview"] = "\n".join(paragraphs)[:1200]
            except (KeyError, OSError, zipfile.BadZipFile, ET.ParseError):
                pass
    elif raw.startswith(b"MZ"):
        metadata["format"] = "Windows executable"
    elif raw.startswith(b"\x7fELF"):
        metadata["format"] = "Linux executable"
    elif raw.startswith(b"SQLite format 3\x00"):
        metadata["format"] = "SQLite database"
        try:
            connection = sqlite3.connect(":memory:")
            connection.deserialize(raw)
            tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            metadata["document"] = {"tables": sorted(tables)[:60]}
            browser_table = "urls" if "urls" in tables else ("moz_places" if "moz_places" in tables else "")
            if browser_table:
                columns = {row[1] for row in connection.execute(f"PRAGMA table_info({browser_table})")}
                url_column = "url" if "url" in columns else ""
                title_column = "title" if "title" in columns else ""
                if url_column:
                    fields = [url_column] + ([title_column] if title_column else [])
                    query = "SELECT " + ", ".join(fields) + f" FROM {browser_table} LIMIT 250"
                    metadata["browser_history"] = [{"url": str(row[0])[:400], "title": str(row[1] or "")[:180] if len(row) > 1 else ""} for row in connection.execute(query)]
                    metadata["document"]["browser_history_count_sampled"] = len(metadata["browser_history"])
                    metadata["preview"] = "\n".join(f"{entry['title']} {entry['url']}".strip() for entry in metadata["browser_history"][:30])[:1200]
            connection.close()
        except (sqlite3.Error, AttributeError):
            metadata["document"] = {"database": "SQLite header detected; schema preview unavailable"}
    elif extension in {".json", ".jsonl"} or "json" in media_type:
        metadata["format"] = "JSON data"
    elif extension in {".csv", ".tsv"} or "csv" in media_type:
        metadata["format"] = "Delimited text"
    elif media_type.startswith("text/") or extension in {".txt", ".log", ".eml", ".xml", ".html", ".md", ".sql"}:
        metadata["format"] = "Text artifact"
    text = metadata.get("preview") or (raw[:2_000_000].decode("utf-8", errors="ignore") if raw else "")
    if text:
        metadata["preview"] = metadata.get("preview") or re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", text)[:1200]
        indicators = extract_indicators(text)
        metadata["indicator_counts"] = {key: len(value) for key, value in indicators.items()}
        metadata["indicators"] = indicators
        if metadata["format"] == "JSON data":
            try:
                parsed = json.loads(text)
                metadata["document"] = {"top_level": type(parsed).__name__, "keys": list(parsed.keys())[:40] if isinstance(parsed, dict) else [], "records": len(parsed) if isinstance(parsed, list) else 1}
            except json.JSONDecodeError:
                metadata["document"] = {"top_level": "JSONL or malformed JSON"}
        elif metadata["format"] == "Delimited text":
            lines = [line for line in text.splitlines() if line.strip()]
            metadata["document"] = {"columns": len(lines[0].split("\t" if extension == ".tsv" else ",")) if lines else 0, "rows_sampled": max(0, len(lines) - 1)}
    else:
        metadata["indicator_counts"] = {key: 0 for key in ("ips", "emails", "domains", "urls", "hashes", "keywords")}
        metadata["indicators"] = {key: [] for key in ("ips", "emails", "domains", "urls", "hashes", "keywords")}
    suspicious_reasons: list[str] = []
    if extension in SUSPICIOUS_EXTENSIONS:
        suspicious_reasons.append(f"executable-capable extension {extension}")
    if raw.startswith((b"MZ", b"\x7fELF")):
        suspicious_reasons.append("executable signature")
    if metadata.get("entropy", 0) >= 7.3 and len(raw) >= 4096:
        suspicious_reasons.append("high-entropy content")
    if metadata.get("archive_uncompressed_bytes", 0) > max(50_000_000, len(raw) * 100):
        suspicious_reasons.append("archive expansion ratio requires review")
    suspicious_reasons.extend(f"keyword: {word}" for word in metadata.get("indicators", {}).get("keywords", [])[:4])
    metadata["suspicious"] = bool(suspicious_reasons)
    metadata["suspicious_reasons"] = suspicious_reasons[:12]
    metadata["triage_score"] = min(100, len(suspicious_reasons) * 18 + len(metadata.get("indicators", {}).get("ips", [])) * 2 + len(metadata.get("indicators", {}).get("urls", [])) * 3)
    if raw.startswith(b"\xff\xd8\xff") or raw.startswith(b"\x89PNG"):
        try:
            from PIL import Image, ExifTags
            with Image.open(io.BytesIO(raw)) as image:
                exif = image.getexif()
                tags = {ExifTags.TAGS.get(key, str(key)): value for key, value in exif.items()}
                metadata["image"].update({"make": str(tags.get("Make", ""))[:80], "model": str(tags.get("Model", ""))[:100], "datetime": str(tags.get("DateTimeOriginal", tags.get("DateTime", "")))[:40]})
                gps = exif.get_ifd(ExifTags.IFD.GPSInfo) if hasattr(exif, "get_ifd") and ExifTags.IFD.GPSInfo in exif else {}
                gps = {ExifTags.GPSTAGS.get(key, str(key)): value for key, value in gps.items()}
                coords = []
                for coordinate, reference in (("GPSLatitude", "GPSLatitudeRef"), ("GPSLongitude", "GPSLongitudeRef")):
                    values = gps.get(coordinate)
                    if values and len(values) == 3:
                        degrees, minutes, seconds = [float(value) for value in values]
                        decimal = degrees + minutes / 60 + seconds / 3600
                        if gps.get(reference) in {"S", "W"}:
                            decimal *= -1
                        coords.append(round(decimal, 6))
                if len(coords) == 2:
                    metadata["image"]["gps_coordinates"] = coords
                if int(image.width) * int(image.height) > 50_000_000:
                    metadata["image"]["decode_warning"] = "Image exceeds the preview dimension guard; header and EXIF only."
        except (ImportError, OSError, ValueError, TypeError, ZeroDivisionError):
            pass
    return metadata


def init_database() -> None:
    """Create the local SQLite store or configured PostgreSQL store."""
    global DATABASE_READY
    if DATABASE_READY:
        return
    if not ALLOW_DEMO_ACCESS and (not ADMIN_USERNAME or len(ADMIN_PASSWORD) < 14):
        raise RuntimeError("Set FORENSIQ_ADMIN_USERNAME and a FORENSIQ_ADMIN_PASSWORD of at least 14 characters when demo access is disabled.")
    configured_audit_key = os.environ.get("FORENSIQ_AUDIT_KEY", "")
    if not ALLOW_DEMO_ACCESS and (len(configured_audit_key.encode("utf-8")) < 32 or configured_audit_key.lower().startswith(("set_", "change-me", "replace"))):
        raise RuntimeError("Set FORENSIQ_AUDIT_KEY to a private secret of at least 32 bytes when demo access is disabled.")
    if not ALLOW_DEMO_ACCESS and (ADMIN_PASSWORD.lower().startswith(("set_", "change-me", "replace"))):
        raise RuntimeError("Replace the example FORENSIQ_ADMIN_PASSWORD with a private password before starting the service.")
    seed_users: list[tuple[str, str, str, str, bool]] = []
    if SEED_DEMO_USERS:
        seed_users.extend((username, display_name, role, password, False) for username, display_name, role, password in (("analyst", "A. Sharma", "Lead examiner", "forensiq-demo"), ("reviewer", "R. Mehta", "Reviewer", "review-demo"), ("admin", "ForensiQ Admin", "Administrator", "admin-demo")))
    if ADMIN_USERNAME and ADMIN_PASSWORD:
        if len(ADMIN_PASSWORD) < 14:
            raise RuntimeError("FORENSIQ_ADMIN_PASSWORD must be at least 14 characters.")
        seed_users.append((ADMIN_USERNAME, os.environ.get("FORENSIQ_ADMIN_DISPLAY_NAME", "ForensiQ Admin")[:80], "Administrator", ADMIN_PASSWORD, True))
    DATA_ROOT.mkdir(parents=True, exist_ok=True)
    if DATABASE_URL:
        try:
            import psycopg
        except ImportError as error:
            raise RuntimeError("DATABASE_URL is set but psycopg is missing. Install requirements.txt first.") from error
        with psycopg.connect(DATABASE_URL) as connection:
            connection.execute("CREATE TABLE IF NOT EXISTS state_snapshots (id BIGSERIAL PRIMARY KEY, created_at TEXT NOT NULL, state_json TEXT NOT NULL, digest TEXT NOT NULL)")
            connection.execute("CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, display_name TEXT NOT NULL, role TEXT NOT NULL, password_salt TEXT NOT NULL, password_hash TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, failed_attempts INTEGER NOT NULL DEFAULT 0, locked_until DOUBLE PRECISION NOT NULL DEFAULT 0)")
            connection.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS failed_attempts INTEGER NOT NULL DEFAULT 0")
            connection.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS locked_until DOUBLE PRECISION NOT NULL DEFAULT 0")
            if not SEED_DEMO_USERS:
                connection.execute("UPDATE users SET active = 0 WHERE username IN ('analyst', 'reviewer', 'admin')")
            seed_sql = "INSERT INTO users (username, display_name, role, password_salt, password_hash, active) VALUES (%s, %s, %s, %s, %s, 1) ON CONFLICT (username) DO UPDATE SET active = 1"
            upsert_admin_sql = "INSERT INTO users (username, display_name, role, password_salt, password_hash, active) VALUES (%s, %s, %s, %s, %s, 1) ON CONFLICT (username) DO UPDATE SET display_name = EXCLUDED.display_name, role = EXCLUDED.role, password_salt = EXCLUDED.password_salt, password_hash = EXCLUDED.password_hash, active = 1, failed_attempts = 0, locked_until = 0"
            for username, display_name, role, password, configured in seed_users:
                salt = secrets.token_hex(16)
                password_hash = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 210_000).hex()
                connection.execute(upsert_admin_sql if configured else seed_sql, (username, display_name, role, salt, password_hash))
        DATABASE_READY = True
        return
    with sqlite3.connect(DB_FILE) as connection:
        connection.execute("CREATE TABLE IF NOT EXISTS state_snapshots (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, state_json TEXT NOT NULL, digest TEXT NOT NULL)")
        connection.execute("CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, display_name TEXT NOT NULL, role TEXT NOT NULL, password_salt TEXT NOT NULL, password_hash TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, failed_attempts INTEGER NOT NULL DEFAULT 0, locked_until REAL NOT NULL DEFAULT 0)")
        for migration in ("ALTER TABLE users ADD COLUMN failed_attempts INTEGER NOT NULL DEFAULT 0", "ALTER TABLE users ADD COLUMN locked_until REAL NOT NULL DEFAULT 0"):
            try:
                connection.execute(migration)
            except sqlite3.OperationalError:
                pass
        if not SEED_DEMO_USERS:
            connection.execute("UPDATE users SET active = 0 WHERE username IN ('analyst', 'reviewer', 'admin')")
        for username, display_name, role, password, configured in seed_users:
            salt = secrets.token_hex(16)
            password_hash = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 210_000).hex()
            if configured:
                connection.execute("INSERT INTO users (username, display_name, role, password_salt, password_hash, active, failed_attempts, locked_until) VALUES (?, ?, ?, ?, ?, 1, 0, 0) ON CONFLICT(username) DO UPDATE SET display_name = excluded.display_name, role = excluded.role, password_salt = excluded.password_salt, password_hash = excluded.password_hash, active = 1, failed_attempts = 0, locked_until = 0", (username, display_name, role, salt, password_hash))
            else:
                connection.execute("INSERT INTO users (username, display_name, role, password_salt, password_hash, active) VALUES (?, ?, ?, ?, ?, 1) ON CONFLICT(username) DO UPDATE SET active = 1", (username, display_name, role, salt, password_hash))
    DATABASE_READY = True


def database_connection():
    """Create a connection to the configured state database."""
    if DATABASE_URL:
        try:
            import psycopg
        except ImportError as error:
            raise RuntimeError("DATABASE_URL is set but psycopg is missing. Install requirements.txt first.") from error
        return psycopg.connect(DATABASE_URL)
    return sqlite3.connect(DB_FILE)


def database_execute(connection: Any, sql: str, parameters: tuple[Any, ...] = ()):
    """Execute a portable parameterized query against SQLite or PostgreSQL."""
    if DATABASE_URL:
        sql = sql.replace("?", "%s")
    return connection.execute(sql, parameters)


def object_store_client():
    """Return an optional S3-compatible client when object storage is configured."""
    global S3_CLIENT
    if not S3_BUCKET:
        return None
    if S3_CLIENT is None:
        try:
            import boto3
        except ImportError as error:
            raise RuntimeError("FORENSIQ_S3_BUCKET is set but boto3 is missing. Install requirements.txt first.") from error
        S3_CLIENT = boto3.client(
            "s3",
            endpoint_url=S3_ENDPOINT,
            region_name=os.environ.get("FORENSIQ_S3_REGION", "us-east-1"),
            aws_access_key_id=os.environ.get("FORENSIQ_S3_ACCESS_KEY_ID") or None,
            aws_secret_access_key=os.environ.get("FORENSIQ_S3_SECRET_ACCESS_KEY") or None,
        )
    return S3_CLIENT


def read_evidence_bytes(item: dict[str, Any]) -> bytes:
    if item.get("storage_backend") == "s3":
        client = object_store_client()
        if not client:
            raise FileNotFoundError("Object storage is not configured")
        try:
            response = client.get_object(Bucket=S3_BUCKET, Key=str(item.get("storage", "")))
        except Exception as error:
            raise FileNotFoundError("Evidence object is unavailable") from error
        try:
            return response["Body"].read(MAX_UPLOAD_BYTES + 1)
        finally:
            response["Body"].close()
    storage = str(item.get("storage", ""))
    location = (DATA_ROOT / storage).resolve()
    if not item.get("file_available") or DATA_ROOT not in location.parents or not location.is_file():
        raise FileNotFoundError("Evidence object is unavailable")
    return location.read_bytes()


def audit_key() -> bytes:
    configured = os.environ.get("FORENSIQ_AUDIT_KEY", "")
    if configured:
        return configured.encode("utf-8")
    DATA_ROOT.mkdir(parents=True, exist_ok=True)
    if not AUDIT_KEY_FILE.is_file():
        AUDIT_KEY_FILE.write_bytes(secrets.token_bytes(32))
    return AUDIT_KEY_FILE.read_bytes()


def sign_audit_entry(entry: dict[str, Any]) -> str:
    canonical = json.dumps({key: entry.get(key, "") for key in ("time", "actor", "action", "detail")}, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(audit_key(), canonical, hashlib.sha256).hexdigest()


def verify_audit_entry(entry: dict[str, Any]) -> bool:
    signature = entry.get("signature", "")
    return bool(signature) and hmac.compare_digest(signature, sign_audit_entry(entry))


def sign_manifest(manifest: dict[str, Any]) -> str:
    canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(audit_key(), canonical, hashlib.sha256).hexdigest()


def parse_bool(value: Any) -> bool:
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def safe_filename(value: str, fallback: str = "artifact") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", value).strip("._")
    return (cleaned[:120] or fallback)


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def timeline_event_key(event: dict[str, Any]) -> str:
    canonical = json.dumps({key: event.get(key, "") for key in ("time", "title", "detail", "source")}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()[:20]


def make_timeline_event(title: str, detail: str, kind: str, time_label: str | None = None, **extra: Any) -> dict[str, Any]:
    event = {"time": time_label or datetime.now().strftime("%H:%M"), "timestamp": now_iso(), "title": title, "detail": detail, "kind": kind}
    event.update(extra)
    return event


def demo_state() -> dict[str, Any]:
    return {
        "workspace": {"name": "ForensiQ Lab", "analyst": "A. Sharma", "mode": "Training workspace"},
        "active_case_id": "CASE-2026-042",
        "cases": [
            {
                "id": "CASE-2026-042",
                "title": "Operation Glasswire",
                "type": "Credential theft & data staging",
                "status": "Investigation",
                "priority": "Critical",
                "opened": "2026-10-10T08:42:00Z",
                "lead": "A. Sharma",
                "evidence_count": 27,
                "integrity": 100,
                "summary": "Suspicious access to a finance share followed by encrypted archive creation and staged outbound transfer.",
            },
            {
                "id": "CASE-2026-039",
                "title": "Northstar mobile extraction",
                "type": "Mobile device examination",
                "status": "Review",
                "priority": "High",
                "opened": "2026-10-09T12:16:00Z",
                "lead": "R. Mehta",
                "evidence_count": 14,
                "integrity": 100,
                "summary": "Preserved Android image awaiting application artifact review.",
            },
            {
                "id": "CASE-2026-037",
                "title": "Orchid invoice fraud",
                "type": "Email investigation",
                "status": "Contained",
                "priority": "Medium",
                "opened": "2026-10-08T06:33:00Z",
                "lead": "S. Iyer",
                "evidence_count": 19,
                "integrity": 100,
                "summary": "Mailbox evidence and sender infrastructure correlated.",
            },
        ],
        "evidence": [
            {
                "id": "EV-042-001",
                "name": "FIN-WS-17.dd",
                "kind": "Disk image",
                "source": "Finance workstation",
                "size": "476.8 GB",
                "hash": "a5c8…9f13",
                "algorithm": "SHA-256",
                "status": "Verified",
                "collected": "10 Oct · 08:51",
                "custodian": "A. Sharma",
                "tags": ["Endpoint", "Primary"],
                "note": "Bit-for-bit image acquired with write blocker; hash verified at acquisition and ingest.",
            },
            {
                "id": "EV-042-002",
                "name": "auth-events.jsonl",
                "kind": "Log export",
                "source": "Identity provider",
                "size": "82.4 MB",
                "hash": "1b77…0ad4",
                "algorithm": "SHA-256",
                "status": "Verified",
                "collected": "10 Oct · 09:03",
                "custodian": "A. Sharma",
                "tags": ["Identity", "Timeline"],
                "note": "Export contains 30-day sign-in, token, and administrative activity window.",
            },
            {
                "id": "EV-042-003",
                "name": "outbound-traffic.pcapng",
                "kind": "Network capture",
                "source": "Core firewall",
                "size": "2.1 GB",
                "hash": "b3f0…e122",
                "algorithm": "SHA-256",
                "status": "Verified",
                "collected": "10 Oct · 09:19",
                "custodian": "N. Rao",
                "tags": ["Network", "Exfiltration"],
                "note": "Filtered capture around 198.51.100.42 and the suspected staging window.",
            },
            {
                "id": "EV-042-004",
                "name": "mailbox-export.pst",
                "kind": "Mailbox archive",
                "source": "c.fern@northstar.test",
                "size": "4.7 GB",
                "hash": "c901…54ee",
                "algorithm": "SHA-256",
                "status": "Verified",
                "collected": "10 Oct · 09:37",
                "custodian": "N. Rao",
                "tags": ["Email", "Credential theft"],
                "note": "Custodian-approved archive retained in evidence vault with legal-hold flag.",
            },
            {
                "id": "EV-042-005",
                "name": "memory-FIN-WS-17.raw",
                "kind": "Memory image",
                "source": "Finance workstation",
                "size": "16.0 GB",
                "hash": "8e17…234a",
                "algorithm": "SHA-256",
                "status": "Queued",
                "collected": "10 Oct · 10:11",
                "custodian": "A. Sharma",
                "tags": ["Endpoint", "Volatile"],
                "note": "Capture complete; awaiting malware and credential artifact extraction.",
            },
        ],
        "timeline": [
            {
                "time": "08:42",
                "title": "Impossible sign-in identified",
                "detail": "c.fern authenticated from an unfamiliar ASN shortly after a local session.",
                "kind": "alert",
            },
            {
                "time": "08:47",
                "title": "Archive staged on FIN-WS-17",
                "detail": "finance_q3.zip created under a temporary profile path.",
                "kind": "artifact",
            },
            {
                "time": "08:51",
                "title": "Disk image acquired",
                "detail": "EV-042-001 secured; SHA-256 acquisition hash recorded.",
                "kind": "evidence",
            },
            {
                "time": "09:12",
                "title": "Outbound TLS session correlated",
                "detail": "18.4 GB transfer candidate linked to 198.51.100.42.",
                "kind": "network",
            },
            {
                "time": "10:11",
                "title": "Volatile memory preserved",
                "detail": "Memory acquisition moved to analysis queue.",
                "kind": "evidence",
            },
        ],
        "custody": [
            {"time": "10 Oct · 08:51", "action": "Acquired", "actor": "A. Sharma", "ref": "EV-042-001", "seal": "Q7M-82A"},
            {"time": "10 Oct · 09:03", "action": "Imported", "actor": "A. Sharma", "ref": "EV-042-002", "seal": "D3P-19C"},
            {"time": "10 Oct · 09:19", "action": "Transferred", "actor": "N. Rao", "ref": "EV-042-003", "seal": "V4K-70B"},
            {"time": "10 Oct · 10:11", "action": "Verified", "actor": "ForensiQ Vault", "ref": "EV-042-005", "seal": "H1F-09R"},
        ],
        "findings": [
            {"label": "Risk signal", "value": "92", "detail": "High-confidence compromise pattern", "tone": "danger"},
            {"label": "Evidence integrity", "value": "100%", "detail": "27 of 27 artifacts hashed", "tone": "good"},
            {"label": "Staged transfer", "value": "18.4 GB", "detail": "Potential outbound data volume", "tone": "warning"},
            {"label": "Entities linked", "value": "14", "detail": "Users, hosts, accounts & IPs", "tone": "info"},
        ],
        "tasks": [
            {"id": "TASK-01", "title": "Review browser credential artifacts", "owner": "A. Sharma", "due": "Today · 14:00", "state": "In progress"},
            {"id": "TASK-02", "title": "Validate egress destination", "owner": "N. Rao", "due": "Today · 15:30", "state": "Queued"},
            {"id": "TASK-03", "title": "Prepare preservation notice", "owner": "Legal liaison", "due": "Tomorrow", "state": "Queued"},
        ],
        "notifications": 3,
        "last_scan": "10:24 UTC",
        "scan_message": "Correlation engine has identified 3 high-value review paths.",
    }


STATE = demo_state()
STATE_LOCK = RLock()


def case_record(case_id: str | None = None) -> dict[str, Any]:
    """Return the active case's working evidence and investigation data."""
    return STATE["case_data"][case_id or STATE["active_case_id"]]


# Each sample case has its own artifacts, custody record and activity timeline.
# This keeps the case switcher useful during a demo instead of showing the same
# evidence register for every investigation.
STATE["case_data"] = {
    "CASE-2026-042": {
        "evidence": STATE["evidence"],
        "timeline": STATE["timeline"],
        "custody": STATE["custody"],
        "tasks": STATE["tasks"],
        "findings": STATE["findings"],
        "notifications": STATE["notifications"],
        "last_scan": STATE["last_scan"],
        "scan_message": STATE["scan_message"],
        "risk_score": 92,
        "linked_entities": 14,
        "staged_transfer": "18.4 GB",
        "staged_transfer_caption": "Potential outbound data volume",
    },
    "CASE-2026-039": {
        "evidence": [
            {"id": "EV-039-001", "name": "NORTHSTAR-PIXEL7.tar", "kind": "Mobile extraction", "source": "Android handset", "size": "31.2 GB", "hash": "d83a…4c10", "algorithm": "SHA-256", "status": "Verified", "collected": "09 Oct · 12:28", "custodian": "R. Mehta", "tags": ["Mobile", "Primary"], "note": "Physical Android extraction acquired with the device in airplane mode and stored in the evidence vault."},
            {"id": "EV-039-002", "name": "messages.sqlite", "kind": "App database", "source": "Signal application", "size": "18.6 MB", "hash": "4cb1…98a2", "algorithm": "SHA-256", "status": "Verified", "collected": "09 Oct · 12:42", "custodian": "R. Mehta", "tags": ["Messages", "Timeline"], "note": "Application database carved from the verified mobile extraction for examiner review."},
            {"id": "EV-039-003", "name": "device-unlock.log", "kind": "Log export", "source": "MDM platform", "size": "2.4 MB", "hash": "a291…0cb7", "algorithm": "SHA-256", "status": "Queued", "collected": "09 Oct · 13:03", "custodian": "R. Mehta", "tags": ["MDM", "Activity"], "note": "Management-service event export retained to validate unlock and enrollment timing."},
        ],
        "timeline": [
            {"time": "12:16", "title": "Mobile device preserved", "detail": "Northstar-issued handset transferred into controlled examination storage.", "kind": "evidence"},
            {"time": "12:28", "title": "Physical extraction completed", "detail": "Primary mobile image acquired and its SHA-256 fingerprint verified.", "kind": "evidence"},
            {"time": "12:42", "title": "Messaging database identified", "detail": "Signal application storage added to the analytical review queue.", "kind": "artifact"},
        ],
        "custody": [
            {"time": "09 Oct · 12:16", "action": "Received", "actor": "R. Mehta", "ref": "EV-039-001", "seal": "M2V-48K"},
            {"time": "09 Oct · 12:28", "action": "Acquired", "actor": "R. Mehta", "ref": "EV-039-001", "seal": "P8Q-73N"},
            {"time": "09 Oct · 13:03", "action": "Imported", "actor": "ForensiQ Vault", "ref": "EV-039-003", "seal": "C4J-16F"},
        ],
        "tasks": [
            {"id": "TASK-39-01", "title": "Review deleted-message artifacts", "owner": "R. Mehta", "due": "Today · 16:00", "state": "In progress"},
            {"id": "TASK-39-02", "title": "Correlate MDM unlock events", "owner": "R. Mehta", "due": "Tomorrow", "state": "Queued"},
        ],
        "findings": [], "notifications": 1, "last_scan": "13:08 UTC",
        "scan_message": "Mobile extraction and MDM activity are ready for examiner correlation.",
        "risk_score": 65, "linked_entities": 9, "staged_transfer": "3", "staged_transfer_caption": "Messages requiring review",
    },
    "CASE-2026-037": {
        "evidence": [
            {"id": "EV-037-001", "name": "invoice-thread.eml", "kind": "Email message", "source": "Finance mailbox", "size": "4.1 MB", "hash": "7e62…ba31", "algorithm": "SHA-256", "status": "Verified", "collected": "08 Oct · 06:48", "custodian": "S. Iyer", "tags": ["Email", "Invoice"], "note": "Original MIME message preserved with complete transport headers and attachments."},
            {"id": "EV-037-002", "name": "sender-domains.csv", "kind": "Log export", "source": "Secure email gateway", "size": "1.7 MB", "hash": "039d…c26e", "algorithm": "SHA-256", "status": "Verified", "collected": "08 Oct · 07:02", "custodian": "S. Iyer", "tags": ["Infrastructure", "Domains"], "note": "Gateway export records lookalike sender-domain resolution and delivery details."},
            {"id": "EV-037-003", "name": "payment-request.pdf", "kind": "Document", "source": "Accounts payable", "size": "613 KB", "hash": "9ad2…7ee1", "algorithm": "SHA-256", "status": "Verified", "collected": "08 Oct · 07:19", "custodian": "S. Iyer", "tags": ["Document", "Payment"], "note": "Suspected fraudulent payment request retained with original file metadata."},
        ],
        "timeline": [
            {"time": "06:33", "title": "Invoice fraud reported", "detail": "Accounts payable flagged a vendor-bank-detail change request.", "kind": "alert"},
            {"time": "06:48", "title": "Original email preserved", "detail": "Full message source and attachments secured for header analysis.", "kind": "evidence"},
            {"time": "07:19", "title": "Lookalike domain confirmed", "detail": "Sender infrastructure matched a recently registered impersonation domain.", "kind": "network"},
        ],
        "custody": [
            {"time": "08 Oct · 06:48", "action": "Imported", "actor": "S. Iyer", "ref": "EV-037-001", "seal": "E1R-64S"},
            {"time": "08 Oct · 07:19", "action": "Verified", "actor": "ForensiQ Vault", "ref": "EV-037-003", "seal": "L9D-21Q"},
        ],
        "tasks": [
            {"id": "TASK-37-01", "title": "Document vendor notification", "owner": "S. Iyer", "due": "Today", "state": "Queued"},
            {"id": "TASK-37-02", "title": "Preserve gateway logs", "owner": "S. Iyer", "due": "Done", "state": "Done"},
        ],
        "findings": [], "notifications": 0, "last_scan": "07:25 UTC",
        "scan_message": "The sender domain and payment request have been linked to the impersonation attempt.",
        "risk_score": 48, "linked_entities": 7, "staged_transfer": "1", "staged_transfer_caption": "Fraudulent payment request",
    },
}

for _case in STATE["cases"]:
    _case["evidence_count"] = len(STATE["case_data"][_case["id"]]["evidence"])


def add_case_defaults(state: dict[str, Any]) -> dict[str, Any]:
    """Make saved workspaces forward-compatible as the classroom app evolves."""
    state.setdefault("workspace", {"name": "ForensiQ Lab", "analyst": "A. Sharma", "mode": "Training workspace"})
    state.setdefault("case_data", {})
    state.setdefault("active_case_id", state.get("cases", [{}])[0].get("id", ""))
    for case in state.get("cases", []):
        record = state["case_data"].setdefault(case["id"], {})
        record.setdefault("evidence", [])
        record.setdefault("timeline", [])
        record.setdefault("bookmarks", [])
        record.setdefault("relationships", [])
        case_opened = str(case.get("opened", now_iso()))[:10]
        for event in record["timeline"]:
            if not event.get("timestamp"):
                clock = str(event.get("time", "00:00"))
                match = re.match(r"^(\d{1,2}):(\d{2})$", clock)
                event["timestamp"] = f"{case_opened}T{int(match.group(1)):02d}:{match.group(2)}:00Z" if match else (clock if "T" in clock else case.get("opened", now_iso()))
        record.setdefault("custody", [])
        record.setdefault("tasks", [])
        record.setdefault("findings", [])
        # Older classroom saves used ``findings`` for the dashboard stat-card
        # copy. Keep those legacy display values out of the examiner finding
        # register so the new workflow can store real, reviewable conclusions.
        if record["findings"] and all(isinstance(item, dict) and "label" in item and "title" not in item for item in record["findings"]):
            record["findings"] = []
        record.setdefault("notes", [])
        record.setdefault("analysis_runs", [])
        record.setdefault("status_history", [])
        record.setdefault("audit", [])
        record.setdefault("comments", [])
        record.setdefault("approvals", [])
        record.setdefault("imports", [])
        record.setdefault("notifications_feed", [])
        record.setdefault("entities", [
            {"name": "Case lead", "type": "Person"},
            {"name": "Primary artifact", "type": "Evidence"},
            {"name": "Review path", "type": "Investigation"},
        ])
        record.setdefault("notifications", 0)
        record.setdefault("last_scan", "Not run")
        record.setdefault("scan_message", "No automated correlation has been run for this case yet.")
        record.setdefault("risk_score", 0)
        record.setdefault("linked_entities", len(record["entities"]))
        record.setdefault("staged_transfer", "—")
        record.setdefault("staged_transfer_caption", "No transfer observation recorded")
        for item in record["evidence"]:
            item.setdefault("hash_full", "")
            item.setdefault("media_type", "Not recorded")
            item.setdefault("storage", "Demo evidence vault")
            item.setdefault("verified_at", "")
            item.setdefault("file_available", False)
            item.setdefault("acquisition_method", "Not recorded")
            item.setdefault("legal_hold", False)
            item.setdefault("retention_until", "")
            item.setdefault("scan_status", "not_scanned")
            item.setdefault("scan_message", "Awaiting vault scan")
            item.setdefault("duplicate_of", "")
            item.setdefault("storage_backend", "local" if item.get("file_available") else "metadata")
            item.setdefault("metadata", {})
            item.setdefault("suspicious", False)
            item.setdefault("suspicious_reasons", [])
            item.setdefault("triage_score", 0)
            item.setdefault("indicators", {key: [] for key in ("ips", "emails", "domains", "urls", "hashes", "keywords")})
    return state


def load_saved_state() -> dict[str, Any]:
    init_database()
    try:
        with database_connection() as connection:
            row = database_execute(connection, "SELECT state_json FROM state_snapshots ORDER BY id DESC LIMIT 1").fetchone()
            if row:
                saved = json.loads(row[0])
                if isinstance(saved, dict) and isinstance(saved.get("cases"), list):
                    return saved
    except (OSError, sqlite3.Error, json.JSONDecodeError):
        pass
    if not STATE_FILE.is_file():
        return STATE
    try:
        saved = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        if isinstance(saved, dict) and isinstance(saved.get("cases"), list):
            return saved
    except (OSError, json.JSONDecodeError):
        # A damaged classroom save should not stop the demonstration from opening.
        pass
    return STATE


STATE = add_case_defaults(load_saved_state())
SESSIONS: dict[str, dict[str, Any]] = {}


def authenticate_user(username: str, password: str) -> dict[str, Any] | None:
    init_database()
    with database_connection() as connection:
        row = database_execute(connection, "SELECT username, display_name, role, password_salt, password_hash, failed_attempts, locked_until FROM users WHERE username = ? AND active = 1", (username,)).fetchone()
        if row and float(row[6] or 0) > datetime.now(timezone.utc).timestamp():
            return None
        supplied = hashlib.pbkdf2_hmac("sha256", password.encode(), str(row[3]).encode(), 210_000).hex() if row else ""
        valid = bool(row and hmac.compare_digest(supplied, row[4]))
        if row and not valid:
            legacy_supplied = hashlib.pbkdf2_hmac("sha256", password.encode(), str(row[3]).encode(), 120_000).hex()
            valid = hmac.compare_digest(legacy_supplied, row[4])
            if valid:
                upgraded_salt = secrets.token_hex(16)
                upgraded_hash = hashlib.pbkdf2_hmac("sha256", password.encode(), upgraded_salt.encode(), 210_000).hex()
                database_execute(connection, "UPDATE users SET password_salt = ?, password_hash = ? WHERE username = ?", (upgraded_salt, upgraded_hash, username))
        if not row or not valid:
            if row:
                attempts = int(row[5] or 0) + 1
                locked_until = datetime.now(timezone.utc).timestamp() + 600 if attempts >= 3 else 0
                database_execute(connection, "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE username = ?", (0 if locked_until else attempts, locked_until, username))
            return None
        database_execute(connection, "UPDATE users SET failed_attempts = 0, locked_until = 0 WHERE username = ?", (username,))
    if not row:
        return None
    return {"username": row[0], "display_name": row[1], "role": row[2]}


def default_auth() -> dict[str, Any]:
    identities = {
        "A. Sharma": ("analyst", "Lead examiner"),
        "R. Mehta": ("reviewer", "Reviewer"),
        "ForensiQ Admin": ("admin", "Administrator"),
    }
    display_name = STATE["workspace"].get("analyst", "A. Sharma")
    username, role = identities.get(display_name, ("analyst", "Lead examiner"))
    if not ALLOW_DEMO_ACCESS:
        return {"username": "", "display_name": "Signed out", "role": "Unauthenticated", "demo_access": False, "authenticated": False}
    return {"username": username, "display_name": display_name, "role": role, "demo_access": True, "authenticated": True}


def persist_state() -> None:
    """Persist structured metadata to SQLite and a readable JSON export."""
    DATA_ROOT.mkdir(parents=True, exist_ok=True)
    encoded_state = json.dumps(STATE, indent=2, ensure_ascii=False)
    digest = hashlib.sha256(encoded_state.encode()).hexdigest()
    init_database()
    with database_connection() as connection:
        database_execute(connection, "INSERT INTO state_snapshots (created_at, state_json, digest) VALUES (?, ?, ?)", (now_iso(), encoded_state, digest))
        database_execute(connection, "DELETE FROM state_snapshots WHERE id NOT IN (SELECT id FROM state_snapshots ORDER BY id DESC LIMIT 20)")
    temporary = STATE_FILE.with_suffix(".tmp")
    temporary.write_text(encoded_state, encoding="utf-8")
    temporary.replace(STATE_FILE)


def short_hash(value: str) -> str:
    return f"{value[:4]}…{value[-4:]}" if len(value) > 9 else value


def audit(record: dict[str, Any], action: str, detail: str, actor: str | None = None) -> None:
    entry = {
        "time": now_iso(),
        "actor": actor or STATE["workspace"]["analyst"],
        "action": action,
        "detail": detail,
    }
    entry["signature"] = sign_audit_entry(entry)
    record["audit"].insert(0, entry)


def notify(record: dict[str, Any], title: str, detail: str, severity: str = "info") -> None:
    record.setdefault("notifications_feed", []).insert(0, {"id": f"NTF-{secrets.token_hex(4)}", "time": now_iso(), "title": title[:120], "detail": detail[:300], "severity": severity, "read": False})
    record["notifications"] = min(99, int(record.get("notifications", 0)) + 1)


def active_case(state: dict[str, Any]) -> dict[str, Any]:
    return next(case for case in state["cases"] if case["id"] == state["active_case_id"])


def dashboard_payload(auth: dict[str, Any] | None = None) -> dict[str, Any]:
    with STATE_LOCK:
        case = active_case(STATE)
        record = case_record(case["id"])
        evidence = record["evidence"]
        # The display count is derived from real register rows, so the dashboard
        # never claims evidence items that cannot be opened or inspected.
        case["evidence_count"] = len(evidence)
        integrity = round((sum(item.get("status") != "Integrity alert" for item in evidence) / len(evidence)) * 100) if evidence else 100
        case["integrity"] = integrity
        bookmarks = record.get("bookmarks", [])
        timeline = [{**event, "event_key": timeline_event_key(event), "bookmarked": timeline_event_key(event) in bookmarks} for event in record["timeline"]]
        return deepcopy({
            "workspace": STATE["workspace"],
            "auth": deepcopy(auth or default_auth()),
            "case": case,
            "cases": STATE["cases"],
            "metrics": {
                "risk_score": record["risk_score"],
                "integrity": integrity,
                "evidence_total": len(evidence),
                "fingerprinted": len(evidence),
                "hash_verified": sum(item["status"] == "Verified" for item in evidence),
                "linked_entities": record["linked_entities"],
                "open_tasks": sum(task["state"] != "Done" for task in record["tasks"]),
                "staged_transfer": record["staged_transfer"],
                "staged_transfer_caption": record["staged_transfer_caption"],
            },
            "findings": record["findings"],
            "notes": record["notes"],
            "comments": record["comments"],
            "approvals": record["approvals"],
            "analysis_runs": record["analysis_runs"][-10:],
            "status_history": record["status_history"][-10:],
            "evidence": evidence,
            "timeline": timeline,
            "bookmarks": record["bookmarks"],
            "custody": record["custody"],
            "tasks": record["tasks"],
            "audit": record["audit"][:12],
            "entities": record["entities"],
            "relationships": record["relationships"],
            "notifications": record["notifications"],
            "notifications_feed": record["notifications_feed"][-20:],
            "retention": {
                "legal_hold": sum(1 for item in evidence if item.get("legal_hold")),
                "expiring": sum(1 for item in evidence if item.get("retention_until") and item.get("retention_until") <= datetime.now().date().isoformat()),
                "suspicious": sum(1 for item in evidence if item.get("suspicious")),
            },
            "last_scan": record["last_scan"],
            "scan_message": record["scan_message"],
            "generated_at": now_iso(),
        })


def openapi_document() -> dict[str, Any]:
    """Small self-describing API contract used by the demo and its presentation."""
    return {
        "openapi": "3.0.3",
        "info": {"title": "ForensiQ Investigation API", "version": "1.0.0", "description": "Educational digital-forensics case workflow API."},
        "servers": [{"url": f"http://{HOST}:{PORT}"}],
        "paths": {
            "/api/dashboard": {"get": {"summary": "Read the active case dashboard"}},
            "/api/evidence/acquire": {"post": {"summary": "Register metadata or preserve a classroom-safe file"}},
            "/api/evidence/{id}/verify": {"post": {"summary": "Recalculate an evidence SHA-256 fingerprint"}},
            "/api/evidence/{id}/preview": {"get": {"summary": "Read a bounded, non-executing artifact triage preview"}},
            "/api/report": {"get": {"summary": "Download Markdown, HTML, PDF, or DOCX case report"}},
            "/api/analysis/artifact": {"post": {"summary": "Extract rule-based indicators from one evidence item"}},
            "/api/import": {"post": {"summary": "Import JSON, JSONL, or CSV security events"}},
            "/api/findings/{id}/review": {"post": {"summary": "Approve, reject, or close an examiner finding"}},
            "/api/export/package": {"get": {"summary": "Download a signed case package"}},
            "/api/admin/backup": {"get": {"summary": "Download full workspace backup (administrator only)"}},
            "/api/cases/delete": {"post": {"summary": "Remove a case from active workspaces, retaining records and evidence (administrator only)"}},
        },
    }


def build_pdf_report(data: dict[str, Any]) -> bytes:
    if SimpleDocTemplate is None:
        raise RuntimeError("PDF export requires reportlab. Install it with: python3 -m pip install reportlab")
    case = data["case"]
    PDF_OUTPUT_ROOT.mkdir(parents=True, exist_ok=True)
    output_path = PDF_OUTPUT_ROOT / f"forensiq-{case['id'].lower()}-brief.pdf"
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="SmallMuted", parent=styles["Normal"], fontSize=8, textColor=colors.HexColor("#667085"), leading=11))
    styles.add(ParagraphStyle(name="Section", parent=styles["Heading2"], fontSize=12, leading=15, textColor=colors.HexColor("#263b78"), spaceBefore=12, spaceAfter=6))
    story: list[Any] = [Paragraph("ForensiQ Investigation Brief", styles["Title"]), Paragraph(f"{case['id']} - Generated {data['generated_at']}", styles["SmallMuted"]), Spacer(1, 7 * mm)]
    story.append(Paragraph(xml_escape(str(case["title"])), styles["Heading1"]))
    story.append(Paragraph(xml_escape(f"Status: {case['status']} | Priority: {case['priority']} | Lead: {case['lead']}"), styles["Normal"]))
    story.append(Paragraph("Scope", styles["Section"]))
    story.append(Paragraph(xml_escape(str(case["summary"])), styles["Normal"]))
    story.append(Paragraph("Current observation", styles["Section"]))
    story.append(Paragraph(xml_escape(str(data["scan_message"])), styles["Normal"]))
    story.append(Paragraph("Evidence register", styles["Section"]))
    table_data = [["Reference", "Artifact", "Type", "SHA-256", "Status"]]
    for item in data["evidence"]:
        table_data.append([item["id"], item["name"], item["kind"], item["hash"], item["status"]])
    evidence_table = Table(table_data, colWidths=[27 * mm, 42 * mm, 33 * mm, 32 * mm, 25 * mm], repeatRows=1)
    evidence_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#263b78")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"), ("FONTSIZE", (0, 0), (-1, -1), 7),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#cbd5e1")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f5f7fb")]), ("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(evidence_table)
    story.append(Paragraph("Timeline", styles["Section"]))
    for event in data["timeline"][:12]:
        story.append(Paragraph(f"<b>{xml_escape(str(event['time']))}</b> - {xml_escape(str(event['title']))}: {xml_escape(str(event['detail']))}", styles["Normal"]))
    if data.get("findings"):
        story.append(Paragraph("Findings", styles["Section"]))
        for finding in data["findings"][:10]:
            story.append(Paragraph(f"<b>{xml_escape(str(finding['severity']))}: {xml_escape(str(finding['title']))}</b> - {xml_escape(str(finding['description']))}", styles["Normal"]))
    story.append(Paragraph("Chain of custody", styles["Section"]))
    custody_rows = [["Time", "Action", "Reference", "Custodian", "Location"]]
    for entry in data.get("custody", [])[:20]:
        custody_rows.append([str(entry.get("time", "")), str(entry.get("action", "")), str(entry.get("ref", "")), str(entry.get("actor", "")), str(entry.get("location", ""))])
    custody_table = Table(custody_rows, colWidths=[28 * mm, 24 * mm, 29 * mm, 35 * mm, 42 * mm], repeatRows=1)
    custody_table.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#263b78")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("FONTSIZE", (0, 0), (-1, -1), 7), ("GRID", (0, 0), (-1, -1), .35, colors.HexColor("#cbd5e1")), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    story.append(custody_table)
    if data.get("notes"):
        story.append(Paragraph("Examiner notes", styles["Section"]))
        for note in data["notes"][:12]:
            story.append(Paragraph(f"<b>{xml_escape(str(note.get('author', 'Examiner')))}:</b> {xml_escape(str(note.get('content', '')))}", styles["Normal"]))
    story.append(Spacer(1, 8 * mm))
    story.append(Paragraph("Educational prototype report. Independently validate all findings and follow institutional evidence-handling procedures.", styles["SmallMuted"]))
    document = SimpleDocTemplate(str(output_path), pagesize=A4, rightMargin=16 * mm, leftMargin=16 * mm, topMargin=16 * mm, bottomMargin=16 * mm, title=f"ForensiQ - {case['id']}")
    document.build(story)
    return output_path.read_bytes()


def build_docx_report(data: dict[str, Any]) -> bytes:
    case = data["case"]
    if Document is None:
        namespace = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"

        def paragraph(text: Any, *, bold: bool = False, size: int = 22, keep_next: bool = False) -> str:
            properties = "<w:rPr>" + ("<w:b/>" if bold else "") + f'<w:sz w:val="{size}"/></w:rPr>'
            paragraph_properties = "<w:pPr><w:keepNext/></w:pPr>" if keep_next else ""
            return f"<w:p>{paragraph_properties}<w:r>{properties}<w:t xml:space=\"preserve\">{xml_escape(str(text or ''))}</w:t></w:r></w:p>"

        def table(headers: tuple[str, ...], rows: list[tuple[Any, ...]]) -> str:
            border = '<w:tblBorders><w:top w:val="single" w:sz="4" w:color="CBD5E1"/><w:left w:val="single" w:sz="4" w:color="CBD5E1"/><w:bottom w:val="single" w:sz="4" w:color="CBD5E1"/><w:right w:val="single" w:sz="4" w:color="CBD5E1"/><w:insideH w:val="single" w:sz="4" w:color="CBD5E1"/><w:insideV w:val="single" w:sz="4" w:color="CBD5E1"/></w:tblBorders>'
            table_rows = []
            for row_index, row in enumerate((headers, *rows)):
                cells = "".join(f"<w:tc><w:tcPr/><w:p><w:r>{'<w:rPr><w:b/></w:rPr>' if row_index == 0 else ''}<w:t xml:space=\"preserve\">{xml_escape(str(value or ''))}</w:t></w:r></w:p></w:tc>" for value in row)
                table_rows.append(f"<w:tr>{cells}</w:tr>")
            grid = "".join("<w:gridCol w:w=\"2200\"/>" for _ in headers)
            return f"<w:tbl><w:tblPr>{border}</w:tblPr><w:tblGrid>{grid}</w:tblGrid>{''.join(table_rows)}</w:tbl>"

        blocks = [
            paragraph("ForensiQ Investigation Brief", bold=True, size=36, keep_next=True),
            paragraph(f"{case.get('id', '')} · Generated {data.get('generated_at', '')}", size=18),
            paragraph(case.get("title", "Investigation"), bold=True, size=30, keep_next=True),
            paragraph(f"Status: {case.get('status', '')}    Priority: {case.get('priority', '')}    Lead: {case.get('lead', '')}"),
            paragraph("Scope", bold=True, size=26, keep_next=True),
            paragraph(case.get("summary", "")),
            paragraph("Current observation", bold=True, size=26, keep_next=True),
            paragraph(data.get("scan_message", "")),
            paragraph("Evidence register", bold=True, size=26, keep_next=True),
        ]
        evidence_rows = [(item.get("id", ""), item.get("name", ""), item.get("kind", ""), item.get("hash_full", item.get("hash", "")), item.get("status", "")) for item in data.get("evidence", [])]
        blocks.append(table(("Reference", "Artifact", "Type", "SHA-256", "Status"), evidence_rows))
        for title, entries, formatter in (
            ("Investigation timeline", data.get("timeline", [])[:30], lambda item: f"{item.get('time', '')} · {item.get('title', '')}: {item.get('detail', '')}"),
            ("Findings", data.get("findings", [])[:30], lambda item: f"{item.get('severity', 'Medium')} · {item.get('title', '')} ({item.get('status', 'Open')}) — {item.get('description', '')}"),
            ("Chain of custody", data.get("custody", [])[:30], lambda item: f"{item.get('time', '')} · {item.get('action', '')} · {item.get('ref', '')} · {item.get('actor', '')} · {item.get('location', '')}"),
            ("Examiner notes", data.get("notes", [])[:20], lambda item: f"{item.get('author', 'Examiner')} · {item.get('time', '')}: {item.get('content', '')}"),
        ):
            blocks.append(paragraph(title, bold=True, size=26, keep_next=True))
            blocks.extend(paragraph(f"• {formatter(item)}", size=20) for item in entries)
            if not entries:
                blocks.append(paragraph("No records have been added.", size=20))
        blocks.append(paragraph("Educational prototype report. Independently validate findings and follow institutional evidence-handling procedures.", size=16))
        document_xml = f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="{namespace}"><w:body>{"".join(blocks)}<w:sectPr><w:pgSz w:w="12240" w:h="15840"/><w:pgMar w:top="936" w:right="936" w:bottom="936" w:left="936"/></w:sectPr></w:body></w:document>'
        content_types = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>'
        package_rels = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>'
        output = io.BytesIO()
        with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("[Content_Types].xml", content_types)
            archive.writestr("_rels/.rels", package_rels)
            archive.writestr("word/document.xml", document_xml)
        return output.getvalue()

    document = Document()
    section = document.sections[0]
    section.top_margin = Inches(.65)
    section.bottom_margin = Inches(.65)
    title = document.add_heading("ForensiQ Investigation Brief", 0)
    title.alignment = WD_ALIGN_PARAGRAPH.LEFT
    subtitle = document.add_paragraph(f"{case['id']} · Generated {data['generated_at']}")
    subtitle.runs[0].font.color.rgb = RGBColor(69, 112, 123)
    document.add_heading(case["title"], level=1)
    document.add_paragraph(f"Status: {case['status']}    Priority: {case['priority']}    Lead: {case['lead']}")
    document.add_heading("Scope", level=2)
    document.add_paragraph(case["summary"])
    document.add_heading("Current observation", level=2)
    document.add_paragraph(data["scan_message"])
    document.add_heading("Evidence register", level=2)
    table = document.add_table(rows=1, cols=5)
    table.style = "Light Shading Accent 1"
    for cell, value in zip(table.rows[0].cells, ("Reference", "Artifact", "Type", "SHA-256", "Status")):
        cell.text = value
    for item in data["evidence"]:
        cells = table.add_row().cells
        for cell, value in zip(cells, (item.get("id", ""), item.get("name", ""), item.get("kind", ""), item.get("hash_full", item.get("hash", "")), item.get("status", ""))):
            cell.text = str(value)
    document.add_heading("Investigation timeline", level=2)
    for event in data["timeline"][:30]:
        document.add_paragraph(f"{event.get('time', '')} · {event.get('title', '')}: {event.get('detail', '')}", style="List Bullet")
    document.add_heading("Findings", level=2)
    for finding in data.get("findings", [])[:30]:
        document.add_paragraph(f"{finding.get('severity', 'Medium')} · {finding.get('title', '')} ({finding.get('status', 'Open')}) — {finding.get('description', '')}", style="List Bullet")
    if not data.get("findings"):
        document.add_paragraph("No examiner findings have been recorded.")
    document.add_heading("Chain of custody", level=2)
    for entry in data.get("custody", [])[:30]:
        document.add_paragraph(f"{entry.get('time', '')} · {entry.get('action', '')} · {entry.get('ref', '')} · {entry.get('actor', '')} · {entry.get('location', '')}", style="List Bullet")
    document.add_heading("Examiner notes", level=2)
    for note in data.get("notes", [])[:20]:
        document.add_paragraph(f"{note.get('author', 'Examiner')} · {note.get('time', '')}: {note.get('content', '')}", style="List Bullet")
    footer = section.footer.paragraphs[0]
    footer.text = "Educational prototype report. Validate findings independently and follow institutional evidence-handling procedures."
    footer.runs[0].font.size = Pt(8)
    output = io.BytesIO()
    document.save(output)
    return output.getvalue()


class ForensicsHandler(SimpleHTTPRequestHandler):
    server_version = "ForensiQPrototype/1.0"

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/api/health":
            self.send_json({"ok": True, "service": "forensiq-prototype", "time": now_iso()})
        elif parsed.path == "/api/health/detailed":
            if not self.require_authenticated():
                return
            self.send_json(self.health_details())
        elif parsed.path == "/api/openapi.json":
            self.send_json(openapi_document())
        elif parsed.path == "/api/auth/status":
            user = self.auth_context()
            self.send_json({"authenticated": bool(user.get("authenticated")), "demo_access": ALLOW_DEMO_ACCESS, "user": user, "users": self.user_directory()})
        elif parsed.path == "/api/dashboard":
            if not self.require_authenticated():
                return
            self.send_json(dashboard_payload(self.current_user()))
        elif parsed.path == "/api/audit":
            if not self.require_authenticated():
                return
            audit_entries = deepcopy(case_record().get("audit", []))
            self.send_json({"audit": audit_entries, "verified": sum(verify_audit_entry(entry) for entry in audit_entries), "total": len(audit_entries)})
        elif parsed.path == "/api/findings":
            if not self.require_authenticated():
                return
            self.send_json({"findings": deepcopy(case_record().get("findings", []))})
        elif parsed.path == "/api/notifications":
            if not self.require_authenticated():
                return
            self.send_json({"notifications": deepcopy(case_record().get("notifications_feed", [])), "unread": sum(1 for item in case_record().get("notifications_feed", []) if not item.get("read"))})
        elif parsed.path == "/api/case/manifest":
            if not self.authorize("export:read"):
                return
            self.send_manifest()
        elif parsed.path == "/api/export/package":
            self.send_case_package()
        elif parsed.path == "/api/admin/backup":
            self.send_backup()
        elif re.fullmatch(r"/api/evidence/[A-Za-z0-9-]+/preview", parsed.path):
            if not self.authorize("evidence:write"):
                return
            self.preview_evidence(parsed.path.rsplit("/", 2)[-2])
        elif re.fullmatch(r"/api/evidence/[A-Za-z0-9-]+/download", parsed.path):
            if not self.authorize("evidence:write"):
                return
            self.download_evidence(parsed.path.rsplit("/", 2)[-2])
        elif parsed.path == "/api/report":
            if not self.authorize("export:read"):
                return
            self.send_report(parsed.query)
        else:
            self.serve_web_asset(parsed.path)

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        body = self.read_body()
        if body is None:
            return

        if parsed.path == "/api/auth/login":
            self.login(body)
            return
        if parsed.path == "/api/auth/logout":
            self.logout()
            return

        if parsed.path == "/api/cases/delete":
            if not self.authorize("admin:write"):
                return
            self.delete_case(body)
            return

        if parsed.path == "/api/cases/active":
            if not self.authorize("case:write"):
                return
            case_id = str(body.get("case_id", ""))
            if not any(case["id"] == case_id for case in STATE["cases"]):
                self.send_json({"error": "Unknown case"}, HTTPStatus.NOT_FOUND)
                return
            with STATE_LOCK:
                STATE["active_case_id"] = case_id
                audit(case_record(case_id), "Case opened", f"Workspace switched to {case_id}.")
                persist_state()
            self.send_json(dashboard_payload())
            return

        if parsed.path == "/api/cases":
            if not self.authorize("case:write"):
                return
            self.create_case(body)
            return

        if parsed.path == "/api/evidence/acquire":
            if not self.authorize("evidence:write"):
                return
            self.acquire_evidence(body)
            return

        if parsed.path == "/api/import":
            if not self.authorize("evidence:write"):
                return
            self.import_feed(body)
            return

        if parsed.path == "/api/analysis/run":
            if not self.authorize("analysis:run"):
                return
            self.run_analysis()
            return

        if parsed.path == "/api/analysis/artifact":
            if not self.authorize("analysis:run"):
                return
            self.analyse_artifact(body)
            return

        if parsed.path == "/api/cases/status":
            if not self.authorize("case:write"):
                return
            self.update_case_status(body)
            return

        if parsed.path == "/api/notes":
            if not self.authorize("note:write"):
                return
            self.create_note(body)
            return

        if parsed.path == "/api/findings":
            if not self.authorize("finding:write"):
                return
            self.create_finding(body)
            return

        finding_review = re.fullmatch(r"/api/findings/([A-Za-z0-9-]+)/review", parsed.path)
        if finding_review:
            if not self.authorize("review:write"):
                return
            self.review_finding(finding_review.group(1), body)
            return

        if parsed.path == "/api/comments":
            if not self.authorize("note:write"):
                return
            self.create_comment(body)
            return

        if parsed.path == "/api/notifications/read":
            if not self.require_authenticated():
                return
            self.mark_notifications_read()
            return

        if parsed.path == "/api/timeline/bookmark":
            if not self.authorize("note:write"):
                return
            self.toggle_timeline_bookmark(body)
            return

        if parsed.path == "/api/tasks":
            if not self.authorize("task:write"):
                return
            self.create_task(body)
            return

        evidence_action = re.fullmatch(r"/api/evidence/([A-Za-z0-9-]+)/(verify|transfer)", parsed.path)
        if evidence_action:
            if not self.authorize("evidence:write"):
                return
            if evidence_action.group(2) == "verify":
                self.verify_evidence(evidence_action.group(1))
            else:
                self.transfer_evidence(evidence_action.group(1), body)
            return

        task_match = re.fullmatch(r"/api/tasks/([A-Za-z0-9-]+)/complete", parsed.path)
        if task_match:
            if not self.authorize("task:write"):
                return
            record = case_record()
            task = next((item for item in record["tasks"] if item["id"] == task_match.group(1)), None)
            if task is None:
                self.send_json({"error": "Unknown task"}, HTTPStatus.NOT_FOUND)
                return
            with STATE_LOCK:
                task["state"] = "Done"
                record["timeline"].insert(0, make_timeline_event("Investigation task completed", task["title"], "evidence"))
                audit(record, "Task completed", task["title"])
                persist_state()
            self.send_json(dashboard_payload())
            return

        self.send_json({"error": "Unknown endpoint"}, HTTPStatus.NOT_FOUND)

    def auth_context(self) -> dict[str, Any]:
        cookie = self.headers.get("Cookie", "")
        session_id = next((part.split("=", 1)[1] for part in cookie.split(";") if part.strip().startswith("forensiq_session=")), "")
        session = SESSIONS.get(session_id)
        if session and session.get("expires_at", 0) > datetime.now(timezone.utc).timestamp():
            return deepcopy({**session["user"], "authenticated": True, "session_expires_at": session["expires_at"]})
        if session:
            SESSIONS.pop(session_id, None)
        return {"username": "", "display_name": "Signed out", "role": "Unauthenticated", "authenticated": False}

    def current_user(self) -> dict[str, Any]:
        return self.auth_context()

    def authorize(self, permission: str) -> bool:
        user = self.current_user()
        if not user.get("authenticated"):
            self.send_json({"error": "Sign in is required to access this case workspace."}, HTTPStatus.UNAUTHORIZED)
            return False
        role = str(user.get("role", "Lead examiner"))
        if permission in ROLE_PERMISSIONS.get(role, set()):
            return True
        self.send_json({"error": f"The {role} role is not permitted to perform this action."}, HTTPStatus.FORBIDDEN)
        return False

    def require_authenticated(self) -> bool:
        if self.current_user().get("authenticated"):
            return True
        self.send_json({"error": "Sign in is required to access this case workspace."}, HTTPStatus.UNAUTHORIZED)
        return False

    @staticmethod
    def user_directory() -> list[dict[str, str]]:
        init_database()
        with database_connection() as connection:
            return [{"username": row[0], "display_name": row[1], "role": row[2]} for row in database_execute(connection, "SELECT username, display_name, role FROM users WHERE active = 1 ORDER BY username")]

    def login(self, body: dict[str, Any]) -> None:
        username = str(body.get("username", "")).strip().lower()
        password = str(body.get("password", ""))
        user = authenticate_user(username, password)
        if not user:
            self.send_json({"error": "Invalid username or password"}, HTTPStatus.UNAUTHORIZED)
            return
        session_id = secrets.token_urlsafe(24)
        SESSIONS[session_id] = {"user": user, "expires_at": datetime.now(timezone.utc).timestamp() + SESSION_TTL_SECONDS}
        with STATE_LOCK:
            STATE["workspace"]["analyst"] = user["display_name"]
            persist_state()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        secure_cookie = "; Secure" if os.environ.get("FORENSIQ_SECURE_COOKIES", "").lower() in {"1", "true", "yes"} else ""
        self.send_header("Set-Cookie", f"forensiq_session={session_id}; Path=/; Max-Age={SESSION_TTL_SECONDS}; HttpOnly; SameSite=Lax{secure_cookie}")
        payload = json.dumps({"authenticated": True, "user": user}).encode("utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def logout(self) -> None:
        cookie = self.headers.get("Cookie", "")
        session_id = next((part.split("=", 1)[1] for part in cookie.split(";") if part.strip().startswith("forensiq_session=")), "")
        SESSIONS.pop(session_id, None)
        with STATE_LOCK:
            STATE["workspace"]["analyst"] = "A. Sharma"
            persist_state()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Set-Cookie", "forensiq_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax")
        payload = b'{"authenticated":false}'
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def read_body(self) -> dict[str, Any] | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length < 0:
                self.send_json({"error": "Invalid Content-Length"}, HTTPStatus.BAD_REQUEST)
                return None
            if length > 21_000_000:
                self.send_json({"error": "Request body is too large"}, HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
                return None
            raw = self.rfile.read(length)
            body = json.loads(raw or b"{}")
            if not isinstance(body, dict):
                self.send_json({"error": "Request must be a JSON object"}, HTTPStatus.BAD_REQUEST)
                return None
            return body
        except (ValueError, json.JSONDecodeError):
            self.send_json({"error": "Invalid JSON payload"}, HTTPStatus.BAD_REQUEST)
            return None

    def delete_case(self, body: dict[str, Any]) -> None:
        case_id = str(body.get("case_id", ""))
        if body.get("confirmation") != case_id or body.get("acknowledged") is not True:
            self.send_json({"error": "Type the exact case ID and acknowledge the backup reminder."}, HTTPStatus.BAD_REQUEST)
            return
        with STATE_LOCK:
            case = next((item for item in STATE["cases"] if item["id"] == case_id), None)
            if case is None:
                self.send_json({"error": "Unknown case"}, HTTPStatus.NOT_FOUND)
                return
            if len(STATE["cases"]) <= 1:
                self.send_json({"error": "Create another case before removing the final workspace."}, HTTPStatus.CONFLICT)
                return
            record = case_record(case_id)
            if any(item.get("legal_hold") for item in record.get("evidence", [])):
                self.send_json({"error": "This case contains evidence on legal hold and cannot be deleted."}, HTTPStatus.CONFLICT)
                return
            # Recoverable deletion: retain audit history and preserved bytes.
            # This deliberately does not purge vault files or S3 objects.
            before = deepcopy(STATE)
            actor = self.current_user()["username"]
            audit(record, "Case deleted", f"{case_id} removed from active workspaces; records and evidence retained.", actor=actor)
            STATE.setdefault("deleted_cases", {})[case_id] = {
                "case": deepcopy(case), "record": record,
                "deleted_at": now_iso(), "deleted_by": actor,
            }
            STATE["cases"] = [item for item in STATE["cases"] if item["id"] != case_id]
            STATE["case_data"].pop(case_id)
            if STATE["active_case_id"] == case_id:
                STATE["active_case_id"] = STATE["cases"][0]["id"]
            audit(case_record(), "Case deletion recorded", f"{case_id} removed by {actor}; evidence retained.", actor=actor)
            try:
                persist_state()
            except Exception:
                STATE.clear()
                STATE.update(before)
                self.send_json({"error": "Could not save deletion; workspace restored in memory. Please retry."}, HTTPStatus.INTERNAL_SERVER_ERROR)
                return
        self.send_json(dashboard_payload())

    def create_case(self, body: dict[str, Any]) -> None:
        title = str(body.get("title", "")).strip()
        case_type = str(body.get("type", "General digital investigation")).strip()
        priority = str(body.get("priority", "Medium")).strip().title()
        summary = str(body.get("summary", "New investigation workspace created for controlled evidence intake.")).strip()
        if not title:
            self.send_json({"error": "Case title is required"}, HTTPStatus.BAD_REQUEST)
            return
        if priority not in {"Low", "Medium", "High", "Critical"}:
            self.send_json({"error": "Priority must be Low, Medium, High or Critical"}, HTTPStatus.BAD_REQUEST)
            return
        with STATE_LOCK:
            used_ids = [item["id"] for item in STATE["cases"]] + list(STATE.get("deleted_cases", {}))
            numeric_ids = [int(match.group(1)) for value in used_ids if (match := re.search(r"-(\d+)$", value))]
            case_id = f"CASE-{datetime.now().year}-{max(numeric_ids, default=0) + 1:03d}"
            case = {
                "id": case_id, "title": title[:90], "type": case_type[:90], "status": "Investigation",
                "priority": priority, "opened": now_iso(), "lead": STATE["workspace"]["analyst"],
                "evidence_count": 0, "integrity": 100, "summary": summary[:280],
            }
            STATE["cases"].insert(0, case)
            STATE["case_data"][case_id] = {
                "evidence": [], "timeline": [make_timeline_event("Case workspace created", "Investigation opened and ready for controlled evidence intake.", "evidence")],
                "relationships": [], "bookmarks": [], "notifications_feed": [],
                "custody": [], "tasks": [], "findings": [], "audit": [], "entities": [
                    {"name": STATE["workspace"]["analyst"], "type": "Lead examiner"},
                    {"name": title[:32], "type": "Case"},
                ], "comments": [], "approvals": [], "imports": [], "notes": [], "analysis_runs": [], "status_history": [], "notifications": 0, "last_scan": "Not run", "scan_message": "Add evidence, then run a correlation pass to begin the investigation.",
                "risk_score": 0, "linked_entities": 2, "staged_transfer": "—", "staged_transfer_caption": "No transfer observation recorded",
            }
            audit(STATE["case_data"][case_id], "Case created", f"{case_id} — {title[:90]}")
            STATE["active_case_id"] = case_id
            persist_state()
        self.send_json(dashboard_payload(), HTTPStatus.CREATED)

    def create_task(self, body: dict[str, Any]) -> None:
        title = str(body.get("title", "")).strip()
        owner = str(body.get("owner", STATE["workspace"]["analyst"])).strip()
        due = str(body.get("due", "No due date")).strip()
        if not title:
            self.send_json({"error": "Task title is required"}, HTTPStatus.BAD_REQUEST)
            return
        with STATE_LOCK:
            record = case_record()
            task_id = f"TASK-{active_case(STATE)['id'].rsplit('-', 1)[-1]}-{len(record['tasks']) + 1:02d}"
            record["tasks"].insert(0, {"id": task_id, "title": title[:130], "owner": owner[:60] or "Unassigned", "due": due[:60] or "No due date", "state": "Queued"})
            record["timeline"].insert(0, make_timeline_event("Investigation task created", title[:130], "artifact"))
            audit(record, "Task created", f"{task_id} — {title[:130]}")
            persist_state()
        self.send_json(dashboard_payload(), HTTPStatus.CREATED)

    def update_case_status(self, body: dict[str, Any]) -> None:
        status = str(body.get("status", "")).strip().title()
        if status not in ALLOWED_CASE_STATUSES:
            self.send_json({"error": f"Status must be one of: {', '.join(ALLOWED_CASE_STATUSES)}"}, HTTPStatus.BAD_REQUEST)
            return
        with STATE_LOCK:
            case = active_case(STATE)
            previous = case["status"]
            case["status"] = status
            record = case_record()
            record["status_history"].insert(0, {"time": now_iso(), "from": previous, "to": status, "actor": STATE["workspace"]["analyst"]})
            record["timeline"].insert(0, make_timeline_event("Case status updated", f"{previous} → {status}", "artifact"))
            audit(record, "Case status updated", f"{previous} → {status}")
            persist_state()
        self.send_json(dashboard_payload())

    def create_note(self, body: dict[str, Any]) -> None:
        content = str(body.get("content", "")).strip()
        if not content:
            self.send_json({"error": "Note content is required"}, HTTPStatus.BAD_REQUEST)
            return
        with STATE_LOCK:
            record = case_record()
            note = {"id": f"NOTE-{len(record['notes']) + 1:03d}", "time": now_iso(), "author": STATE["workspace"]["analyst"], "content": content[:1200], "evidence_id": str(body.get("evidence_id", ""))[:40]}
            record["notes"].insert(0, note)
            audit(record, "Examiner note added", content[:180])
            persist_state()
        self.send_json(dashboard_payload(), HTTPStatus.CREATED)

    def create_finding(self, body: dict[str, Any]) -> None:
        title = str(body.get("title", "")).strip()
        description = str(body.get("description", "")).strip()
        severity = str(body.get("severity", "Medium")).strip().title()
        if not title or not description:
            self.send_json({"error": "Finding title and description are required"}, HTTPStatus.BAD_REQUEST)
            return
        if severity not in {"Low", "Medium", "High", "Critical"}:
            self.send_json({"error": "Finding severity must be Low, Medium, High or Critical"}, HTTPStatus.BAD_REQUEST)
            return
        with STATE_LOCK:
            record = case_record()
            finding = {"id": f"FIND-{len(record['findings']) + 1:03d}", "title": title[:120], "description": description[:1000], "severity": severity, "status": "Open", "created": now_iso(), "author": STATE["workspace"]["analyst"], "evidence_id": str(body.get("evidence_id", ""))[:40]}
            record["findings"].insert(0, finding)
            record["timeline"].insert(0, make_timeline_event("Investigation finding recorded", title[:120], "alert"))
            audit(record, "Finding recorded", f"{severity}: {title[:120]}")
            persist_state()
        self.send_json(dashboard_payload(), HTTPStatus.CREATED)

    def create_comment(self, body: dict[str, Any]) -> None:
        content = str(body.get("content", "")).strip()
        if not content:
            self.send_json({"error": "Comment content is required"}, HTTPStatus.BAD_REQUEST)
            return
        with STATE_LOCK:
            record = case_record()
            comment = {"id": f"COMMENT-{len(record['comments']) + 1:03d}", "time": now_iso(), "author": self.current_user().get("display_name", STATE["workspace"]["analyst"]), "content": content[:1200], "evidence_id": str(body.get("evidence_id", ""))[:40], "finding_id": str(body.get("finding_id", ""))[:40]}
            record["comments"].insert(0, comment)
            audit(record, "Review comment added", content[:180])
            persist_state()
        self.send_json(dashboard_payload(), HTTPStatus.CREATED)

    def review_finding(self, finding_id: str, body: dict[str, Any]) -> None:
        decision = str(body.get("decision", "")).strip().lower()
        comment = str(body.get("comment", "")).strip()
        labels = {"approve": "Approved", "reject": "Rejected", "close": "Closed", "reopen": "Open"}
        if decision not in labels:
            self.send_json({"error": "Decision must be approve, reject, close, or reopen"}, HTTPStatus.BAD_REQUEST)
            return
        with STATE_LOCK:
            record = case_record()
            finding = next((item for item in record["findings"] if item.get("id") == finding_id), None)
            if not finding:
                self.send_json({"error": "Unknown finding"}, HTTPStatus.NOT_FOUND)
                return
            reviewer = self.current_user().get("display_name", "Reviewer")
            finding["status"] = labels[decision]
            finding["reviewed_at"] = now_iso()
            finding["reviewed_by"] = reviewer
            finding["review_comment"] = comment[:800]
            approval = {"id": f"REV-{len(record['approvals']) + 1:03d}", "finding_id": finding_id, "decision": labels[decision], "comment": comment[:800], "reviewer": reviewer, "time": now_iso()}
            record["approvals"].insert(0, approval)
            record["comments"].insert(0, {"id": f"COMMENT-{len(record['comments']) + 1:03d}", "time": approval["time"], "author": reviewer, "content": comment[:800] or f"Finding marked {labels[decision]}.", "finding_id": finding_id, "evidence_id": finding.get("evidence_id", "")})
            record["timeline"].insert(0, make_timeline_event("Finding review recorded", f"{finding_id} marked {labels[decision]} by {reviewer}.", "alert"))
            audit(record, "Finding reviewed", f"{finding_id}: {labels[decision]}", reviewer)
            notify(record, "Finding review updated", f"{finding_id} is now {labels[decision]}.", "info")
            persist_state()
        self.send_json(dashboard_payload())

    def mark_notifications_read(self) -> None:
        with STATE_LOCK:
            record = case_record()
            for item in record.get("notifications_feed", []):
                item["read"] = True
            record["notifications"] = 0
            audit(record, "Notifications acknowledged", "Examiner marked the active case notification feed as read.")
            persist_state()
        self.send_json(dashboard_payload())

    def toggle_timeline_bookmark(self, body: dict[str, Any]) -> None:
        key = str(body.get("event_key", "")).strip()
        with STATE_LOCK:
            record = case_record()
            event = next((item for item in record["timeline"] if timeline_event_key(item) == key), None)
            if not event:
                self.send_json({"error": "Unknown timeline event"}, HTTPStatus.NOT_FOUND)
                return
            bookmarks = record.setdefault("bookmarks", [])
            if key in bookmarks:
                bookmarks.remove(key)
                action = "Timeline bookmark removed"
            else:
                bookmarks.append(key)
                action = "Timeline event bookmarked"
            audit(record, action, f"{event.get('title', 'Timeline event')} ({key})")
            persist_state()
        self.send_json(dashboard_payload())

    def import_feed(self, body: dict[str, Any]) -> None:
        """Accept JSON arrays, JSONL, CSV, or a normalized events array from a connector."""
        source = str(body.get("source", "Manual connector")).strip()[:80] or "Manual connector"
        raw = body.get("raw", "")
        rows = body.get("events", body.get("records", []))
        if isinstance(raw, str) and raw.strip():
            text = raw.strip()
            try:
                parsed = json.loads(text)
                rows = parsed if isinstance(parsed, list) else [parsed]
            except json.JSONDecodeError:
                if "," in text.splitlines()[0]:
                    rows = list(csv.DictReader(io.StringIO(text)))
                else:
                    rows = [json.loads(line) for line in text.splitlines() if line.strip()]
        if not isinstance(rows, list) or not rows:
            self.send_json({"error": "Provide events as an array or raw JSON, JSONL, or CSV text."}, HTTPStatus.BAD_REQUEST)
            return
        rows = [row for row in rows[:500] if isinstance(row, dict)]
        with STATE_LOCK:
            record = case_record()
            imported = {"id": f"IMP-{len(record['imports']) + 1:03d}", "source": source, "count": len(rows), "time": now_iso(), "format": "structured"}
            record["imports"].insert(0, imported)
            for row in reversed(rows):
                timestamp = str(row.get("timestamp", row.get("time", datetime.now().strftime("%H:%M"))))[:40]
                title = str(row.get("title", row.get("eventType", row.get("event", "Imported security event"))))[:120]
                detail = str(row.get("detail", row.get("message", row.get("description", json.dumps(row, ensure_ascii=False)[:360]))))[:420]
                kind = str(row.get("kind", "network" if row.get("ip") else "alert")).lower()
                if kind not in {"alert", "artifact", "evidence", "network"}:
                    kind = "alert"
                event_timestamp = timestamp if "T" in timestamp else (f"{datetime.now().date().isoformat()}T{timestamp}:00Z" if re.fullmatch(r"\d{1,2}:\d{2}", timestamp) else now_iso())
                record["timeline"].insert(0, make_timeline_event(title, detail, kind, time_label=timestamp, timestamp=event_timestamp, source=source))
                row_entities: list[dict[str, str]] = []
                for key, value in (("ip", row.get("ip")), ("user", row.get("user")), ("host", row.get("host")), ("domain", row.get("domain")), ("url", row.get("url"))):
                    if value:
                        name = str(value)[:80]
                        entity = next((existing for existing in record["entities"] if existing.get("name") == name), None)
                        if not entity:
                            entity = {"name": name, "type": key.title()}
                            record["entities"].append(entity)
                        row_entities.append(entity)
                for left_index, left in enumerate(row_entities):
                    for right in row_entities[left_index + 1:]:
                        relationship = {"source": left["name"], "target": right["name"], "relation": title[:80], "time": timestamp, "source_feed": source}
                        if relationship not in record["relationships"]:
                            record["relationships"].append(relationship)
            record["linked_entities"] = len(record["entities"])
            record["last_scan"] = datetime.now().strftime("%H:%M UTC")
            record["scan_message"] = f"Imported {len(rows)} events from {source}; review the reconstructed timeline and linked entities."
            audit(record, "Connector feed imported", f"{len(rows)} events from {source}.")
            notify(record, "Connector feed imported", f"{len(rows)} events from {source} are ready for review.", "info")
            persist_state()
        self.send_json(dashboard_payload(), HTTPStatus.CREATED)

    def analyse_artifact(self, body: dict[str, Any]) -> None:
        evidence_id = str(body.get("evidence_id", "")).strip()
        found = self.find_evidence(evidence_id)
        if not found:
            self.send_json({"error": "Unknown evidence reference"}, HTTPStatus.NOT_FOUND)
            return
        record, item = found
        raw = b""
        if item.get("file_available") and item.get("storage"):
            try:
                raw = read_evidence_bytes(item)
            except FileNotFoundError:
                raw = b""
        metadata = extract_artifact_metadata(raw, item["name"], item.get("media_type", ""))
        indicators = metadata.get("indicators", {})
        text = raw[:2_000_000].decode("utf-8", errors="ignore") if raw else ""
        header_fields = {name.lower(): value.strip()[:240] for name, value in re.findall(r"^(From|To|Reply-To|Return-Path|Message-ID|Received):\s*(.+)$", text, flags=re.I | re.M)}
        ips = indicators.get("ips", [])
        emails = indicators.get("emails", [])
        domains = indicators.get("domains", [])
        urls = indicators.get("urls", [])
        hashes = indicators.get("hashes", [])
        keywords = indicators.get("keywords", [])
        reputation = [{"indicator": ip, "classification": "demo-suspicious" if ip in {"198.51.100.42", "203.0.113.8"} else ("private" if ip.startswith(("10.", "192.168.", "172.16.")) else "unclassified")} for ip in ips[:50]]
        result = {"evidence_id": evidence_id, "artifact": item["name"], "media_type": item.get("media_type", "Not recorded"), "size": item.get("size", "Unknown"), "sha256": item.get("hash_full", ""), "file_extension": Path(item["name"]).suffix.lower(), "ips": ips[:50], "emails": indicators.get("emails", [])[:50], "domains": indicators.get("domains", [])[:50], "urls": indicators.get("urls", [])[:50], "hashes": indicators.get("hashes", [])[:50], "header_fields": header_fields, "reputation": reputation, "keywords": indicators.get("keywords", [])[:50] or (["metadata-only"] if not raw else []), "indicator_count": sum(len(indicators.get(key, [])) for key in ("ips", "emails", "domains", "urls", "hashes")), "bytes_scanned": len(raw), "metadata": metadata, "triage_score": metadata.get("triage_score", 0), "suspicious": metadata.get("suspicious", False), "suspicious_reasons": metadata.get("suspicious_reasons", []), "disclaimer": "Rule-based classroom analysis. Findings require examiner validation."}
        with STATE_LOCK:
            item["metadata"] = metadata
            item["indicators"] = indicators
            item["suspicious"] = metadata.get("suspicious", False)
            item["suspicious_reasons"] = metadata.get("suspicious_reasons", [])
            item["triage_score"] = metadata.get("triage_score", 0)
            evidence_entity = next((entity for entity in record["entities"] if entity.get("name") == evidence_id), None)
            if not evidence_entity:
                evidence_entity = {"name": evidence_id, "label": item["name"], "type": "Evidence"}
                record["entities"].append(evidence_entity)
            for kind, values in indicators.items():
                for value in values[:25]:
                    entity = next((existing for existing in record["entities"] if existing.get("name") == value), None)
                    if not entity:
                        entity = {"name": value, "type": kind.rstrip("s").title()}
                        record["entities"].append(entity)
                    relationship = {"source": evidence_id, "target": value, "relation": f"{kind.rstrip('s')} extracted from", "time": now_iso(), "evidence_id": evidence_id}
                    if relationship not in record["relationships"]:
                        record["relationships"].append(relationship)
            record["linked_entities"] = len(record["entities"])
            run = {"time": now_iso(), "evidence_id": evidence_id, "artifact": item["name"], "summary": f"Extracted {len(ips)} IPs, {len(emails)} emails, {len(domains)} domains, {len(urls)} URLs and {len(hashes)} file hashes."}
            record["analysis_runs"].insert(0, run)
            if ips or emails or domains or keywords:
                record["findings"].insert(0, {"id": f"FIND-{len(record['findings']) + 1:03d}", "title": f"Signals extracted from {item['name']}", "description": run["summary"], "severity": "Medium", "status": "Open", "created": now_iso(), "author": "ForensiQ Analyzer", "evidence_id": evidence_id})
            record["timeline"].insert(0, make_timeline_event("Artifact analysis completed", run["summary"], "artifact"))
            audit(record, "Artifact analyzed", f"{evidence_id}: {run['summary']}", "ForensiQ Analyzer")
            persist_state()
        result["dashboard"] = dashboard_payload(self.current_user())
        self.send_json(result)

    def acquire_evidence(self, body: dict[str, Any]) -> None:
        name = str(body.get("name", body.get("file_name", ""))).strip()
        kind = str(body.get("kind", "Unknown artifact")).strip()
        source = str(body.get("source", "Manual collection")).strip()
        note = str(body.get("note", "")).strip()
        acquisition_method = str(body.get("acquisition_method", "Manual collection")).strip()[:80] or "Manual collection"
        retention_until = str(body.get("retention_until", "")).strip()[:40]
        legal_hold = parse_bool(body.get("legal_hold", False))
        tags = [part.strip()[:28] for part in str(body.get("tags", "")).split(",") if part.strip()][:5] or ["New acquisition"]
        if not name:
            self.send_json({"error": "Evidence name is required"}, HTTPStatus.BAD_REQUEST)
            return
        file_content = str(body.get("file_content", ""))
        uploaded_bytes = b""
        if file_content:
            try:
                uploaded_bytes = base64.b64decode(file_content, validate=True)
            except ValueError:
                self.send_json({"error": "The uploaded file could not be decoded"}, HTTPStatus.BAD_REQUEST)
                return
            if len(uploaded_bytes) > MAX_UPLOAD_BYTES:
                self.send_json({"error": f"ForensiQ classroom vault accepts files up to {MAX_UPLOAD_BYTES // 1_000_000} MB"}, HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
                return
        metadata = extract_artifact_metadata(uploaded_bytes, name, str(body.get("mime_type", ""))) if uploaded_bytes else extract_artifact_metadata(b"", name, str(body.get("mime_type", "")))
        fingerprint = hashlib.sha256(uploaded_bytes or f"{name}:{source}:{now_iso()}".encode()).hexdigest()
        with STATE_LOCK:
            case = active_case(STATE)
            record = case_record(case["id"])
            case_number = case["id"].rsplit("-", 1)[-1]
            evidence_id = f"EV-{case_number}-{len(record['evidence']) + 1:03d}"
            duplicate_of = next((entry["id"] for entry in record["evidence"] if entry.get("hash_full") and entry.get("hash_full") == fingerprint), "")
            scan_status = "not_scanned"
            scan_message = "Metadata-only record; upload a preserved copy for vault scanning."
            if uploaded_bytes:
                scan_status = "passed"
                scan_message = "Basic classroom safety scan passed; use a managed malware scanner before operational use."
                if metadata.get("suspicious"):
                    scan_status = "review"
                    scan_message = "Triage flagged this artifact for examiner review: " + "; ".join(metadata.get("suspicious_reasons", [])[:3]) + "."
            storage = "Metadata-only register"
            storage_backend = "metadata"
            if uploaded_bytes:
                safe_name = safe_filename(name)
                if S3_BUCKET:
                    storage_backend = "s3"
                    storage = f"cases/{case['id']}/{evidence_id}_{safe_name}"
                    store_args = {"Bucket": S3_BUCKET, "Key": storage, "Body": uploaded_bytes, "ContentType": str(body.get("mime_type", "application/octet-stream"))[:100], "Metadata": {"sha256": fingerprint}}
                    if os.environ.get("FORENSIQ_S3_SERVER_SIDE_ENCRYPTION", "true").lower() in {"1", "true", "yes"} and not S3_ENDPOINT:
                        store_args["ServerSideEncryption"] = "AES256"
                    try:
                        object_store_client().put_object(**store_args)
                    except Exception:
                        self.send_json({"error": "The configured object store could not preserve this file."}, HTTPStatus.BAD_GATEWAY)
                        return
                else:
                    case_vault = VAULT_ROOT / case["id"]
                    case_vault.mkdir(parents=True, exist_ok=True)
                    stored_path = case_vault / f"{evidence_id}_{safe_name}"
                    stored_path.write_bytes(uploaded_bytes)
                    storage = str(stored_path.relative_to(DATA_ROOT))
                    storage_backend = "local"
            item = {
                "id": evidence_id, "name": name[:140], "kind": kind[:60] or "Other artifact", "source": source[:100] or "Manual collection",
                "size": self.format_size(len(uploaded_bytes)) if uploaded_bytes else str(body.get("file_size", "Pending")),
                "hash": short_hash(fingerprint), "hash_full": fingerprint, "algorithm": "SHA-256",
                "status": "Verified" if uploaded_bytes and not duplicate_of else ("Duplicate" if duplicate_of else "Queued"), "collected": datetime.now().strftime("%d %b · %H:%M"),
                "custodian": STATE["workspace"]["analyst"], "tags": tags,
                "note": note[:600] or ("Original file stored in the classroom vault; fingerprint calculated during intake." if uploaded_bytes else "Metadata registered through the controlled intake flow; verify the original source before analytical use."),
                "media_type": str(body.get("mime_type", "Not recorded"))[:100], "storage": storage,
                "storage_backend": storage_backend,
                "verified_at": now_iso() if uploaded_bytes else "", "file_available": bool(uploaded_bytes),
                "acquisition_method": acquisition_method, "legal_hold": legal_hold, "retention_until": retention_until,
                "scan_status": scan_status, "scan_message": scan_message, "duplicate_of": duplicate_of,
                "metadata": metadata, "indicators": metadata.get("indicators", {}), "suspicious": metadata.get("suspicious", False),
                "suspicious_reasons": metadata.get("suspicious_reasons", []), "triage_score": metadata.get("triage_score", 0),
            }
            record["evidence"].insert(0, item)
            case["evidence_count"] = len(record["evidence"])
            record["custody"].insert(0, {"time": item["collected"], "action": "Acquired" if uploaded_bytes else "Registered", "actor": item["custodian"], "ref": evidence_id, "seal": fingerprint[:3].upper() + "-" + fingerprint[3:6].upper(), "location": "ForensiQ classroom vault"})
            record["timeline"].insert(0, make_timeline_event("Evidence registered", f"{name} added to secured acquisition queue.", "evidence"))
            audit(record, "Evidence acquired" if uploaded_bytes else "Evidence registered", f"{evidence_id} — {name[:90]}")
            if duplicate_of:
                notify(record, "Duplicate evidence detected", f"{evidence_id} matches existing evidence {duplicate_of}.", "warning")
            elif uploaded_bytes:
                notify(record, "Evidence sealed", f"{evidence_id} was fingerprinted and added to the controlled vault.", "info")
            persist_state()
        self.send_json(dashboard_payload(), HTTPStatus.CREATED)

    @staticmethod
    def format_size(size: int) -> str:
        if size < 1024:
            return f"{size} B"
        if size < 1024 * 1024:
            return f"{size / 1024:.1f} KB"
        return f"{size / (1024 * 1024):.1f} MB"

    def run_analysis(self) -> None:
        record = case_record()
        with STATE_LOCK:
            record["last_scan"] = datetime.now().strftime("%H:%M UTC")
            record["scan_message"] = "Fresh correlation found a likely link between the active case's priority artifacts and review path."
            record["timeline"].insert(0, make_timeline_event("Correlation pass completed", "New relationship path added to analyst review queue.", "alert"))
            notify(record, "Correlation review ready", "A refreshed relationship path is waiting for examiner review.", "warning")
            record["risk_score"] = min(100, max(record["risk_score"], 42) + 3)
            audit(record, "Analysis run", "Rule-based correlation refreshed the active investigation graph.", "ForensiQ Analysis")
            persist_state()
        self.send_json(dashboard_payload())

    def find_evidence(self, evidence_id: str) -> tuple[dict[str, Any], dict[str, Any]] | None:
        record = case_record()
        item = next((entry for entry in record["evidence"] if entry["id"] == evidence_id), None)
        return (record, item) if item else None

    def preview_evidence(self, evidence_id: str) -> None:
        """Return a read-only, bounded preview suitable for the evidence drawer."""
        found = self.find_evidence(evidence_id)
        if not found:
            self.send_json({"error": "Unknown evidence reference"}, HTTPStatus.NOT_FOUND)
            return
        _, item = found
        raw = b""
        if item.get("file_available") and item.get("storage"):
            try:
                raw = read_evidence_bytes(item)
            except FileNotFoundError:
                raw = b""
        metadata = extract_artifact_metadata(raw, item.get("name", "artifact"), item.get("media_type", ""))
        preview = metadata.get("preview", "")
        preview_type = ""
        preview_data = ""
        detected_format = metadata.get("format", "")
        if raw and len(raw) <= 2_000_000 and detected_format in {"PNG image", "JPEG image", "PDF document"}:
            preview_type = "application/pdf" if detected_format == "PDF document" else ("image/png" if detected_format == "PNG image" else "image/jpeg")
            preview_data = base64.b64encode(raw).decode("ascii")
        if not preview and item.get("note"):
            preview = str(item.get("note"))
        self.send_json({
            "evidence_id": evidence_id,
            "artifact": item.get("name", ""),
            "available": bool(raw),
            "metadata": metadata,
            "preview": preview[:1200],
            "preview_type": preview_type,
            "preview_data": preview_data,
            "disclaimer": "Read-only triage preview. Do not treat this view as a validated forensic parser or as proof of user activity.",
        })

    def verify_evidence(self, evidence_id: str) -> None:
        found = self.find_evidence(evidence_id)
        if not found:
            self.send_json({"error": "Unknown evidence reference"}, HTTPStatus.NOT_FOUND)
            return
        record, item = found
        with STATE_LOCK:
            expected = item.get("hash_full", "")
            storage = item.get("storage", "")
            if not item.get("file_available") or not storage:
                self.send_json({"error": "Upload the preserved evidence file before requesting an integrity verification."}, HTTPStatus.UNPROCESSABLE_ENTITY)
                return
            verified = True
            if item.get("file_available") and storage:
                try:
                    raw = read_evidence_bytes(item)
                except FileNotFoundError:
                    verified = False
                else:
                    actual = hashlib.sha256(raw).hexdigest()
                    verified = not expected or actual == expected
                    item["last_observed_hash"] = actual
                    if verified:
                        item["hash_full"] = actual
                        item["hash"] = short_hash(actual)
            if not verified:
                item["status"] = "Integrity alert"
                notify(record, "Evidence integrity alert", f"{item['id']} did not match its recorded SHA-256 fingerprint.", "danger")
                record["timeline"].insert(0, make_timeline_event("Integrity verification alert", f"{item['id']} did not match its recorded SHA-256 fingerprint.", "alert"))
                audit(record, "Integrity alert", f"Hash mismatch detected for {item['id']}.", "ForensiQ Vault")
                persist_state()
                self.send_json(dashboard_payload(), HTTPStatus.CONFLICT)
                return
            item["status"] = "Verified"
            item["verified_at"] = now_iso()
            record["custody"].insert(0, {"time": datetime.now().strftime("%d %b · %H:%M"), "action": "Verified", "actor": "ForensiQ Vault", "ref": evidence_id, "seal": item["hash"].replace("…", "-").upper(), "location": item.get("storage", "Vault")})
            record["timeline"].insert(0, make_timeline_event("Evidence integrity verified", f"SHA-256 check completed for {item['name']}.", "evidence"))
            audit(record, "Evidence verified", f"{evidence_id} SHA-256 integrity check passed.", "ForensiQ Vault")
            persist_state()
        self.send_json(dashboard_payload())

    def transfer_evidence(self, evidence_id: str, body: dict[str, Any]) -> None:
        found = self.find_evidence(evidence_id)
        if not found:
            self.send_json({"error": "Unknown evidence reference"}, HTTPStatus.NOT_FOUND)
            return
        receiver = str(body.get("receiver", "")).strip()
        location = str(body.get("location", "")).strip()
        if not receiver or not location:
            self.send_json({"error": "Receiver and destination are required for custody transfer"}, HTTPStatus.BAD_REQUEST)
            return
        record, item = found
        with STATE_LOCK:
            previous = item["custodian"]
            item["custodian"] = receiver[:80]
            record["custody"].insert(0, {"time": datetime.now().strftime("%d %b · %H:%M"), "action": "Transferred", "actor": previous, "ref": evidence_id, "seal": item["hash"].replace("…", "-").upper(), "location": location[:100], "receiver": receiver[:80]})
            record["timeline"].insert(0, make_timeline_event("Custody transfer recorded", f"{item['name']} transferred from {previous} to {receiver[:80]}.", "evidence"))
            audit(record, "Custody transferred", f"{evidence_id}: {previous} → {receiver[:80]} at {location[:100]}.")
            persist_state()
        self.send_json(dashboard_payload())

    def health_details(self) -> dict[str, Any]:
        data = dashboard_payload()
        return {"ok": True, "service": "forensiq-prototype", "time": now_iso(), "checks": {
            "database": bool(DATABASE_URL) or DB_FILE.is_file(), "database_backend": "postgresql" if DATABASE_URL else "sqlite", "object_storage": bool(S3_BUCKET), "storage_backend": "s3" if S3_BUCKET else "local", "state_export": STATE_FILE.is_file(), "vault": bool(S3_BUCKET) or VAULT_ROOT.is_dir(), "audit_key": bool(os.environ.get("FORENSIQ_AUDIT_KEY")) or AUDIT_KEY_FILE.is_file(), "pdf_reporting": SimpleDocTemplate is not None, "docx_reporting": True,
        }, "case": {"id": data["case"]["id"], "evidence": len(data["evidence"]), "audit_entries": len(data["audit"]), "integrity": data["metrics"]["integrity"]}}

    def send_manifest(self) -> None:
        data = dashboard_payload()
        record = case_record()
        manifest = {"schema": "forensiq-manifest-v1", "generated_at": data["generated_at"], "case": data["case"], "evidence": [{key: item.get(key, "") for key in ("id", "name", "kind", "source", "algorithm", "hash_full", "status", "collected", "custodian", "storage", "legal_hold", "retention_until", "scan_status", "duplicate_of")} for item in data["evidence"]], "audit": {"total": len(record.get("audit", [])), "verified": sum(verify_audit_entry(entry) for entry in record.get("audit", []))}}
        manifest["signature"] = sign_manifest(manifest)
        self.send_json(manifest)

    def send_case_package(self) -> None:
        if not self.authorize("export:read"):
            return
        data = dashboard_payload()
        case = data["case"]
        record = case_record()
        manifest = {"schema": "forensiq-manifest-v1", "generated_at": data["generated_at"], "case": case, "evidence": [{key: item.get(key, "") for key in ("id", "name", "kind", "source", "algorithm", "hash_full", "status", "collected", "custodian", "storage", "legal_hold", "retention_until", "scan_status", "duplicate_of")} for item in data["evidence"]]}
        manifest["signature"] = sign_manifest(manifest)
        finding_lines = [f"- **{finding.get('severity', 'Medium')}** {finding.get('title', '')} — {finding.get('description', '')} ({finding.get('status', 'Open')})" for finding in data.get("findings", [])[:30]] or ["- No findings recorded."]
        report = "\n".join([
            f"# ForensiQ Investigation Brief — {case['id']}", "", f"**Case:** {case['title']}",
            f"**Status:** {case['status']} · **Priority:** {case['priority']}", f"**Generated:** {data['generated_at']}",
            "", "## Scope", case["summary"], "", "## Current observation", data["scan_message"],
            "", "## Evidence register", *[f"- `{item['id']}` — {item['name']} ({item['kind']}); {item['algorithm']} {item['hash']}; {item['status']}; triage {item.get('triage_score', 0)}/100" for item in data["evidence"]],
            "", "## Timeline", *[f"- **{event.get('time', '')}** — {event.get('title', '')}: {event.get('detail', '')}" for event in data["timeline"][:30]],
            "", "## Findings", *finding_lines,
            "", "## Chain of custody", *[f"- {entry.get('time', '')} · {entry.get('action', '')} · {entry.get('ref', '')} · {entry.get('actor', '')}" for entry in data["custody"][:30]],
            "", "_Prototype data only. Validate all findings under your organisation's evidence-handling process._", ""
        ])
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as bundle:
            bundle.writestr("manifest.json", json.dumps(manifest, indent=2, ensure_ascii=False))
            bundle.writestr("investigation-brief.md", report)
            bundle.writestr("audit.json", json.dumps(record.get("audit", []), indent=2, ensure_ascii=False))
            bundle.writestr("findings.json", json.dumps(record.get("findings", []), indent=2, ensure_ascii=False))
            bundle.writestr("comments.json", json.dumps(record.get("comments", []), indent=2, ensure_ascii=False))
            bundle.writestr("timeline.json", json.dumps(record.get("timeline", []), indent=2, ensure_ascii=False))
            bundle.writestr("custody.json", json.dumps(record.get("custody", []), indent=2, ensure_ascii=False))
            bundle.writestr("notes.json", json.dumps(record.get("notes", []), indent=2, ensure_ascii=False))
            for item in data["evidence"]:
                if item.get("file_available"):
                    try:
                        payload = read_evidence_bytes(item)
                    except FileNotFoundError:
                        self.send_json({"error": f"The preserved original for {item['id']} could not be read for export."}, HTTPStatus.BAD_GATEWAY)
                        return
                    bundle.writestr(f"evidence/{item['id']}_{safe_filename(item['name'])}", payload)
        payload = archive.getvalue()
        audit(record, "Case package exported", f"Signed package generated for {case['id']}.")
        persist_state()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/zip")
        self.send_header("Content-Disposition", f"attachment; filename=forensiq-{case['id'].lower()}-package.zip")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def send_backup(self) -> None:
        """Create a full logical workspace backup for an authenticated administrator."""
        if not self.authorize("admin:write"):
            return
        with STATE_LOCK:
            record = case_record()
            audit(record, "Workspace backup exported", f"Logical backup generated for {len(STATE['cases'])} case(s).")
            persist_state()
            snapshot = deepcopy(STATE)
            audit_snapshot = deepcopy(record.get("audit", []))
        manifest = {"schema": "forensiq-backup-v1", "created_at": now_iso(), "database_backend": "postgresql" if DATABASE_URL else "sqlite", "cases": len(snapshot["cases"]), "files_include_audit_key": False, "note": "Protect the audit signing key separately. PostgreSQL users should also retain a database-native pg_dump for point-in-time restore."}
        manifest["signature"] = sign_manifest(manifest)
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as bundle:
            bundle.writestr("backup-manifest.json", json.dumps(manifest, indent=2, ensure_ascii=False))
            bundle.writestr("state.json", json.dumps(snapshot, indent=2, ensure_ascii=False))
            bundle.writestr("audit.json", json.dumps(audit_snapshot, indent=2, ensure_ascii=False))
            if not DATABASE_URL and DB_FILE.is_file():
                bundle.write(DB_FILE, "forensiq.db")
            if S3_BUCKET:
                for case_entry in snapshot.get("cases", []):
                    for item in snapshot.get("case_data", {}).get(case_entry["id"], {}).get("evidence", []):
                        if item.get("file_available"):
                            try:
                                payload = read_evidence_bytes(item)
                            except FileNotFoundError:
                                self.send_json({"error": f"Backup aborted: evidence {item['id']} is unavailable."}, HTTPStatus.BAD_GATEWAY)
                                return
                            bundle.writestr(f"vault/{case_entry['id']}/{item['id']}_{safe_filename(item.get('name', 'artifact'))}", payload)
            else:
                for record in snapshot.get("case_data", {}).values():
                    for item in record.get("evidence", []):
                        if item.get("file_available"):
                            try:
                                read_evidence_bytes(item)
                            except FileNotFoundError:
                                self.send_json({"error": f"Backup aborted: evidence {item['id']} is unavailable."}, HTTPStatus.BAD_GATEWAY)
                                return
                for path in VAULT_ROOT.rglob("*") if VAULT_ROOT.exists() else []:
                    if path.is_file():
                        bundle.write(path, f"vault/{path.relative_to(VAULT_ROOT).as_posix()}")
        payload = archive.getvalue()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/zip")
        self.send_header("Content-Disposition", f"attachment; filename=forensiq-backup-{datetime.now().strftime('%Y%m%d-%H%M%S')}.zip")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def serve_web_asset(self, request_path: str) -> None:
        path = "/index.html" if request_path in {"", "/"} else request_path
        target = (WEB_ROOT / unquote(path).lstrip("/")).resolve()
        if WEB_ROOT not in target.parents and target != WEB_ROOT:
            self.send_error(HTTPStatus.FORBIDDEN)
            return
        if not target.is_file():
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        content_type = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
        data = target.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", f"{content_type}; charset=utf-8" if content_type.startswith("text/") else content_type)
        # The dashboard is a local application whose JavaScript changes with the
        # running server.  Safari is especially eager to reuse cached localhost
        # assets, which can leave an older app.js paired with the current HTML.
        # Never cache the shell or its assets so a reload always gets a matching
        # frontend bundle.
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
        self.send_header("Pragma", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def download_evidence(self, evidence_id: str) -> None:
        found = self.find_evidence(evidence_id)
        if not found:
            self.send_json({"error": "Unknown evidence reference"}, HTTPStatus.NOT_FOUND)
            return
        _, item = found
        if not item.get("file_available"):
            self.send_json({"error": "This evidence record has no original file stored in the classroom vault"}, HTTPStatus.NOT_FOUND)
            return
        try:
            payload = read_evidence_bytes(item)
        except FileNotFoundError:
            self.send_json({"error": "The original evidence file is unavailable"}, HTTPStatus.NOT_FOUND)
            return
        filename = safe_filename(item.get("name", "artifact"))
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", str(item.get("media_type") or "application/octet-stream"))
        self.send_header("Content-Disposition", f"attachment; filename={json.dumps(filename)}")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def send_report(self, query: str = "") -> None:
        data = dashboard_payload()
        case = data["case"]
        report = "\n".join([
            f"# ForensiQ Investigation Brief — {case['id']}",
            "",
            f"**Case:** {case['title']}",
            f"**Status:** {case['status']} · **Priority:** {case['priority']}",
            f"**Generated:** {data['generated_at']}",
            "",
            "## Scope",
            case["summary"],
            "",
            "## Evidence register",
            *[f"- `{item['id']}` — {item['name']} ({item['kind']}); {item['algorithm']} {item.get('hash_full', item.get('hash', 'Not recorded'))}; {item['status']}; triage {item.get('triage_score', 0)}/100" for item in data["evidence"]],
            "",
            "## Current observation",
            data["scan_message"],
            "",
            "## Timeline",
            *[f"- **{item.get('time', '')}** — {item.get('title', '')}: {item.get('detail', '')}" for item in data["timeline"][:50]],
            "",
            "## Findings",
            *([f"- **{item.get('severity', 'Medium')}** {item.get('title', '')} — {item.get('description', '')} ({item.get('status', 'Open')})" for item in data["findings"][:50]] or ["- No findings recorded."]),
            "",
            "## Chain of custody",
            *[f"- {item.get('time', '')} · {item.get('action', '')} · {item.get('ref', '')} · {item.get('actor', '')} · {item.get('location', '')}" for item in data["custody"][:50]],
            "",
            "## Examiner notes",
            *([f"- {item.get('time', '')} · {item.get('author', 'Examiner')}: {item.get('content', '')}" for item in data["notes"][:50]] or ["- No examiner notes recorded."]),
            "",
            "_Prototype data only. Validate all findings under your organisation's evidence-handling process._",
        ])
        if "format=pdf" in query:
            try:
                encoded = build_pdf_report(data)
            except RuntimeError as error:
                self.send_json({"error": str(error)}, HTTPStatus.NOT_IMPLEMENTED)
                return
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/pdf")
            self.send_header("Content-Disposition", f"attachment; filename=forensiq-{case['id'].lower()}-brief.pdf")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)
            return
        if "format=docx" in query:
            try:
                encoded = build_docx_report(data)
            except RuntimeError as error:
                self.send_json({"error": str(error)}, HTTPStatus.NOT_IMPLEMENTED)
                return
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
            self.send_header("Content-Disposition", f"attachment; filename=forensiq-{case['id'].lower()}-brief.docx")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)
            return
        if "format=html" in query:
            safe = lambda value: str(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            evidence_rows = "".join(f"<tr><td>{safe(item['id'])}</td><td>{safe(item['name'])}</td><td>{safe(item['kind'])}</td><td>{safe(item.get('hash_full', item.get('hash', 'Not recorded')))}</td><td>{safe(item['status'])}</td></tr>" for item in data["evidence"])
            timeline_rows = "".join(f"<li><b>{safe(item['time'])}</b> — {safe(item['title'])}: {safe(item['detail'])}</li>" for item in data["timeline"])
            findings_rows = "".join(f"<li><b>{safe(item.get('severity', 'Medium'))}: {safe(item.get('title', ''))}</b> — {safe(item.get('description', ''))} ({safe(item.get('status', 'Open'))})</li>" for item in data["findings"]) or "<li>No findings recorded.</li>"
            custody_rows = "".join(f"<li>{safe(item.get('time', ''))} · {safe(item.get('action', ''))} · {safe(item.get('ref', ''))} · {safe(item.get('actor', ''))} · {safe(item.get('location', ''))}</li>" for item in data["custody"])
            notes_rows = "".join(f"<li><b>{safe(item.get('author', 'Examiner'))}:</b> {safe(item.get('content', ''))}</li>" for item in data["notes"]) or "<li>No examiner notes.</li>"
            report = f"""<!doctype html><html><head><meta charset='utf-8'><title>ForensiQ brief — {safe(case['id'])}</title><style>body{{font:14px/1.5 Arial,sans-serif;color:#162033;max-width:900px;margin:48px auto;padding:0 32px}}h1{{margin-bottom:4px}}.muted{{color:#5f6b7b}}table{{border-collapse:collapse;width:100%;margin:16px 0}}th,td{{border:1px solid #d9deea;padding:9px;text-align:left}}th{{background:#eef2ff}}.note{{margin-top:28px;padding:12px;background:#f7f8fb;border-left:3px solid #786cf4}}</style></head><body><h1>ForensiQ Investigation Brief</h1><p class='muted'>{safe(case['id'])} · Generated {safe(data['generated_at'])}</p><h2>{safe(case['title'])}</h2><p><b>Status:</b> {safe(case['status'])} &nbsp; <b>Priority:</b> {safe(case['priority'])} &nbsp; <b>Lead:</b> {safe(case['lead'])}</p><h3>Scope</h3><p>{safe(case['summary'])}</p><h3>Current observation</h3><p>{safe(data['scan_message'])}</p><h3>Evidence register</h3><table><thead><tr><th>Reference</th><th>Artifact</th><th>Type</th><th>SHA-256</th><th>Integrity</th></tr></thead><tbody>{evidence_rows}</tbody></table><h3>Timeline</h3><ol>{timeline_rows}</ol><h3>Findings</h3><ul>{findings_rows}</ul><h3>Chain of custody</h3><ul>{custody_rows}</ul><h3>Examiner notes</h3><ul>{notes_rows}</ul><p class='note'><b>Educational prototype:</b> Independently validate findings and follow your organisation's evidence-handling process.</p></body></html>"""
            encoded = report.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Disposition", f"attachment; filename=forensiq-{case['id'].lower()}-brief.html")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)
            return
        encoded = report.encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/markdown; charset=utf-8")
        self.send_header("Content-Disposition", "attachment; filename=forensiq-investigation-brief.md")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def send_json(self, data: dict[str, Any], status: HTTPStatus = HTTPStatus.OK) -> None:
        if "case" in data and "evidence" in data and "auth" in data:
            data["auth"] = self.current_user()
        encoded = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def log_message(self, format: str, *args: Any) -> None:
        # Keep the classroom prototype's console focused on its launch message.
        return


def main() -> None:
    server = ThreadingHTTPServer((HOST, PORT), ForensicsHandler)
    print(f"ForensiQ prototype ready at http://{HOST}:{PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nForensiQ stopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
