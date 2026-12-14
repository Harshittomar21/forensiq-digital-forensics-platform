"""Restore a downloaded workspace backup into a NEW local data directory."""

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import tempfile
import zipfile
import shutil


def restore_backup(backup: Path, destination: Path) -> dict:
    destination = destination.resolve()
    if destination.exists():
        raise ValueError("Choose a new destination directory; existing workspaces cannot be overwritten.")
    with zipfile.ZipFile(backup) as archive:
        entries = archive.infolist()
        if len({entry.filename for entry in entries}) != len(entries):
            raise ValueError("Backup contains duplicate member names.")
        if sum(entry.file_size for entry in entries) > 2_000_000_000:
            raise ValueError("Backup exceeds the 2 GB restore limit.")
        for entry in entries:
            name = PurePosixPath(entry.filename)
            if name.is_absolute() or ".." in name.parts or "\\" in entry.filename:
                raise ValueError("Unsafe backup member path.")
        manifest = json.loads(archive.read("backup-manifest.json"))
        if manifest.get("schema") != "forensiq-backup-v1":
            raise ValueError("Unsupported workspace backup format.")
        state = json.loads(archive.read("state.json"))
        if not isinstance(state.get("cases"), list) or not isinstance(state.get("case_data"), dict):
            raise ValueError("Backup does not contain a valid workspace.")
        destination.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="forensiq-restore-", dir=destination.parent) as temporary:
            staging = Path(temporary)
            file_count = 0
            for case in state["cases"]:
                for item in state["case_data"].get(case["id"], {}).get("evidence", []):
                    if not item.get("file_available"):
                        continue
                    if item.get("storage_backend") == "s3":
                        # Exported S3 objects use the same archive member layout as local files.
                        import re
                        filename = re.sub(r"[^A-Za-z0-9._-]", "_", str(item.get("name", "artifact"))).strip("._")[:120] or "artifact"
                        member = f"vault/{case['id']}/{item['id']}_{filename}"
                    else:
                        member = str(item.get("storage", ""))
                    path = PurePosixPath(member)
                    if path.is_absolute() or ".." in path.parts or not member.startswith("vault/"):
                        raise ValueError("Invalid evidence storage path.")
                    try:
                        payload = archive.read(member)
                    except KeyError as error:
                        raise ValueError(f"Evidence file missing from backup: {item['id']}") from error
                    expected = item.get("hash_full")
                    if not expected or hashlib.sha256(payload).hexdigest() != expected:
                        raise ValueError(f"Evidence fingerprint does not match: {item['id']}")
                    output = staging / member
                    output.parent.mkdir(parents=True, exist_ok=True)
                    output.write_bytes(payload)
                    item.update(storage=member, storage_backend="local")
                    file_count += 1
            (staging / "state.json").write_text(json.dumps(state, indent=2), encoding="utf-8")
            # Leave database snapshots out: they retain the original storage locations.
            # On startup ForensiQ imports state.json and creates a fresh account database.
            (staging / "restore-info.json").write_text(json.dumps({"source_manifest": manifest, "verified_files": file_count}, indent=2), encoding="utf-8")
            shutil.move(str(staging), str(destination))
    return {"destination": str(destination), "cases": len(state["cases"]), "verified_files": file_count}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backup", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(restore_backup(args.backup, args.destination), indent=2))
    except (ValueError, KeyError, OSError, zipfile.BadZipFile) as error:
        parser.exit(1, f"Restore failed: {error}\n")
