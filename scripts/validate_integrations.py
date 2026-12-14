"""Build and validate an isolated Docker/PostgreSQL/S3 stack; no real case data."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--docker-host", help="Optional Docker socket URL (e.g. unix:///path/to/docker.sock)")
    parser.add_argument("--report", type=Path, default=Path("docs/integration-validation.json"))
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    env = dict(os.environ)
    env.update(POSTGRES_PASSWORD=secrets.token_hex(24), FORENSIQ_ADMIN_USERNAME="validation-admin",
        FORENSIQ_ADMIN_PASSWORD=secrets.token_hex(24), FORENSIQ_AUDIT_KEY=secrets.token_hex(32),
        VALIDATION_S3_PASSWORD=secrets.token_hex(24), VALIDATION_RUN_ID=secrets.token_hex(6),
        FORENSIQ_SECURE_COOKIES="false")
    if args.docker_host:
        env["DOCKER_HOST"] = args.docker_host
    project = "forensiq-validation-" + env["VALIDATION_RUN_ID"]
    if shutil.which("docker-compose"):
        compose = ["docker-compose"]
    else:
        compose = ["docker", "compose"]
    compose += ["--project-name", project, "-f", "docker-compose.yml", "-f", "docker-compose.validation.yml"]
    report = {"started_at": datetime.now(timezone.utc).isoformat(), "project": project, "passed": [], "status": "running"}
    started = False

    def run(*arguments, capture=False):
        result = subprocess.run(compose + list(arguments), cwd=root, env=env, text=True,
            stdout=subprocess.PIPE if capture else None, check=False)
        if capture and result.stdout:
            print(result.stdout, flush=True)
        result.check_returncode()
        return result.stdout or ""

    try:
        run("config", "--quiet")
        report["passed"].append("Compose interpolation and configuration validation")
        started = True
        run("up", "--build", "--wait", "--wait-timeout", "240", "forensiq", "backup")
        report["passed"].append("Docker image build and healthy PostgreSQL/app startup")
        output = run("run", "--rm", "--build", "checks", capture=True)
        for line in output.splitlines():
            if line.startswith('{"passed":'):
                report["passed"].extend(json.loads(line)["passed"])
        # Restore a native PostgreSQL dump into a second disposable database.
        native_restore = """set -eu
pg_dump -h database -U forensiq -d forensiq -Fc -f /backups/validation-latest.dump
createdb -h database -U forensiq forensiq_restore
pg_restore -h database -U forensiq -d forensiq_restore --exit-on-error /backups/validation-latest.dump
test "$(psql -h database -U forensiq -d forensiq_restore -Atc 'SELECT count(*) FROM state_snapshots')" -gt 0
tar -tzf /backups/forensiq-files-*.tar.gz >/dev/null
echo 'PASS native PostgreSQL dump/restore and scheduled file backup'
"""
        run("exec", "-T", "backup", "sh", "-c", native_restore)
        report["passed"].append("native PostgreSQL dump/restore and scheduled file backup")
        run("restart", "forensiq")
        run("up", "--wait", "--wait-timeout", "120", "forensiq")
        output = run("run", "--rm", "checks", "python3", "/checks/check_integrations.py", "--persistence-only", capture=True)
        for line in output.splitlines():
            if line.startswith('{"passed":'):
                report["passed"].extend(json.loads(line)["passed"])
        report["status"] = "passed"
    except (subprocess.CalledProcessError, OSError) as error:
        report["status"] = "failed"
        report["error"] = str(error)
        if started:
            subprocess.run(compose + ["logs", "--tail", "60", "forensiq", "database", "object-store", "backup"], cwd=root, env=env, check=False)
        raise
    finally:
        if started:
            # These resources have a random, task-owned project name and contain test data only.
            subprocess.run(compose + ["down", "--volumes", "--remove-orphans"], cwd=root, env=env, check=False)
        report["finished_at"] = datetime.now(timezone.utc).isoformat()
        output_path = args.report if args.report.is_absolute() else root / args.report
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"Validation report: {output_path}", flush=True)


if __name__ == "__main__":
    main()
