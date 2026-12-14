# ForensiQ Digital Forensics Investigation Platform

ForensiQ is a standalone digital-forensics investigation website suitable for a final-year major-project demonstration. Its responsive command center covers case management, controlled evidence intake, SHA-256 integrity verification, chain of custody, timeline reconstruction, entity relationships, examiner/reviewer workflows, signed audit history, bounded artifact preview and rule-based triage, and case reporting.

Run it locally:

```bash
python3 forensics_app.py
```

Then open [http://127.0.0.1:8088](http://127.0.0.1:8088). Every page opening or refresh starts at sign-in. The API also requires a signed-in session; signing out revokes it. The default classroom setup uses fictional seed data, three demo accounts, and local SQLite/file storage. Install optional libraries with `python3 -m pip install -r requirements.txt`.

### Safari troubleshooting

Open the HTTP address above after starting the server; do not open `forensics_web/index.html` by double-clicking it. Safari treats a directly opened file as a `file://` page, so root-relative assets and API requests cannot reach the local application server. The HTML shell now redirects direct file opens to the running server, uses relative versioned asset URLs, and the server disables stale asset caching. If an older tab is still showing an unstyled page, close it and open `http://127.0.0.1:8088` again.

## ForensiQ project features

- Case workspaces: create, switch, and persist investigations with status, priority, scope, lead examiner, risk score, and linked entities.
- Evidence vault: register metadata-only artifacts or upload classroom-safe files up to 15 MB; calculate and display SHA-256 fingerprints; download preserved copies.
- Artifact review: show bounded text/image/PDF previews, parse selected image/document/archive/database metadata, extract indicator candidates, and flag extension/signature mismatches or unusually high entropy for human review. This is deterministic classroom triage, not antivirus or malware analysis.
- Integrity and custody: re-verify stored files, flag hash mismatches, record acquisitions, transfers, destinations, seals, custodians, and verification events.
- Investigation timeline: automatically append evidence, analysis, task, and custody events; filter by date/type and bookmark events into the signed audit history.
- Examiner workflow: add case-specific tasks, assign owners and due notes, and mark tasks complete from the dashboard.
- Examiner collaboration: switch between seeded analyst, reviewer, and administrator roles; update case lifecycle status; record findings and examiner notes; and keep the active identity visible in the workspace.
- Correlation pass: refresh the rule-based review signal, risk score, notifications, and analyst observation without claiming autonomous forensic conclusions.
- Artifact analysis: inspect a preserved file or metadata record with a deterministic extractor for IP addresses, email addresses, domains, and high-signal keywords; results are stored as analysis runs and review findings.
- Reporting: preview a brief in the UI and download Markdown, self-contained HTML, paginated PDF, or DOCX reports with evidence, timeline, findings, custody, and examiner notes. Download signed case packages or an administrator-only full workspace backup.
- Interactive review UI: filter the timeline by event kind, cycle evidence types, switch between table/card evidence views, change pulse ranges, expand the entity register, and search across evidence references, names, types, tags, sources, hashes, and custodians on desktop or mobile.
- Evidence governance: capture acquisition method, retention dates, legal holds, duplicate fingerprints, classroom safety triage, signed case manifests, and downloadable ZIP evidence packages.
- Reviewer workflow: role-aware actions, finding approval/rejection/closure, review comments, notification feed, and connector import of JSON, JSONL, or CSV security events.
- Workspace identity page: switch between lead examiner, peer reviewer, and administrator entities from a full-screen permission-aware sign-in experience (`/#login` also opens it directly).
- Integration and delivery surface: detailed health checks, an OpenAPI document at `/api/openapi.json`, Docker Compose with PostgreSQL and a daily database/file backup job, plus optional S3-compatible evidence storage.

Metadata is stored in `forensiq_data/state.json` and versioned snapshots in `forensiq_data/forensiq.db`; uploaded classroom copies are stored below `forensiq_data/vault/`, and the audit-signing key is stored in `forensiq_data/audit.key`. Generated PDF reports are written to `output/pdf/`. These runtime paths are created on first write and should be excluded from source control for a clean submission.

### Production-style local deployment

For a login-required PostgreSQL demonstration, copy `.env.example` to `.env`, populate every required secret, then run `docker compose up --build`. Generate URL-safe secrets using `openssl rand -hex 32`; set a unique admin username and password. Compose intentionally refuses to start without the database password, administrator credentials, and a private audit-signing key. The example file contains blanks and is ignored by Git once copied to `.env`. Open [http://127.0.0.1:8088](http://127.0.0.1:8088) and sign in with the admin values from `.env`. Set `FORENSIQ_SECURE_COOKIES=true` only when TLS is provided by a trusted reverse proxy.

The Compose backup service waits for the application to be healthy, then writes a daily PostgreSQL dump and a copy of the app data volume to its backup volume. Completed archives are published by renaming temporary `.partial` files; it is a demo backup loop, not point-in-time recovery. The audit-signing key is deliberately excluded from downloaded workspace backups and must be protected separately. Optional S3-compatible storage is configured with `FORENSIQ_S3_*` values.

### Real-service integration validation

With Docker running, execute:

```bash
python3 scripts/validate_integrations.py
```

The isolated test stack builds the application, runs PostgreSQL 16 and a pinned RustFS S3-compatible server, and checks authentication, uploads/downloads, integrity tampering and recovery, artifact analysis, report exports, workspace restoration, native PostgreSQL dump restoration, scheduled file archives, and persistence after restart. It uses generated disposable credentials and port 18088, leaving the normal dashboard on port 8088 unchanged. No AWS credentials are required; AWS-specific IAM, encryption, and deployment configuration are not tested.

For a separate Colima profile on macOS, start it with `colima start forensiq-validation --activate=false --cpus 2 --memory 3 --disk 20 --vm-type vz --ssh-config=false`, then pass `--docker-host unix://$HOME/.colima/forensiq-validation/docker.sock` to the validation script. Stop that profile afterward with `colima stop forensiq-validation`.

The runner removes only its disposable Compose containers and volumes, and saves the result to `docs/integration-validation.json`. CI runs the same integration workflow and uploads that report.

### Optional runtime packages

Install the optional dependencies to enable PDF export, enhanced DOCX styling, EXIF extraction, PostgreSQL, and S3 support. A basic valid DOCX export also works with the Python standard library:

```bash
python3 -m pip install -r requirements.txt
```

Demo identities (local classroom mode only): `analyst / forensiq-demo`, `reviewer / review-demo`, and `admin / admin-demo`. The login page lists enabled users and requires a password. Compose disables these seeded users by default.

### Restore a workspace backup

Sign in as Administrator and download the full workspace backup from Settings. Restore to a new directory:

```bash
python3 forensiq_backup.py /absolute/path/backup.zip /absolute/path/new-forensiq-data
FORENSIQ_DATA_DIR=/absolute/path/new-forensiq-data python3 forensics_app.py
```

The restore utility verifies evidence SHA-256 hashes, rejects unsafe archive paths, and refuses to overwrite an existing directory. Exported S3 evidence is restored to local storage. It restores case records and files, then rebuilds the account database using startup configuration. Copy the original audit.key into the new directory, or supply the original FORENSIQ_AUDIT_KEY, to validate historical audit signatures. Keep that key separate from downloaded backups. The daily Compose volume archive and pg_dump are restored using their native database/volume tools; this utility accepts the downloaded workspace ZIP.

Run the available project checks with:

```bash
node --check forensics_web/app.js
python3 -m py_compile forensics_app.py
python3 -m unittest discover -s forensiq_tests -v
npm test
```

## Demonstration flow

Administrators can remove the active case with **Delete case**. The dialog offers a backup download and requires the exact case ID plus acknowledgement. Deletion removes the workspace from the case selector but retains its records, signed history, and local/S3 evidence internally; it does not securely erase storage. There is no in-app undo. Cases containing legal holds and the final remaining case are protected. Deleted identifiers are not reused.

1. Select an existing case or open **New case**.
2. Use **Acquire evidence** to register an artifact. Select a small file if you want to demonstrate real local SHA-256 verification and download.
3. Open an evidence row to inspect its fingerprint, verify it, or record a custody transfer.
4. Add examiner tasks under **Workflow**, complete one, then open **Audit history** to show the audit trail.
5. Open an evidence row and choose **Analyze artifact** to create an examiner-visible analysis run.
6. Record a finding or case note, update the case status, and open **Audit history** to inspect signed events.
7. Run a correlation pass and preview/download the investigation brief as Markdown, HTML, or PDF.
8. Use **Import feed** to bring in connector-style JSON/JSONL/CSV events, then inspect the new timeline entities.
9. Sign in as `reviewer / review-demo` to approve or reject findings, add review comments, and acknowledge notifications.
10. Download the signed **case package** to receive the manifest, report, audit history, findings, comments, and preserved classroom files.

## API surface

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | `/api/health` | Service health check |
| GET | `/api/dashboard` | Active case, metrics, evidence, timeline, workflow, custody, and audit data |
| GET | `/api/audit` | Active-case audit history |
| GET | `/api/auth/status` | Current local identity and enabled account directory |
| GET | `/api/report` | Download Markdown brief |
| GET | `/api/report?format=html` | Download self-contained HTML brief |
| GET | `/api/report?format=pdf` | Download paginated PDF brief |
| GET | `/api/report?format=docx` | Download editable DOCX brief |
| GET | `/api/export/package` | Download a signed ZIP package with manifest, report, audit, findings, comments, and preserved files |
| GET | `/api/admin/backup` | Download administrator-only logical workspace backup (excludes audit key) |
| GET | `/api/case/manifest` | Read the signed evidence manifest for the active case |
| GET | `/api/health/detailed` | Check database, vault, audit key, and PDF reporting readiness |
| GET | `/api/openapi.json` | Read the self-describing API contract |
| GET | `/api/notifications` | Read the active case notification feed |
| GET | `/api/evidence/:id/download` | Download a preserved classroom copy |
| GET | `/api/evidence/:id/preview` | Read a bounded, read-only artifact preview and triage metadata |
| POST | `/api/cases` | Create and open a case |
| POST | `/api/cases/active` | Switch active case |
| POST | `/api/cases/status` | Move the case through its lifecycle |
| POST | `/api/auth/login` | Sign in with an enabled workspace account |
| POST | `/api/auth/logout` | End the current classroom session |
| POST | `/api/evidence/acquire` | Register metadata or a base64-encoded local file |
| POST | `/api/import` | Import JSON, JSONL, or CSV connector events into the timeline and entity register |
| POST | `/api/evidence/:id/verify` | Recalculate and verify SHA-256 |
| POST | `/api/evidence/:id/transfer` | Record custody transfer |
| POST | `/api/tasks` | Add an examiner task |
| POST | `/api/tasks/:id/complete` | Complete a task |
| POST | `/api/analysis/run` | Run the deterministic correlation pass |
| POST | `/api/analysis/artifact` | Extract rule-based indicators from one evidence item |
| POST | `/api/findings` | Record an examiner finding |
| POST | `/api/findings/:id/review` | Approve, reject, close, or reopen a finding as a reviewer |
| POST | `/api/comments` | Add a case or finding review comment |
| POST | `/api/notifications/read` | Acknowledge active case notifications |
| POST | `/api/notes` | Record an examiner note |

## Academic scope and limitations

ForensiQ demonstrates the software engineering and investigation workflow of a digital-forensics platform; it is not a forensic acquisition tool. Its local accounts/RBAC, HMAC audit signatures, signatures/entropy triage, and backups are classroom controls—not production identity, malware scanning, immutable evidence, or recovery guarantees. Before operational use, validate access controls against institutional policy and add a managed identity provider, tenant isolation, an external immutable audit service, encryption at rest, enforced legal holds/retention, server-side malware scanning, protected signing-key management, tested backup restoration, write-blocker acquisition integrations, and formal forensic validation.

## Existing SentinelPilot demo

The original Node-based SOC prototype remains below, unchanged.

# SentinelPilot AI SOC Analyst

SentinelPilot is a dependency-light MVP for an AI SOC analyst product aimed at SMBs and MSPs. It ingests logs, detects risky activity, explains incidents in plain English, and generates remediation playbooks plus a markdown report.

## What It Does

- Ingests JSONL, JSON arrays, or simple `key=value` logs.
- Detects common SMB security incidents:
  - password spray attempts
  - impossible travel logins
  - MFA disablement
  - privileged role assignment
  - suspicious mailbox forwarding
  - endpoint malware alerts
  - large data downloads
  - after-hours API token or OAuth activity
- Produces analyst-style summaries, confidence scores, MITRE mappings, evidence, and recommended fixes.
- Correlates individual alerts into priority cases with risk scores, SLA guidance, attack paths, timelines, and containment plans.
- Adds an AI analyst layer with a local deterministic model by default and optional OpenAI Responses API analysis when `OPENAI_API_KEY` is set.
- Builds a local external-source watchlist from observed IPs, users, countries, event volume, and known demo indicators.
- Shows detection coverage, connector readiness, and next-best actions for the operator.
- Tracks a customer workspace profile, pilot goal, sales stage, approval mode, audit trail, and startup-readiness checklist.
- Drafts approval-gated remediation plans so the app can recommend action without unsafe autonomy.
- Stores local state in `data/state.json`.
- Runs with Node only. No database or package install is required.

## Startup Positioning

The current product wedge is:

> AI alert triage and approval-gated remediation for SMBs and MSPs that cannot staff a full SOC.

The first paid pilot should focus on Microsoft 365 account compromise:

- detect password spray and impossible travel
- identify MFA disablement and mailbox forwarding
- explain business impact
- create a customer-ready incident report
- draft a response plan that still requires human approval

## Run Locally

```bash
npm start
```

Open:

```text
http://localhost:3000
```

Load the demo data from the dashboard, or paste logs into the intake panel.

## Enable The OpenAI Model

The app runs without any API key using `sentinelpilot-local-v1`. To use a live OpenAI model:

```bash
OPENAI_API_KEY=your_api_key npm start
```

Optional model override:

```bash
OPENAI_API_KEY=your_api_key OPENAI_MODEL=gpt-5-mini npm start
```

The UI will show the active provider in the AI SOC Analyst panel. The backend uses the OpenAI Responses API directly with Node `fetch`, so no SDK package is required.

## Test

```bash
npm test
```

## API

```http
GET /api/summary
GET /api/settings
POST /api/settings
GET /api/audit
GET /api/ai/status
POST /api/ai/analyze
POST /api/remediation-plans
GET /api/incidents
GET /api/cases
GET /api/threat-intel
GET /api/rules
GET /api/logs?limit=100
GET /api/report
POST /api/logs
POST /api/demo
POST /api/reset
POST /api/incidents/:id/status
```

Example ingest payload:

```json
{
  "logs": [
    {
      "timestamp": "2026-05-21T10:05:00Z",
      "provider": "m365",
      "eventType": "login",
      "result": "failure",
      "user": "alex@company.com",
      "ip": "45.83.12.9",
      "country": "NL"
    }
  ]
}
```

You can also post raw JSONL:

```json
{
  "raw": "{\"timestamp\":\"2026-05-21T10:05:00Z\",\"eventType\":\"login\",\"result\":\"failure\",\"user\":\"alex@company.com\",\"ip\":\"45.83.12.9\"}"
}
```

## Product Direction

The next highest-value steps are:

1. Ship Microsoft 365 / Entra ID as the first live connector.
2. Replace local JSON state with tenant-scoped Postgres.
3. Add auth, organizations, roles, and audit-safe user identities.
4. Add tenant-aware baselines so alerts are compared against normal user and company behavior.
5. Add ticketing integrations for MSP workflows: ConnectWise, Autotask, Jira, Linear, and Slack.
6. Add approval-gated remediation actions such as revoke sessions, disable forwarding, open ticket, or quarantine endpoint.
7. Add MSP multi-tenant views, billing, and branded client-ready reporting.

## To Make It A Runnable Startup App

Use this order:

1. Database: Postgres tables for tenants, users, logs, incidents, cases, connectors, remediation plans, and audit events.
2. Workers: background ingestion, detection, enrichment, alert correlation, and report generation.
3. Security: authentication, RBAC, per-tenant isolation, secret storage, rate limits, and data retention controls.
4. First connector: Microsoft Graph for Entra sign-ins, audit logs, mailbox rules, and session revocation.
5. Trust: audit logs, evidence links, model output validation, and human approval before remediation.
6. GTM: MSP design partners first, then compliance-heavy SMB direct sales.
7. Packaging: SMB direct plan, MSP multi-client plan, and compliance-reporting add-on.
