# ForensiQ architecture

ForensiQ is a local-first digital investigation workflow application.

```text
Browser command center
        │ JSON/HTML
Python HTTP API
        ├── SQLite snapshot history
        ├── readable JSON export
        ├── signed audit log
        └── classroom evidence vault
```

## Trust boundaries

- The browser is an examiner interface and never computes authoritative hashes.
- The Python service validates input, writes custody events, and calculates SHA-256.
- The local vault is a classroom preservation store, not a certified evidence-management system.
- Reports and packages are generated from the server-side active case snapshot.

## Verification strategy

- Unit tests cover authentication, detection, and analysis behavior.
- Python compilation and JavaScript syntax checks run before delivery.
- API smoke checks cover health, dashboard, audit, findings, reports, manifest, OpenAPI, and package export.
- Browser checks exercise intake, filters, analysis, review, import, and download controls.
