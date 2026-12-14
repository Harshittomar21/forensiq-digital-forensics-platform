# ForensiQ threat model

| Asset | Threat | Control in this build | Production control still required |
| --- | --- | --- | --- |
| Evidence file | Tampering after intake | SHA-256 re-verification and signed manifest | WORM storage, KMS-backed encryption, write-blocker integration |
| Case notes/findings | Unauthorized changes | Role-aware mutation endpoints and audit signatures | Managed identity provider, server-side tenant isolation |
| Audit history | Deletion or repudiation | HMAC-signed entries and snapshot retention | External immutable audit service |
| Upload endpoint | Oversized or unsafe file | 15 MB limit, path sanitization, basic executable signature review | Antivirus/sandbox scanning and content disarm |
| Reports | Accidental disclosure | Local export and educational warning | Legal-hold, redaction, retention, and access logging |

This document intentionally distinguishes a demonstrable final-year prototype from operational forensic evidence handling.
