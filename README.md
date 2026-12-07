# Student Support Portal

A Flask and SQLite case management application for a university support service. Students can submit and track their own requests; staff can work on assigned/unassigned cases; administrators can manage users and oversee all cases.

## Quick start

Requires Python 3.11+. From the project directory:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:FLASK_SECRET_KEY = (python -c "import secrets; print(secrets.token_hex(32))")
$env:APP_ENCRYPTION_KEY = (python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())")
flask --app app init-db
flask --app app create-user admin admin@example.edu "ChangeThisPassword!" --role admin
flask --app app run
```

Open http://127.0.0.1:5000. Create a staff account with `--role staff`; students self-register. Never reuse the example password or keys. Preserve the encryption key: without it, encrypted case details cannot be read. Set `FLASK_DEBUG=0` in deployments and serve behind HTTPS.

## Features and security

- Role-based access: students only see their own requests; staff manage cases; admins manage accounts and all cases.
- Passwords use Werkzeug's scrypt hash. Sensitive descriptions and staff notes use Fernet authenticated encryption at rest.
- CSRF token validation on every POST, server-side validation, parameterized SQLite queries, secure cookie settings, login throttling, and append-only audit events.
- Staff notes are never included in student views. Closed cases can be reopened by staff. Staff can archive cases to hide them from students while preserving the record for audit; administrators can permanently delete case content after typing `DELETE`, retaining a content-free deletion event.
- SQLite foreign keys, WAL, and transaction boundaries support data integrity. Restrict database, key, and backup file permissions.

## Commands

`flask --app app init-db` initializes the schema. `flask --app app create-user USERNAME EMAIL PASSWORD --role {admin,staff}` provisions privileged users. Students register through the UI.

## Verification

Run `python -m unittest discover -s tests -v`. Tests cover authentication, authorization, CSRF, case workflows, encryption-at-rest, and audit behavior. Manual browser checks should additionally cover keyboard navigation, mobile layout, deployment HTTPS, and abuse/rate-limit behavior.

## Project evidence

See `docs/requirements-and-threat-model.md` for requirements, data classification, trust boundaries, STRIDE mapping, and control rationale; `docs/evaluation.md` for residual risks and tradeoffs; `docs/test-plan.md` for test coverage and deployment checks; and `docs/test-results.md` for the latest automated run.

## AI use disclosure

Generative AI assisted with requirements interpretation, application implementation, documentation, and test design. The student must review, understand, adapt, and independently verify all submitted work, retain evidence of AI use, and follow institutional disclosure and academic integrity rules. Do not submit this disclosure without checking it accurately reflects your use.
