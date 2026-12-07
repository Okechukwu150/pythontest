# Requirements and threat model

## Scenario and business objectives

Replace email and spreadsheets with a traceable service that lets students request help and lets authorised university personnel triage, assign, update, and close cases. Categories: Academic, Financial, Wellbeing, Disability, Accommodation, Other.

## Stakeholders and requirements

| ID | Role | Requirement | Acceptance evidence |
|---|---|---|---|
| B1 | Student | Register, sign in, submit a categorized request, and track only own status and dates | Student case workflow and ownership test |
| B2 | Student | Correct inaccurate details through staff contact; sensitive internal notes remain private | Student detail view excludes notes |
| B3 | Staff | View and update cases, assign a responsible staff member, change status, add internal notes | Staff workflow / role test |
| B4 | Administrator | Provision staff/admin accounts, deactivate accounts, oversee cases | Admin-only user management |
| B5 | Service | Retain timestamps and attributable audit events for accountability | Audit trail test |
| B6 | Service | Preserve records for continuity and investigation while supporting authorised disposal | Archive hides a case from the student; administrator-only permanent deletion requires confirmation and leaves a content-free audit event |

## Data classification

| Data | Classification | Access and protection |
|---|---|---|
| Student ID, name, course, email | Personal/confidential | Student self; assigned service staff; admins. Minimise exposure |
| Category and case description | Sensitive personal data (may reveal health, disability, finances) | Own student and service staff only; encrypted at rest |
| Internal notes | Highly restricted | Staff/admin only; encrypted at rest |
| Password hash | Secret credential verifier | Never displayed; scrypt hash |
| Status, assignment, timestamps | Confidential operational | Scoped role access; audited changes |
| Audit records | Confidential accountability data | Admin read; append-only from app; avoid copying case content |

## Security requirements derived from business needs

- S1 (B1/B3/B4): authenticate every account; hash passwords; throttle repeated failures.
- S2 (B1/B3): enforce role and per-record ownership checks server-side on every read and write.
- S3 (B1): encrypt free-text case details and notes with authenticated encryption; protect key outside source control.
- S4 (B1/B3): validate category, status, lengths, email, and assignment; parameterize database operations.
- S5 (B1/B3/B4): CSRF protect state changes; secure, HTTP-only, SameSite cookies; HTTPS in deployment.
- S6 (B5): record actor, action, target, and UTC timestamp; do not log sensitive text or credentials.
- S7 (B6): transactionally update case and audit event; restrict DB and backup permissions; encrypted backups.
- S8: minimise collection, establish retention/deletion policy, provide privacy notice, and restrict operational access. Legal basis, retention period, and data-subject processes require university approval before production.
- S9 (B6): limit case archiving to authorised staff and permanent deletion to administrators; require CSRF protection and explicit confirmation; retain only the actor/action/target/time audit event after deletion.

## Architecture and trust boundaries

Browser (untrusted) → HTTPS reverse proxy (transport boundary) → Flask application (validation, session, RBAC, encryption) → SQLite database (restricted filesystem). The encryption key is a separate deployment secret. The CLI provisions privileged accounts. Untrusted browser inputs never select SQL fragments or another user's record. Trust is re-established through authentication and per-request authorization; a hidden form field is never authority.

## STRIDE analysis

| Threat | Scenario / impact | Control and residual risk |
|---|---|---|
| Spoofing | Attacker guesses or reuses credentials | Scrypt, login throttling, secure sessions; phishing/MFA remain residual |
| Tampering | Student changes another case or injects markup/SQL; unauthorised user deletes a case | Ownership checks, allow-lists, parameterized SQL, escaped templates, CSRF, admin-only deletion with typed confirmation and audit; privileged insider misuse remains |
| Repudiation | Staff disputes case change | Actor and action audit events with UTC time; local DB administrator could alter logs |
| Information disclosure | Sensitive wellbeing/financial data leaks via UI, DB or logs | RBAC, student-safe projection, Fernet encryption, no sensitive audit payload; key compromise and memory exposure remain |
| Denial of service | Repeated login/request traffic exhausts service | Login throttling, bounded inputs, deployment proxy limits; app-level rate limit is per-process and not distributed |
| Elevation of privilege | Student calls admin/staff endpoints directly | Role decorators and checks on each operation; compromised admin account remains high impact |

## Ethical and professional considerations

Collect only information needed to support a request; explain who can see it and how long it is kept. Wellbeing/disability and financial details require careful confidentiality and least-privilege handling. Avoid using the portal as emergency support; show a route to urgent services. Audit access should itself be restricted. The university must confirm applicable data-protection duties, lawful basis, retention, incident response, accessibility, and safeguarding policy. This prototype is not a compliance certification.
