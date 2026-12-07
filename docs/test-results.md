# Automated test results

Run date: 2026-12-07
Environment: Python 3.14.8, Flask test client, temporary SQLite database
Command: `python -m unittest discover -s tests -v`

Result: **9 tests passed**.

Coverage includes student registration and case submission, password hashing, encryption at rest, student ownership, CSRF enforcement, staff updates and private notes, admin views, staff archiving, student access removal after archive, admin-only deletion, typed deletion confirmation, and audit-event retention.

This test run does not cover production deployment, HTTPS proxy configuration, real multi-worker load, dependency scanning, or an independent security review. See `test-plan.md` for remaining manual and deployment checks.
