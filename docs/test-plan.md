# Test plan

Automated suite: `python -m unittest discover -s tests -v` using Flask's test client and a temporary SQLite database. It covers login, CSRF rejection, role restrictions, student ownership, staff updates, archiving and student access removal, admin-only confirmed deletion, encrypted-at-rest narratives, note visibility, and retained audit records.

Manual checks for deployment: verify HTTPS redirects and cookie flags through the production proxy; test keyboard/screen-reader and mobile layouts; exercise concurrent updates and database backup/restore; inspect logs for absence of case text and passwords; verify throttling behavior under the selected multi-worker deployment; run dependency scanning and an independent security review. Automated tests do not prove compliance, absence of vulnerabilities, or resilience under load.
