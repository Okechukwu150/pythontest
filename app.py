"""Secure student support case portal."""
import os
import re
import secrets
import sqlite3
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path

import click
from cryptography.fernet import Fernet, InvalidToken
from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

CATEGORIES = ("Academic", "Financial", "Wellbeing", "Disability", "Accommodation", "Other")
STATUSES = ("New", "In Progress", "Awaiting Student", "Closed", "Archived")
ROLES = ("student", "staff", "admin")

SCHEMA = """
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, email TEXT NOT NULL UNIQUE,
 password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('student','staff','admin')),
 full_name TEXT NOT NULL, course TEXT NOT NULL DEFAULT '', active INTEGER NOT NULL DEFAULT 1,
 created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS cases (
 id INTEGER PRIMARY KEY, student_id INTEGER NOT NULL REFERENCES users(id),
 category TEXT NOT NULL, description_enc TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'New',
 assigned_to INTEGER REFERENCES users(id), notes_enc TEXT NOT NULL DEFAULT '',
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_cases_student ON cases(student_id, created_at DESC);
CREATE INDEX IF NOT EXISTS ix_cases_assignee ON cases(assigned_to, status);
CREATE TABLE IF NOT EXISTS audit (
 id INTEGER PRIMARY KEY, actor_id INTEGER REFERENCES users(id), action TEXT NOT NULL,
 target_type TEXT NOT NULL, target_id INTEGER, occurred_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS login_attempts (
 username TEXT PRIMARY KEY, failures INTEGER NOT NULL, locked_until REAL NOT NULL DEFAULT 0
);
"""

def utcnow():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    app.config.update(SECRET_KEY=os.environ.get("FLASK_SECRET_KEY"),
                      ENCRYPTION_KEY=os.environ.get("APP_ENCRYPTION_KEY"),
                      DATABASE=os.path.join(app.instance_path, "support.sqlite3"),
                      SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                      SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
                      MAX_CONTENT_LENGTH=32 * 1024)
    if test_config:
        app.config.update(test_config)
    if not app.config.get("SECRET_KEY") or not app.config.get("ENCRYPTION_KEY"):
        raise RuntimeError("Set FLASK_SECRET_KEY and APP_ENCRYPTION_KEY before starting the application.")
    app.extensions["fernet"] = Fernet(app.config["ENCRYPTION_KEY"])
    Path(app.instance_path).mkdir(parents=True, exist_ok=True)

    def connect_db():
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DATABASE"], timeout=10)
            g.db.row_factory = sqlite3.Row
            g.db.execute("PRAGMA foreign_keys=ON")
            g.db.execute("PRAGMA journal_mode=WAL")
        return g.db

    @app.teardown_appcontext
    def close_db(_error=None):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    def encrypt(value):
        return app.extensions["fernet"].encrypt(value.encode()).decode()

    def decrypt(value):
        if not value:
            return ""
        try:
            return app.extensions["fernet"].decrypt(value.encode()).decode()
        except InvalidToken as exc:
            raise RuntimeError("Encrypted data cannot be read; verify the configured encryption key.") from exc

    def audit(action, target_type, target_id=None):
        connect_db().execute("INSERT INTO audit(actor_id,action,target_type,target_id,occurred_at) VALUES(?,?,?,?,?)",
                             (session.get("user_id"), action, target_type, target_id, utcnow()))

    @app.before_request
    def request_security():
        session.setdefault("csrf_token", secrets.token_urlsafe(32))
        if request.method == "POST":
            token = session.get("csrf_token")
            if not token or not secrets.compare_digest(token, request.form.get("csrf_token", "")):
                abort(400, "Invalid or missing CSRF token")

    @app.after_request
    def security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'self'"
        response.headers["Cache-Control"] = "no-store"
        return response

    def login_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not session.get("user_id"):
                return redirect(url_for("login", next=request.path))
            user = connect_db().execute("SELECT * FROM users WHERE id=? AND active=1", (session["user_id"],)).fetchone()
            if user is None:
                session.clear()
                abort(401)
            g.user = user
            return view(*args, **kwargs)
        return wrapped

    def roles_required(*roles):
        def decorator(view):
            @wraps(view)
            @login_required
            def wrapped(*args, **kwargs):
                if g.user["role"] not in roles:
                    abort(403)
                return view(*args, **kwargs)
            return wrapped
        return decorator

    @app.context_processor
    def template_globals():
        return {"csrf_token": session.get("csrf_token", ""), "current_user": getattr(g, "user", None)}

    @app.cli.command("init-db")
    def init_db_command():
        connect_db().executescript(SCHEMA)
        click.echo("Database initialized.")

    @app.cli.command("create-user")
    @click.argument("username")
    @click.argument("email")
    @click.argument("password")
    @click.option("--role", type=click.Choice(["staff", "admin"]), default="staff")
    @click.option("--name", default=None)
    def create_user_command(username, email, password, role, name):
        connect_db().executescript(SCHEMA)
        if len(password) < 12 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            raise click.ClickException("Use a valid email and password of at least 12 characters.")
        try:
            connect_db().execute("INSERT INTO users(username,email,password_hash,role,full_name,created_at) VALUES(?,?,?,?,?,?)",
                (username.strip().lower(), email.strip().lower(), generate_password_hash(password), role, (name or username).strip(), utcnow()))
            connect_db().commit()
        except sqlite3.IntegrityError:
            raise click.ClickException("Username or email already exists.")
        click.echo(f"Created {role} account {username}.")

    @app.get("/")
    def index():
        return redirect(url_for("dashboard" if session.get("user_id") else "login"))

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            username = request.form.get("username", "").strip().lower()
            email = request.form.get("email", "").strip().lower()
            name = request.form.get("full_name", "").strip()
            course = request.form.get("course", "").strip()
            password = request.form.get("password", "")
            if (not re.fullmatch(r"[a-z0-9_.-]{3,40}", username) or len(name) not in range(2, 101)
                    or len(course) > 120 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email)
                    or len(password) < 12):
                flash("Check your details. Passwords must be at least 12 characters.", "error")
                return render_template("register.html")
            try:
                connect_db().execute("INSERT INTO users(username,email,password_hash,role,full_name,course,created_at) VALUES(?,?,?,?,?,?,?)",
                    (username,email,generate_password_hash(password),"student",name,course,utcnow()))
                connect_db().commit()
                flash("Account created. Please sign in.", "success")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("That username or email is already registered.", "error")
        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            db = connect_db()
            username = request.form.get("username", "").strip().lower()[:40]
            row = db.execute("SELECT * FROM login_attempts WHERE username=?", (username,)).fetchone()
            now = datetime.now(timezone.utc).timestamp()
            user = db.execute("SELECT * FROM users WHERE username=? AND active=1", (username,)).fetchone()
            valid = user is not None and check_password_hash(user["password_hash"], request.form.get("password", ""))
            if row and row["locked_until"] > now:
                valid = False
            if not valid:
                failures = (row["failures"] if row and row["locked_until"] <= now else 0) + 1
                locked = now + 300 if failures >= 5 else 0
                db.execute("INSERT INTO login_attempts VALUES(?,?,?) ON CONFLICT(username) DO UPDATE SET failures=excluded.failures,locked_until=excluded.locked_until", (username,failures,locked))
                db.commit()
                flash("Sign-in failed. Check your details or try again later.", "error")
            else:
                db.execute("DELETE FROM login_attempts WHERE username=?", (username,))
                db.commit()
                session.clear()
                session["user_id"] = user["id"]
                session["csrf_token"] = secrets.token_urlsafe(32)
                connect_db().execute("INSERT INTO audit(actor_id,action,target_type,target_id,occurred_at) VALUES(?,?,?,?,?)",(user["id"],"login","user",user["id"],utcnow()))
                connect_db().commit()
                return redirect(url_for("dashboard"))
        return render_template("login.html")

    @app.post("/logout")
    @login_required
    def logout():
        audit("logout", "user", g.user["id"])
        connect_db().commit()
        session.clear()
        flash("You have signed out.", "success")
        return redirect(url_for("login"))

    @app.get("/dashboard")
    @login_required
    def dashboard():
        db = connect_db()
        if g.user["role"] == "student":
            rows = db.execute("SELECT * FROM cases WHERE student_id=? AND status!='Archived' ORDER BY created_at DESC",(g.user["id"],)).fetchall()
        elif g.user["role"] == "staff":
            rows = db.execute("SELECT * FROM cases WHERE assigned_to=? OR assigned_to IS NULL ORDER BY created_at DESC",(g.user["id"],)).fetchall()
        else:
            rows = db.execute("SELECT * FROM cases ORDER BY created_at DESC").fetchall()
        return render_template("dashboard.html", cases=rows)

    @app.route("/cases/new", methods=["GET", "POST"])
    @roles_required("student")
    def new_case():
        if request.method == "POST":
            category = request.form.get("category", "")
            description = request.form.get("description", "").strip()
            if category not in CATEGORIES or len(description) not in range(10, 5001):
                flash("Choose a category and provide 10–5,000 characters of detail.", "error")
            else:
                now = utcnow()
                cur = connect_db().execute("INSERT INTO cases(student_id,category,description_enc,created_at,updated_at) VALUES(?,?,?,?,?)",
                    (g.user["id"],category,encrypt(description),now,now))
                audit("case_created", "case", cur.lastrowid)
                connect_db().commit()
                flash("Your request has been submitted.", "success")
                return redirect(url_for("case_detail", case_id=cur.lastrowid))
        return render_template("case_form.html", categories=CATEGORIES)

    @app.get("/cases/<int:case_id>")
    @login_required
    def case_detail(case_id):
        db = connect_db()
        case = db.execute("SELECT c.*,u.full_name AS student_name,u.username AS student_username,u.course, a.full_name AS assignee_name FROM cases c JOIN users u ON u.id=c.student_id LEFT JOIN users a ON a.id=c.assigned_to WHERE c.id=?",(case_id,)).fetchone()
        if case is None:
            abort(404)
        if g.user["role"] == "student" and case["student_id"] != g.user["id"]:
            abort(404)
        if g.user["role"] == "student" and case["status"] == "Archived":
            abort(404)
        if g.user["role"] == "staff" and case["assigned_to"] not in (None,g.user["id"]):
            abort(404)
        return render_template("case_detail.html", case=case, description=decrypt(case["description_enc"]), notes=decrypt(case["notes_enc"]) if g.user["role"] in ("staff","admin") else "", staff=g.user["role"] in ("staff","admin"), statuses=STATUSES,
            staff_users=db.execute("SELECT id,full_name FROM users WHERE role IN ('staff','admin') AND active=1 ORDER BY full_name").fetchall() if g.user["role"]=="admin" else [])

    @app.post("/cases/<int:case_id>/update")
    @roles_required("staff", "admin")
    def update_case(case_id):
        db = connect_db()
        case = db.execute("SELECT * FROM cases WHERE id=?",(case_id,)).fetchone()
        if case is None:
            abort(404)
        if g.user["role"] == "staff" and case["assigned_to"] not in (None,g.user["id"]):
            abort(404)
        status = request.form.get("status", "")
        notes = request.form.get("notes", "").strip()
        if status not in STATUSES or len(notes) > 5000:
            flash("Invalid status or notes exceed 5,000 characters.", "error")
            return redirect(url_for("case_detail",case_id=case_id))
        assigned = case["assigned_to"]
        if g.user["role"] == "admin" and request.form.get("assigned_to"):
            try:
                assigned = int(request.form["assigned_to"])
                if not db.execute("SELECT id FROM users WHERE id=? AND active=1 AND role IN ('staff','admin')",(assigned,)).fetchone():
                    raise ValueError
            except ValueError:
                flash("Select a valid active staff member.", "error")
                return redirect(url_for("case_detail",case_id=case_id))
        db.execute("UPDATE cases SET status=?,assigned_to=?,notes_enc=?,updated_at=? WHERE id=?",
                   (status,assigned,encrypt(notes),utcnow(),case_id))
        action = "case_archived" if status == "Archived" and case["status"] != "Archived" else (
            "case_restored" if case["status"] == "Archived" and status != "Archived" else "case_updated")
        audit(action, "case", case_id)
        db.commit()
        flash("Case archived." if status == "Archived" else "Case updated.", "success")
        return redirect(url_for("case_detail",case_id=case_id))

    @app.post("/cases/<int:case_id>/archive")
    @roles_required("staff", "admin")
    def archive_case(case_id):
        db = connect_db()
        case = db.execute("SELECT * FROM cases WHERE id=?", (case_id,)).fetchone()
        if case is None:
            abort(404)
        if g.user["role"] == "staff" and case["assigned_to"] not in (None, g.user["id"]):
            abort(404)
        if case["status"] != "Archived":
            db.execute("UPDATE cases SET status='Archived',updated_at=? WHERE id=?", (utcnow(), case_id))
            audit("case_archived", "case", case_id)
            db.commit()
            flash("Case archived. The record remains available to authorised staff for audit and retention.", "success")
        else:
            flash("This case is already archived.", "success")
        return redirect(url_for("case_detail", case_id=case_id))

    @app.post("/cases/<int:case_id>/delete")
    @roles_required("admin")
    def delete_case(case_id):
        db = connect_db()
        case = db.execute("SELECT id FROM cases WHERE id=?", (case_id,)).fetchone()
        if case is None:
            abort(404)
        if request.form.get("confirm_delete") != "DELETE":
            flash("Type DELETE exactly to confirm permanent case removal.", "error")
            return redirect(url_for("case_detail", case_id=case_id))
        audit("case_deleted", "case", case_id)
        db.execute("DELETE FROM cases WHERE id=?", (case_id,))
        db.commit()
        flash("Case permanently deleted. Its audit event is retained.", "success")
        return redirect(url_for("dashboard"))

    @app.get("/admin/users")
    @roles_required("admin")
    def users():
        rows = connect_db().execute("SELECT id,username,email,role,full_name,active,created_at FROM users ORDER BY role,username").fetchall()
        return render_template("users.html", users=rows)

    @app.post("/admin/users/<int:user_id>/toggle")
    @roles_required("admin")
    def toggle_user(user_id):
        db = connect_db()
        user = db.execute("SELECT * FROM users WHERE id=?",(user_id,)).fetchone()
        if not user or user["id"] == g.user["id"] or user["role"] == "admin":
            abort(400)
        db.execute("UPDATE users SET active=? WHERE id=?",(0 if user["active"] else 1,user_id))
        audit("user_deactivated" if user["active"] else "user_activated", "user", user_id)
        db.commit()
        flash("Account status updated.", "success")
        return redirect(url_for("users"))

    @app.get("/admin/audit")
    @roles_required("admin")
    def audit_log():
        rows = connect_db().execute("SELECT a.*,u.username FROM audit a LEFT JOIN users u ON u.id=a.actor_id ORDER BY a.id DESC LIMIT 300").fetchall()
        return render_template("audit.html", events=rows)

    return app

app = create_app()



