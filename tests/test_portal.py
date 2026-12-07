import os
import re
import tempfile
import unittest
from cryptography.fernet import Fernet

os.environ["FLASK_SECRET_KEY"] = "test-secret-key-that-is-long-enough"
os.environ["APP_ENCRYPTION_KEY"] = Fernet.generate_key().decode()
from app import SCHEMA, create_app
from werkzeug.security import generate_password_hash

class PortalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "test.sqlite3")
        self.app = create_app({"TESTING": True, "DATABASE": self.db, "SECRET_KEY": "test-session-key"})
        self.client = self.app.test_client()
        with self.app.app_context():
            from flask import g
            g.db = __import__("sqlite3").connect(self.db)
            g.db.row_factory = __import__("sqlite3").Row
            g.db.executescript(SCHEMA)
            g.db.execute("INSERT INTO users(username,email,password_hash,role,full_name,course,created_at) VALUES(?,?,?,?,?,?,?)", ("staff","staff@example.edu",generate_password_hash("StaffPassword123!"),"staff","Support Staff","", "2026-01-01T00:00:00+00:00"))
            g.db.execute("INSERT INTO users(username,email,password_hash,role,full_name,course,created_at) VALUES(?,?,?,?,?,?,?)", ("admin","admin@example.edu",generate_password_hash("AdminPassword123!"),"admin","Administrator","", "2026-01-01T00:00:00+00:00"))
            g.db.commit()
            g.db.close()

    def tearDown(self):
        self.tmp.cleanup()

    def csrf(self):
        response = self.client.get("/login")
        return re.search(rb'name="csrf_token" value="([^"]+)', response.data).group(1).decode()

    def register(self, username="student1", email="student@example.edu"):
        token = self.csrf()
        return self.client.post("/register", data={"csrf_token":token,"username":username,"email":email,"full_name":"Student One","course":"Computing","password":"StudentPassword123!"}, follow_redirects=True)

    def login(self, username, password):
        token = self.csrf()
        return self.client.post("/login", data={"csrf_token":token,"username":username,"password":password}, follow_redirects=True)

    def submit_case(self, detail="I need help with my course work."):
        token = self.csrf()
        return self.client.post("/cases/new", data={"csrf_token":token,"category":"Academic","description":detail}, follow_redirects=True)

    def test_student_can_register_submit_and_view_own_case(self):
        self.assertIn(b"Account created", self.register().data)
        self.login("student1", "StudentPassword123!")
        response = self.submit_case("Please help me plan my coursework.")
        self.assertIn(b"Please help me plan my coursework.", response.data)
        self.assertIn(b"New", response.data)

    def test_password_hash_and_encrypted_case_at_rest(self):
        self.register()
        self.login("student1", "StudentPassword123!")
        self.submit_case("Private narrative that must be encrypted.")
        import sqlite3
        db = sqlite3.connect(self.db)
        user_hash = db.execute("SELECT password_hash FROM users WHERE username='student1'").fetchone()[0]
        encrypted = db.execute("SELECT description_enc FROM cases").fetchone()[0]
        db.close()
        self.assertNotIn("StudentPassword123!", user_hash)
        self.assertNotIn("Private narrative", encrypted)

    def test_student_cannot_view_another_students_case(self):
        self.register("student1", "one@example.edu")
        self.login("student1", "StudentPassword123!")
        self.submit_case()
        self.client.post("/logout", data={"csrf_token":self.csrf()})
        self.register("student2", "two@example.edu")
        self.login("student2", "StudentPassword123!")
        response = self.client.get("/cases/1")
        self.assertEqual(response.status_code, 404)

    def test_csrf_and_role_access_are_enforced(self):
        self.register()
        response = self.client.post("/cases/new", data={"category":"Academic","description":"This should be rejected."})
        self.assertEqual(response.status_code, 400)
        self.login("student1", "StudentPassword123!")
        self.assertEqual(self.client.get("/admin/users").status_code, 403)

    def test_staff_can_update_case_and_notes_remain_private(self):
        self.register()
        self.login("student1", "StudentPassword123!")
        self.submit_case()
        self.client.post("/logout", data={"csrf_token":self.csrf()})
        self.login("staff", "StaffPassword123!")
        token = self.csrf()
        response = self.client.post("/cases/1/update", data={"csrf_token":token,"status":"In Progress","notes":"Follow-up scheduled privately."}, follow_redirects=True)
        self.assertIn(b"Follow-up scheduled privately", response.data)
        self.client.post("/logout", data={"csrf_token":self.csrf()})
        self.login("student1", "StudentPassword123!")
        student_view = self.client.get("/cases/1")
        self.assertIn(b"In Progress", student_view.data)
        self.assertNotIn(b"Follow-up scheduled privately", student_view.data)

    def test_admin_has_user_and_audit_views(self):
        self.login("admin", "AdminPassword123!")
        self.assertEqual(self.client.get("/admin/users").status_code, 200)
        audit = self.client.get("/admin/audit")
        self.assertEqual(audit.status_code, 200)
        self.assertIn(b"login", audit.data)

    def test_staff_can_archive_case_and_student_loses_access(self):
        self.register()
        self.login("student1", "StudentPassword123!")
        self.submit_case()
        self.client.post("/logout", data={"csrf_token":self.csrf()})

        self.login("staff", "StaffPassword123!")
        response = self.client.post("/cases/1/archive", data={"csrf_token":self.csrf()}, follow_redirects=True)
        self.assertIn(b"Case archived", response.data)
        with self.app.app_context():
            from flask import g
            g.db = __import__("sqlite3").connect(self.db)
            self.assertEqual(g.db.execute("SELECT status FROM cases WHERE id=1").fetchone()[0], "Archived")
            self.assertEqual(g.db.execute("SELECT action FROM audit WHERE target_id=1 ORDER BY id DESC LIMIT 1").fetchone()[0], "case_archived")
            g.db.close()

        self.client.post("/logout", data={"csrf_token":self.csrf()})
        self.login("student1", "StudentPassword123!")
        self.assertNotIn(b"Request #1", self.client.get("/dashboard").data)
        self.assertEqual(self.client.get("/cases/1").status_code, 404)

    def test_only_admin_can_delete_case(self):
        self.register()
        self.login("student1", "StudentPassword123!")
        self.submit_case()
        self.client.post("/logout", data={"csrf_token":self.csrf()})
        self.login("staff", "StaffPassword123!")
        response = self.client.post("/cases/1/delete", data={"csrf_token":self.csrf(),"confirm_delete":"DELETE"})
        self.assertEqual(response.status_code, 403)
        with self.app.app_context():
            from flask import g
            g.db = __import__("sqlite3").connect(self.db)
            self.assertIsNotNone(g.db.execute("SELECT id FROM cases WHERE id=1").fetchone())
            g.db.close()

    def test_admin_delete_requires_confirmation_and_retains_audit_event(self):
        self.register()
        self.login("student1", "StudentPassword123!")
        self.submit_case("A temporary case to verify deletion controls.")
        self.client.post("/logout", data={"csrf_token":self.csrf()})
        self.login("admin", "AdminPassword123!")

        response = self.client.post("/cases/1/delete", data={"csrf_token":self.csrf(),"confirm_delete":"not-confirmed"}, follow_redirects=True)
        self.assertIn(b"Type DELETE exactly", response.data)
        with self.app.app_context():
            from flask import g
            g.db = __import__("sqlite3").connect(self.db)
            self.assertIsNotNone(g.db.execute("SELECT id FROM cases WHERE id=1").fetchone())
            g.db.close()

        response = self.client.post("/cases/1/delete", data={"csrf_token":self.csrf(),"confirm_delete":"DELETE"}, follow_redirects=True)
        self.assertIn(b"Case permanently deleted", response.data)
        with self.app.app_context():
            from flask import g
            g.db = __import__("sqlite3").connect(self.db)
            self.assertIsNone(g.db.execute("SELECT id FROM cases WHERE id=1").fetchone())
            self.assertEqual(g.db.execute("SELECT action FROM audit WHERE target_id=1 ORDER BY id DESC LIMIT 1").fetchone()[0], "case_deleted")
            g.db.close()

if __name__ == "__main__":
    unittest.main()
