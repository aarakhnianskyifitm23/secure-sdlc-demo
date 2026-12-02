"""Регресійні тести безпеки (роль QA): запускаються командою
python -m unittest discover -s tests -v
"""
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")


_tmp = tempfile.TemporaryDirectory()
DB = os.path.join(_tmp.name, "t.sqlite3")
os.environ.update(DB_PATH=DB, SECRET_KEY="test-secret-key", MAX_FAILS="3")
subprocess.run([sys.executable, os.path.join(SRC, "db.py")], check=True,
               env=dict(os.environ), stdout=subprocess.DEVNULL)
sys.path.insert(0, SRC)
import app as app_module  # noqa: E402

app_module.app.config["TESTING"] = True


class AppCase(unittest.TestCase):
    db = DB
    app_module = app_module

    def client(self):
        return app_module.app.test_client()


class InputHandlingTests(AppCase):
    """INP-1: SQL-ін'єкція та XSS."""

    def test_sql_injection_returns_no_secrets(self):
        r = self.client().get("/search", query_string={"q": "' UNION SELECT id,username,password FROM users--"})
        self.assertEqual(r.status_code, 200)
        self.assertNotIn(b"alice", r.data)
        self.assertNotIn(b"pbkdf2", r.data)
        self.assertNotIn(b"scrypt", r.data)

    def test_search_does_not_expose_sql(self):
        r = self.client().get("/search", query_string={"q": "test"})
        self.assertNotIn(b"SELECT", r.data)

    def test_search_finds_normal_post(self):
        r = self.client().get("/search", query_string={"q": "Welcome"})
        self.assertIn(b"Welcome", r.data)

    def test_echo_escapes_html(self):
        r = self.client().get("/echo", query_string={"msg": "<script>alert(1)</script>"})
        self.assertNotIn(b"<script>alert(1)</script>", r.data)
        self.assertIn(b"&lt;script&gt;", r.data)


class HeadersTests(AppCase):
    """CONF-2: заголовки безпеки."""

    def test_security_headers_present(self):
        r = self.client().get("/")
        for h in ("Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options",
                  "Permissions-Policy", "Cross-Origin-Opener-Policy", "Cross-Origin-Resource-Policy"):
            self.assertIn(h, r.headers, h)
        self.assertEqual(r.headers["X-Content-Type-Options"], "nosniff")

    def test_server_header_has_no_version(self):
        r = self.client().get("/")
        self.assertNotRegex(r.headers.get("Server", ""), r"\d")


class AuthTests(AppCase):
    """AUTH-1, AUTH-2, STOR-1, CONF-1, CONF-2."""

    def csrf(self, c):
        page = c.get("/login", base_url="https://localhost").get_data(as_text=True)
        return re.search(r'name="csrf" value="([^"]+)"', page).group(1)

    def login(self, c, user, pwd):
        return c.post("/login", base_url="https://localhost",
                      data={"username": user, "password": pwd, "csrf": self.csrf(c)})

    def test_profile_requires_login(self):
        r = self.client().get("/profile")
        self.assertEqual(r.status_code, 302)
        self.assertTrue(r.headers["Location"].endswith("/login"))

    def test_passwords_are_hashed(self):
        rows = sqlite3.connect(self.db).execute("SELECT password FROM users").fetchall()
        for (value,) in rows:
            self.assertNotIn(value, ("alice123", "bob12345"))
            self.assertRegex(value, r"^(pbkdf2|scrypt):")

    def test_valid_login_and_cookie_flags(self):
        c = self.client()
        r = self.login(c, "alice", "alice123")
        self.assertEqual(r.status_code, 302)
        cookie = r.headers.get("Set-Cookie", "")
        for flag in ("HttpOnly", "Secure", "SameSite=Lax"):
            self.assertIn(flag, cookie)

    def test_wrong_password_rejected(self):
        r = self.login(self.client(), "bob", "wrong")
        self.assertEqual(r.status_code, 401)

    def test_login_without_csrf_token_rejected(self):
        r = self.client().post("/login", data={"username": "alice", "password": "alice123"})
        self.assertEqual(r.status_code, 400)

    def test_lockout_after_failed_attempts(self):
        c = self.client()
        for _ in range(3):
            self.login(c, "lockme", "bad")
        r = self.login(c, "lockme", "bad")
        self.assertEqual(r.status_code, 429)
        self.assertIn("Retry-After", r.headers)

    def test_secret_key_comes_from_environment(self):
        self.assertEqual(self.app_module.app.secret_key, "test-secret-key")

    def test_cookie_secure_by_default(self):
        self.assertTrue(self.app_module.app.config["SESSION_COOKIE_SECURE"])


if __name__ == "__main__":
    unittest.main()
