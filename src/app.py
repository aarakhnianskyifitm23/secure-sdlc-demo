"""Навчальний Flask-застосунок (версія з виправленнями безпеки)."""
import hmac
import logging
import os
import secrets
import sqlite3
import time

from flask import Flask, redirect, render_template, request, session
from werkzeug.security import check_password_hash

app = Flask(__name__)

# CONF-1: секрет сесії береться лише зі змінної оточення.
# Якщо її не задано, на час роботи процесу генерується випадковий ключ.
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

# CONF-2: прапорці безпеки cookie сесії.
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "1") == "1",
)

DB_PATH = os.environ.get("DB_PATH", "demo.sqlite3")

# AUTH-2: після MAX_FAILS невдалих спроб вхід блокується на LOCK_SECONDS.
MAX_FAILS = int(os.environ.get("MAX_FAILS", "5"))
LOCK_SECONDS = int(os.environ.get("LOCK_SECONDS", "300"))
_failures = {}

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("app")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


@app.after_request
def security_headers(resp):
    """CONF-2: заголовки безпеки для кожної відповіді."""
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    )
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    resp.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
    resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Server"] = "app"  # не розкриваємо версію сервера
    return resp


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/echo")
def echo():
    # INP-1: шаблон Jinja2 екранує значення автоматично.
    msg = request.args.get("msg", "")[:200]
    return render_template("echo.html", msg=msg)


@app.route("/search")
def search():
    q = request.args.get("q", "")[:100]
    like = f"%{q}%"
    conn = get_db()
    try:
        # INP-1: параметризований запит, дані ніколи не вставляються в SQL рядком.
        rows = conn.execute(
            "SELECT id, title, body FROM posts WHERE title LIKE ? OR body LIKE ?",
            (like, like),
        ).fetchall()
    finally:
        conn.close()
    return render_template("search.html", q=q, rows=rows)


def _locked(key):
    state = _failures.get(key)
    if not state:
        return 0
    count, first = state
    left = LOCK_SECONDS - (time.monotonic() - first)
    if left <= 0:
        _failures.pop(key, None)
        return 0
    return int(left) + 1 if count >= MAX_FAILS else 0


def _register_failure(key):
    count, first = _failures.get(key, (0, time.monotonic()))
    _failures[key] = (count + 1, first)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        session["csrf"] = secrets.token_urlsafe(16)
        return render_template("login.html", csrf=session["csrf"])

    token = request.form.get("csrf", "")
    expected = session.get("csrf", "")
    if not expected or not hmac.compare_digest(token, expected):
        log.warning("login: невірний CSRF-токен ip=%s", request.remote_addr)
        return render_template("login.html", error="Сесія застаріла, спробуйте ще раз",
                               csrf=_new_csrf()), 400

    username = request.form.get("username", "")[:64]
    password = request.form.get("password", "")
    key = (request.remote_addr, username.lower())

    left = _locked(key)
    if left:
        log.warning("login: обліковий запис заблоковано user=%s ip=%s", username, request.remote_addr)
        resp = render_template("login.html", error="Забагато спроб. Спробуйте пізніше",
                               csrf=_new_csrf())
        return resp, 429, {"Retry-After": str(left)}

    conn = get_db()
    try:
        row = conn.execute(
            "SELECT id, username, password FROM users WHERE username = ?", (username,)
        ).fetchone()
    finally:
        conn.close()

    # STOR-1: порівняння з хешем; LOG-1: пароль у журнал не потрапляє.
    if row and check_password_hash(row["password"], password):
        _failures.pop(key, None)
        session.clear()
        session["user_id"] = row["id"]
        log.info("login: успішний вхід user=%s ip=%s", username, request.remote_addr)
        return redirect("/profile")

    _register_failure(key)
    log.warning("login: невдала спроба user=%s ip=%s", username, request.remote_addr)
    return render_template("login.html", error="Невірний логін або пароль", csrf=_new_csrf()), 401


def _new_csrf():
    session["csrf"] = secrets.token_urlsafe(16)
    return session["csrf"]


@app.route("/profile")
def profile():
    # AUTH-1: лише автентифіковані користувачі.
    if "user_id" not in session:
        return redirect("/login")
    conn = get_db()
    try:
        user = conn.execute(
            "SELECT id, username FROM users WHERE id = ?", (session["user_id"],)
        ).fetchone()
    finally:
        conn.close()
    return render_template("profile.html", user=user)


if __name__ == "__main__":
    # CONF-2: debug вимкнено, прослуховування лише локального інтерфейсу.
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=5000, debug=False)
