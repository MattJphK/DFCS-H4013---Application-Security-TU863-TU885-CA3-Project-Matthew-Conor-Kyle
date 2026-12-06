"""Revocable authenticated sessions for WheelCare."""
from contextlib import closing
import hashlib
import os
import secrets
import time
from flask import session, request, redirect, url_for, flash, jsonify
from flask_login import logout_user
from database import get_db_connection
from audit import audit_event

IDLE_SECONDS = 900
ABSOLUTE_SECONDS = 28800

def token_hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()

def revoke_session():
    token = session.get("auth_token")
    if isinstance(token, str):
        with closing(get_db_connection()) as conn, conn:
            conn.execute("DELETE FROM auth_sessions WHERE token_hash = ?", (token_hash(token),))

def start_session(user_id):
    token = secrets.token_urlsafe(32)
    now = int(time.time())
    with closing(get_db_connection()) as conn, conn:
        conn.execute("DELETE FROM auth_sessions WHERE last_seen <= ? OR created_at <= ?", (now-IDLE_SECONDS, now-ABSOLUTE_SECONDS))
        conn.execute("DELETE FROM auth_sessions WHERE user_id = ?", (int(user_id),))
        conn.execute("INSERT INTO auth_sessions VALUES (?, ?, ?, ?)", (token_hash(token), int(user_id), now, now))
    session["auth_token"] = token

def init_session_security(app):
    app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                      SESSION_COOKIE_SECURE=os.environ.get("WHEELCARE_ALLOW_HTTP") != "1",
                      SESSION_REFRESH_EACH_REQUEST=False)
    with closing(get_db_connection()) as conn, conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS auth_sessions (
            token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL,
            created_at INTEGER NOT NULL, last_seen INTEGER NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(user_id) ON DELETE CASCADE
        )""")

    @app.before_request
    def validate_session():
        user_id = session.get("_user_id")
        token = session.get("auth_token")
        if user_id is None and token is None:
            return
        now = int(time.time())
        valid = False
        if isinstance(token, str) and isinstance(user_id, str):
            with closing(get_db_connection()) as conn, conn:
                result = conn.execute("""UPDATE auth_sessions SET last_seen = ?
                    WHERE token_hash = ? AND user_id = ? AND last_seen > ? AND created_at > ?""",
                    (now, token_hash(token), user_id, now-IDLE_SECONDS, now-ABSOLUTE_SECONDS))
                valid = result.rowcount == 1
        if not valid:
            revoke_session()
            audit_event("session_invalid_or_expired", "denied", anonymous=True)
            logout_user()
            session.clear()
            if request.path.startswith("/admin/api/"):
                return jsonify(error="Session expired. Please log in again."), 401
            if request.endpoint != "login":
                flash("Your session has expired. Please log in again.", "error")
                return redirect(url_for("login"))

    @app.after_request
    def prevent_authenticated_caching(response):
        if session.get("auth_token") or request.endpoint in ("login", "logout", "patient", "doctor", "admin"):
            response.headers["Cache-Control"] = "no-store"
        return response
