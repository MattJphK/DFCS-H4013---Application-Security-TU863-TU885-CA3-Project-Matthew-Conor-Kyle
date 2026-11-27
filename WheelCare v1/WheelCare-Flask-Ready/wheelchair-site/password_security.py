"""Shared password policy and persistent login throttling."""
import hashlib
import hmac
import time
import secrets
from contextlib import contextmanager, closing
from flask import current_app
from database import get_db_connection

MIN_LENGTH = 15
WINDOW = 900
ACCOUNT_LIMIT = 5
IP_LIMIT = 30
COMMON = {"password", "password123", "password12345678", "passwordpassword", "123456789012345", "1234567890123456", "qwertyuiopasdfgh", "letmeinletmeinletmein", "iloveyouiloveyou", "adminadminadmin", "correcthorsebatterystaple", "1234567890", "qwerty", "welcome123456789"}

def password_error(password, email="", name=""):
    if not isinstance(password, str) or not MIN_LENGTH <= len(password) <= 128:
        return "Password must contain 15 to 128 characters."
    normalized = password.casefold().strip()
    compact = ''.join(c for c in normalized if c.isalnum())
    if normalized in COMMON or compact in COMMON or compact.startswith(("password", "qwerty", "123456", "letmein", "welcome")) or len(set(normalized)) < 4:
        return "Choose a less predictable password."
    if normalized in {email.casefold(), name.casefold(), email.split('@')[0].casefold()}:
        return "Password must not match your account details."
    return None

def init_password_security():
    with closing(get_db_connection()) as conn, conn:
        conn.execute("CREATE TABLE IF NOT EXISTS login_attempts (attempt_id TEXT PRIMARY KEY, scope TEXT NOT NULL, attempted_at INTEGER NOT NULL)")
        conn.execute("CREATE INDEX IF NOT EXISTS login_attempts_scope_time ON login_attempts(scope, attempted_at)")
        conn.execute("CREATE INDEX IF NOT EXISTS login_attempts_time ON login_attempts(attempted_at)")

def scope_key(kind, value):
    key = current_app.config['SECRET_KEY'].encode('utf-8')
    return kind + ':' + hmac.new(key, value.encode('utf-8'), hashlib.sha256).hexdigest()

@contextmanager
def login_attempt(email, ip):
    # Serialize check and attempt reservation, including concurrent requests.
    account = scope_key('account', email)
    source = scope_key('ip', ip or 'unknown')
    now = int(time.time())
    with closing(get_db_connection()) as conn, conn:
        conn.execute('BEGIN IMMEDIATE')
        conn.execute('DELETE FROM login_attempts WHERE attempted_at <= ?', (now-WINDOW,))
        for scope, limit in ((account, ACCOUNT_LIMIT), (source, IP_LIMIT)):
            count = conn.execute('SELECT COUNT(*) FROM login_attempts WHERE scope=?', (scope,)).fetchone()[0]
            if count >= limit:
                yield None
                return
        ids = [secrets.token_hex(16) for _ in range(2)]
        conn.executemany('INSERT INTO login_attempts VALUES (?,?,?)', [(i, scope, now) for i, scope in zip(ids, (account, source))])
    yield ids

def clear_successful_attempt(ids):
    with closing(get_db_connection()) as conn, conn:
        conn.executemany('DELETE FROM login_attempts WHERE attempt_id=?', [(i,) for i in ids])
