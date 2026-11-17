"""Run locally once to provision a test administrator account."""
import sqlite3
from getpass import getpass
from werkzeug.security import generate_password_hash
from database import get_db_connection

name = input('Administrator full name: ').strip()
email = input('Administrator email: ').strip().lower()
password = getpass('Administrator password: ')
confirm = getpass('Confirm password: ')
if not name or '@' not in email or len(password) < 12 or password != confirm:
    raise SystemExit('Name, valid email and matching password (12+ characters) required.')
conn = get_db_connection()
try:
    conn.execute('INSERT INTO users (full_name,email,password_hash,role) VALUES (?,?,?,?)',
                 (name,email,generate_password_hash(password),'admin'))
    conn.commit()
    print('Administrator created. Log in using the supplied email and password.')
except sqlite3.IntegrityError:
    conn.rollback()
    print('This email already exists.')
finally:
    conn.close()
