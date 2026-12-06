"""Provision a local test admin account."""
import sqlite3
from getpass import getpass
from werkzeug.security import generate_password_hash
from database import get_db_connection
from password_security import password_error

name = input("Administrator full name: ").strip()
email = input("Administrator email: ").strip().lower()
password = getpass("Administrator password: ")
confirm = getpass("Confirm password: ")
if not name or '@' not in email or password != confirm:
    raise SystemExit("Name, valid email and matching passwords required.")
if (error := password_error(password, email, name)):
    raise SystemExit(error)
conn = get_db_connection()
try:
    conn.execute("INSERT INTO users (full_name,email,password_hash,role) VALUES (?,?,?,?)", (name,email,generate_password_hash(password),"admin"))
    conn.commit()
    print("Administrator account created successfully!")
except sqlite3.IntegrityError:
    conn.rollback()
    print("This email already exists.")
finally:
    conn.close()
