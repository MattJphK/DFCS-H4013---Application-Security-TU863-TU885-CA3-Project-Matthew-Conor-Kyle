
import sqlite3
from getpass import getpass
from werkzeug.security import generate_password_hash
from database import get_db_connection

print("=== WheelCare Doctor Account Setup ===")

full_name = input("Doctor full name: ").strip()
email = input("Doctor email: ").strip().lower()
password = getpass("Doctor password: ")
confirm_password = getpass("Confirm password: ")

if not full_name or not email:
    print("Error: Name and email are required.")

elif len(password) < 8:
    print("Error: Password must be at least 8 characters.")

elif password != confirm_password:
    print("Error: Passwords do not match.")

else:
    conn = get_db_connection()

    try:
        cursor = conn.execute(
            """
            INSERT INTO users
            (full_name, email, password_hash, role)
            VALUES (?, ?, ?, ?)
            """,
            (
                full_name,
                email,
                generate_password_hash(password),
                "doctor"
            )
        )

        conn.commit()

        print("Doctor account created successfully!")
        print(f"Staff user ID: {cursor.lastrowid}")
        print(f"Doctor name: {full_name}")
        print(f"Doctor email: {email}")

    except sqlite3.IntegrityError:
        conn.rollback()
        print("Error: This email is already registered.")

    finally:
        conn.close()
