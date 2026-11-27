
import sqlite3

DATABASE = "wheelcare.db"

def get_db_connection():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn

def create_tables():
    conn = get_db_connection()

    conn.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        user_id INTEGER PRIMARY KEY AUTOINCREMENT,
        full_name TEXT NOT NULL,
        email TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL CHECK (
            role IN ('patient', 'doctor', 'admin')
        )
    );

    CREATE TABLE IF NOT EXISTS patients (
        patient_id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL UNIQUE,
        phone TEXT,
        FOREIGN KEY (user_id) REFERENCES users(user_id)
    );

    CREATE TABLE IF NOT EXISTS wheelchairs (
        wheelchair_id INTEGER PRIMARY KEY AUTOINCREMENT,
        model TEXT NOT NULL,
        type TEXT NOT NULL,
        quantity INTEGER NOT NULL DEFAULT 0
            CHECK (quantity >= 0)
    );

    CREATE TABLE IF NOT EXISTS rentals (
        rental_id INTEGER PRIMARY KEY AUTOINCREMENT,
        patient_id INTEGER NOT NULL,
        wheelchair_id INTEGER NOT NULL,
        start_date TEXT NOT NULL,
        end_date TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'Pending'
            CHECK (status IN (
                'Pending', 'Approved', 'Rejected',
                'Active', 'Completed', 'Cancelled'
            )),
        approved_by INTEGER,
        FOREIGN KEY (patient_id)
            REFERENCES patients(patient_id),
        FOREIGN KEY (wheelchair_id)
            REFERENCES wheelchairs(wheelchair_id),
        FOREIGN KEY (approved_by)
            REFERENCES users(user_id),
        CHECK (end_date >= start_date)
    );
    """)

    conn.commit()
    conn.close()

if __name__ == "__main__":
    create_tables()
    print("WheelCare database created successfully!")
