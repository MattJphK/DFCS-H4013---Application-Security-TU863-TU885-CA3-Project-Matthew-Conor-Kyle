from datetime import date
from flask import abort, flash, redirect, request, url_for
from flask_login import current_user
from database import get_db_connection
import os
import sqlite3
from functools import wraps
import secrets
from datetime import date
from flask import jsonify, session

from flask import (
    Flask, render_template, request,
    redirect, url_for, flash, abort
)

from flask_login import (
    LoginManager, UserMixin, login_user,
    logout_user, login_required, current_user
)

from werkzeug.security import (
    generate_password_hash, check_password_hash
)

from database import get_db_connection


app = Flask(__name__)

app.config["SECRET_KEY"] = os.environ.get(
    "SECRET_KEY", "development-only-change-me"
)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"


# User class for Flask-Login
class User(UserMixin):
    def __init__(self, user_id, full_name, email, role):
        self.id = str(user_id)
        self.full_name = full_name
        self.email = email
        self.role = role


@login_manager.user_loader
def load_user(user_id):
    conn = get_db_connection()

    user = conn.execute(
        "SELECT * FROM users WHERE user_id = ?",
        (user_id,)
    ).fetchone()

    conn.close()

    if user:
        return User(
            user["user_id"],
            user["full_name"],
            user["email"],
            user["role"]
        )

    return None


# Restrict pages to specific roles
def role_required(*allowed_roles):
    def decorator(function):
        @wraps(function)
        @login_required
        def wrapper(*args, **kwargs):
            if current_user.role not in allowed_roles:
                abort(403)
            return function(*args, **kwargs)
        return wrapper
    return decorator


# Homepage
@app.route("/")
def home():
    return render_template("index.html")


# Login
@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        email = request.form.get(
            "email", ""
        ).strip().lower()

        password = request.form.get("password", "")

        conn = get_db_connection()

        user = conn.execute(
            "SELECT * FROM users WHERE email = ?",
            (email,)
        ).fetchone()

        conn.close()

        if user and check_password_hash(
            user["password_hash"], password
        ):

            logged_in_user = User(
                user["user_id"],
                user["full_name"],
                user["email"],
                user["role"]
            )

            login_user(logged_in_user)

            if user["role"] == "patient":
                return redirect(url_for("patient"))

            elif user["role"] == "doctor":
                return redirect(url_for("doctor"))

            elif user["role"] == "admin":
                return redirect(url_for("admin"))

        flash("Invalid email or password.", "error")

    return render_template("login.html")


# Patient registration
@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        first_name = request.form.get(
            "first_name", ""
        ).strip()

        last_name = request.form.get(
            "last_name", ""
        ).strip()

        full_name = f"{first_name} {last_name}".strip()

        email = request.form.get(
            "email", ""
        ).strip().lower()

        phone = request.form.get("phone", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get(
            "confirm_password", ""
        )

        if not first_name or not last_name or not email:
            flash("Please complete all required fields.", "error")
            return redirect(url_for("register"))

        if len(password) < 8:
            flash("Password must contain at least 8 characters.", "error")
            return redirect(url_for("register"))

        if password != confirm_password:
            flash("Passwords do not match.", "error")
            return redirect(url_for("register"))

        conn = get_db_connection()

        try:
            conn.execute("BEGIN")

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
                    "patient"
                )
            )

            user_id = cursor.lastrowid

            cursor = conn.execute(
                """
                INSERT INTO patients (user_id, phone)
                VALUES (?, ?)
                """,
                (user_id, phone)
            )

            patient_id = cursor.lastrowid

            conn.commit()

        except sqlite3.IntegrityError:
            conn.rollback()
            flash(
                "This email address is already registered.",
                "error"
            )
            return redirect(url_for("register"))

        finally:
            conn.close()

        flash(
            f"Registration successful! Your patient ID is {patient_id}.",
            "success"
        )

        return redirect(url_for("login"))

    return render_template("register.html")


# Patient dashboard
@app.route("/patient")
@role_required("patient")
def patient():
    conn = get_db_connection()

    wheelchairs = conn.execute(
        "SELECT * FROM wheelchairs ORDER BY wheelchair_id"
    ).fetchall()

    patient_info = conn.execute(
        """
        SELECT patient_id, phone
        FROM patients
        WHERE user_id = ?
        """,
        (current_user.id,)
    ).fetchone()

    rentals = conn.execute(
        """
        SELECT rentals.*, wheelchairs.model
        FROM rentals
        JOIN wheelchairs
          ON rentals.wheelchair_id = wheelchairs.wheelchair_id
        WHERE rentals.patient_id = ?
        ORDER BY rentals.rental_id DESC
        """,
        (patient_info["patient_id"],)
    ).fetchall() if patient_info else []

    conn.close()

    return render_template(
        "patient-dashboard.html",
        wheelchairs=wheelchairs,
        patient_info=patient_info,
        rentals=rentals
    )


# Doctor dashboard
@app.route("/doctor")
@role_required("doctor")
def doctor():
    conn = get_db_connection()
    rentals = conn.execute("""
        SELECT r.rental_id, r.patient_id, r.start_date, r.end_date,
               r.status, u.full_name, w.model
        FROM rentals AS r
        JOIN patients AS p ON p.patient_id = r.patient_id
        JOIN users AS u ON u.user_id = p.user_id
        JOIN wheelchairs AS w ON w.wheelchair_id = r.wheelchair_id
        ORDER BY r.rental_id DESC
    """).fetchall()
    wheelchairs = conn.execute(
        "SELECT model, quantity FROM wheelchairs ORDER BY wheelchair_id"
    ).fetchall()
    conn.close()
    return render_template("doctor-dashboard.html", rentals=rentals, wheelchairs=wheelchairs)


# Administrator dashboard
@app.route('/admin')
@role_required('admin')
def admin():
    conn = get_db_connection()
    try:
        patients = [dict(r) for r in conn.execute('''
            SELECT p.patient_id AS id, u.full_name AS name, u.email
            FROM patients p JOIN users u ON p.user_id=u.user_id
            ORDER BY p.patient_id''').fetchall()]
        doctors = [dict(r) for r in conn.execute('''
            SELECT user_id AS id, full_name AS name, email
            FROM users WHERE role='doctor' ORDER BY user_id''').fetchall()]
        rentals = [dict(r) for r in conn.execute('''
            SELECT r.rental_id AS id, r.patient_id AS patientId,
                   w.model AS chair, r.start_date AS start,
                   r.end_date AS end, r.status
            FROM rentals r JOIN wheelchairs w ON w.wheelchair_id=r.wheelchair_id
            ORDER BY r.rental_id DESC''').fetchall()]
        chairs = [dict(r) for r in conn.execute('''
            SELECT wheelchair_id AS id, model, type, quantity AS stock
            FROM wheelchairs ORDER BY wheelchair_id''').fetchall()]
    finally:
        conn.close()
    session.setdefault('admin_csrf', secrets.token_urlsafe(32))
    return render_template('admin-dashboard.html', patients=patients,
        doctors=doctors, rentals=rentals, chairs=chairs,
        admin_csrf=session['admin_csrf'])



# Logout
@app.route("/logout", methods=["POST"])
@login_required
def logout():
    logout_user()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))


# Start Flask
# Submit a wheelchair rental request
@app.route("/request-wheelchair", methods=["POST"])
@role_required("patient")
def request_wheelchair():

    wheelchair_id = request.form.get(
        "wheelchair_id", type=int
    )

    start_date = request.form.get("start_date")
    end_date = request.form.get("end_date")

    # Check that all fields were provided
    if not wheelchair_id or not start_date or not end_date:
        flash("Please complete all rental details.", "error")
        return redirect(url_for("patient"))

    # Validate rental dates
    from datetime import date

    try:
        start = date.fromisoformat(start_date)
        end = date.fromisoformat(end_date)
    except (ValueError, TypeError):
        flash("Invalid rental dates.", "error")
        return redirect(url_for("patient"))

    if start < date.today() or end < start:
        flash("Please select valid rental dates.", "error")
        return redirect(url_for("patient"))

    conn = get_db_connection()

    try:
        # Find the logged-in patient's ID
        patient_info = conn.execute(
            """
            SELECT patient_id
            FROM patients
            WHERE user_id = ?
            """,
            (current_user.id,)
        ).fetchone()

        # Check the wheelchair exists
        wheelchair = conn.execute(
            """
            SELECT wheelchair_id, quantity
            FROM wheelchairs
            WHERE wheelchair_id = ?
            """,
            (wheelchair_id,)
        ).fetchone()

        if patient_info is None or wheelchair is None:
            flash("Patient or wheelchair not found.", "error")
            return redirect(url_for("patient"))

        if wheelchair["quantity"] <= 0:
            flash("This wheelchair is currently unavailable.", "error")
            return redirect(url_for("patient"))

        # Save the rental request
        conn.execute(
            """
            INSERT INTO rentals
            (patient_id, wheelchair_id, start_date, end_date, status)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                patient_info["patient_id"],
                wheelchair_id,
                start_date,
                end_date,
                "Pending"
            )
        )

        conn.commit()

        flash(
            "Your wheelchair request was submitted successfully!",
            "success"
        )

    finally:
        conn.close()

    return redirect(url_for("patient"))
@app.route("/doctor/rentals/<int:rental_id>/update", methods=["POST"])
@role_required("doctor")
def doctor_update_rental(rental_id):
    from datetime import date

    status = request.form.get("status", "")
    allowed = {"Pending", "Approved", "Rejected", "Active", "Completed"}
    if status not in allowed:
        abort(400)

    conn = get_db_connection()
    try:
        rental = conn.execute(
            "SELECT start_date, end_date, status FROM rentals WHERE rental_id = ?",
            (rental_id,)
        ).fetchone()
        if rental is None:
            abort(404)
        if rental["status"] == "Cancelled":
            abort(403)

        start_text = request.form.get("start_date") or rental["start_date"]
        end_text = request.form.get("end_date") or rental["end_date"]
        try:
            start = date.fromisoformat(start_text)
            end = date.fromisoformat(end_text)
        except (ValueError, TypeError):
            abort(400)
        if end < start:
            flash("Return date must not be before the start date.", "error")
            return redirect(url_for("doctor"))

        # For this initial stage, approvals do not yet reserve inventory.
        # Add overlapping-date and quantity checks before operational use.
        conn.execute("""
            UPDATE rentals
            SET start_date = ?, end_date = ?, status = ?, approved_by = ?
            WHERE rental_id = ?
        """, (start_text, end_text, status, int(current_user.id), rental_id))
        conn.commit()
        flash(f"Rental #{rental_id} updated to {status}.", "success")
    finally:
        conn.close()
    return redirect(url_for("doctor"))

@app.route('/admin/api/<kind>/create', methods=['POST'])
@app.route('/admin/api/<kind>/<int:item_id>/<action>', methods=['POST'])
@role_required('admin')
def admin_action(kind, action='create', item_id=None):
    if not secrets.compare_digest(
        request.headers.get('X-CSRF-Token', ''),
        session.get('admin_csrf', '')):
        return jsonify(error='Invalid security token. Refresh and retry.'), 400

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify(error='Invalid request data.'), 400

    if (kind, action) not in {
        ('patient','delete'), ('doctor','create'), ('doctor','update'),
        ('doctor','delete'), ('chair','create'), ('chair','update'),
        ('chair','delete'), ('rental','update'), ('rental','cancel')
    }:
        return jsonify(error='Unsupported operation.'), 400

    conn = get_db_connection()
    try:
        conn.execute('BEGIN IMMEDIATE')
        if kind == 'patient':
            patient = conn.execute('SELECT user_id FROM patients WHERE patient_id=?', (item_id,)).fetchone()
            if not patient:
                raise ValueError('Patient not found.')
            # Do not erase rental history; deleting patients with rentals requires an archive/soft-delete design.
            if conn.execute('SELECT 1 FROM rentals WHERE patient_id=? LIMIT 1', (item_id,)).fetchone():
                raise ValueError('Patient has rental history. Account deletion is blocked until archiving is implemented.')
            conn.execute('DELETE FROM patients WHERE patient_id=?', (item_id,))
            conn.execute("DELETE FROM users WHERE user_id=? AND role='patient'", (patient['user_id'],))

        elif kind == 'doctor':
            if action in ('create','update'):
                name = str(payload.get('name','')).strip()
                email = str(payload.get('email','')).strip().lower()
                if not name or '@' not in email or len(email)>254:
                    raise ValueError('Valid doctor name and email required.')
                if action == 'create':
                    password = str(payload.get('password',''))
                    if len(password)<8:
                        raise ValueError('Doctor password must have at least 8 characters.')
                    conn.execute('INSERT INTO users (full_name,email,password_hash,role) VALUES (?,?,?,?)',
                        (name,email,generate_password_hash(password),'doctor'))
                else:
                    cur=conn.execute("UPDATE users SET full_name=?,email=? WHERE user_id=? AND role='doctor'", (name,email,item_id))
                    if cur.rowcount==0: raise ValueError('Doctor not found.')
            else:
                # Existing approvals may reference the doctor. Preserve history.
                if conn.execute('SELECT 1 FROM rentals WHERE approved_by=? LIMIT 1', (item_id,)).fetchone():
                    raise ValueError('Doctor has approval history. Remove/disable access instead of deleting the record.')
                cur=conn.execute("DELETE FROM users WHERE user_id=? AND role='doctor'", (item_id,))
                if cur.rowcount==0: raise ValueError('Doctor not found.')

        elif kind == 'chair':
            if action in ('create','update'):
                model=str(payload.get('model','')).strip()
                chair_type=str(payload.get('type','')).strip()
                try: quantity=int(payload.get('stock'))
                except (ValueError,TypeError): raise ValueError('Stock must be a whole number.')
                if not model or not chair_type or quantity<0:
                    raise ValueError('Model, type and non-negative stock required.')
                if action=='create':
                    conn.execute('INSERT INTO wheelchairs (model,type,quantity) VALUES (?,?,?)', (model,chair_type,quantity))
                else:
                    cur=conn.execute('UPDATE wheelchairs SET model=?,type=?,quantity=? WHERE wheelchair_id=?', (model,chair_type,quantity,item_id))
                    if cur.rowcount==0: raise ValueError('Wheelchair not found.')
            else:
                if conn.execute('SELECT 1 FROM rentals WHERE wheelchair_id=? LIMIT 1', (item_id,)).fetchone():
                    raise ValueError('Wheelchair has rental history. Deletion blocked to preserve records.')
                cur=conn.execute('DELETE FROM wheelchairs WHERE wheelchair_id=?', (item_id,))
                if cur.rowcount==0: raise ValueError('Wheelchair not found.')

        elif kind == 'rental':
            if action=='cancel':
                cur=conn.execute("UPDATE rentals SET status='Cancelled' WHERE rental_id=? AND status NOT IN ('Cancelled','Completed')", (item_id,))
                if cur.rowcount==0: raise ValueError('Rental not found or cannot be cancelled.')
            else:
                start=str(payload.get('start',''))
                end=str(payload.get('end',''))
                try:
                    start_day=date.fromisoformat(start)
                    end_day=date.fromisoformat(end)
                except ValueError: raise ValueError('Invalid rental dates.')
                if end_day < start_day: raise ValueError('Return date cannot be before start date.')
                status=str(payload.get('status',''))
                if status not in ('Pending','Approved','Rejected','Active','Completed','Cancelled'):
                    raise ValueError('Invalid rental status.')
                cur=conn.execute('UPDATE rentals SET start_date=?,end_date=?,status=? WHERE rental_id=?',
                    (start,end,status,item_id))
                if cur.rowcount==0: raise ValueError('Rental not found.')

        conn.commit()
        return jsonify(ok=True)
    except (ValueError, sqlite3.IntegrityError) as exc:
        conn.rollback()
        return jsonify(error=str(exc)), 400
    finally:
        conn.close()


if __name__ == "__main__":
    app.run(debug=True)
