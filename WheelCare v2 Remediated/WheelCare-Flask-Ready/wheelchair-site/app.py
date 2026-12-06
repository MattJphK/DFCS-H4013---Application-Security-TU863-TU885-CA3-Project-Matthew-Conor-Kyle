from datetime import date
from flask import abort, flash, redirect, request, url_for
from flask_login import current_user
from database import get_db_connection
import os
import re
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


from audit import audit_event, init_audit
from rental_security import check_booking, update_rental, peak
from csrf_security import init_csrf_security
from password_security import password_error, init_password_security, login_attempt, clear_successful_attempt, registration_allowed
from session_security import init_session_security, start_session, revoke_session

app = Flask(__name__)

# V1: require a deployment-specific secret; never use a fallback.
secret_key = os.environ.get("SECRET_KEY", "")
if len(secret_key) < 32 or secret_key == "development-only-change-me":
    raise RuntimeError("Set SECRET_KEY to a securely generated random value of at least 32 characters.")
app.config.update(SECRET_KEY=secret_key, DEBUG=False)


# V2: remediate missing HTTP security headers identified by DAST.
@app.after_request
def add_security_headers(response):
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        "object-src 'none'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response



@app.errorhandler(500)
def internal_error(error):
    audit_event("application_error", "failure", anonymous=True, status=500)
    # Flask logs unexpected exceptions server-side when debug is disabled.
    if request.path.startswith("/admin/api/"):
        return jsonify(error="An internal error occurred."), 500
    return "An internal error occurred. Please try again later.", 500

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"
init_session_security(app)
init_csrf_security(app)
init_audit(app)
init_password_security()

# Match the default password hashing cost for unknown accounts.
DUMMY_PASSWORD_HASH = generate_password_hash(secrets.token_urlsafe(32))

from flask_login import user_unauthorized

@user_unauthorized.connect_via(app)
def audit_unauthorized(sender):
    audit_event("access_denied", "denied", anonymous=True)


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
                audit_event("access_denied", "denied", status=403)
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

        with login_attempt(email, request.remote_addr) as attempt_ids:
            if attempt_ids is None:
                audit_event("login_rate_limited", "denied", anonymous=True, email=email[:254])
                flash("Too many login attempts. Please try again later.", "error")
                return render_template("login.html"), 429, {"Retry-After": "900"}

        conn = get_db_connection()

        user = conn.execute(
            "SELECT * FROM users WHERE email = ?",
            (email,)
        ).fetchone()

        conn.close()

        stored_hash = user["password_hash"] if user else DUMMY_PASSWORD_HASH
        password_matches = check_password_hash(stored_hash, password)
        if user is not None and password_matches:

            logged_in_user = User(
                user["user_id"],
                user["full_name"],
                user["email"],
                user["role"]
            )

            clear_successful_attempt(attempt_ids, email, request.remote_addr)
            revoke_session()
            session.clear()
            login_user(logged_in_user)
            start_session(logged_in_user.get_id())
            audit_event("login", "success")

            if user["role"] == "patient":
                return redirect(url_for("patient"))

            elif user["role"] == "doctor":
                return redirect(url_for("doctor"))

            elif user["role"] == "admin":
                return redirect(url_for("admin"))

        audit_event("login", "failure", anonymous=True, email=email[:254])
        flash("Invalid email or password.", "error")
        return render_template("login.html"), 401

    return render_template("login.html")


# Patient registration
@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":
        if not registration_allowed(request.remote_addr):
            audit_event("registration_rate_limited", "denied", anonymous=True)
            flash("Too many registration attempts. Please try again later.", "error")
            return render_template("register.html"), 429, {"Retry-After": "900"}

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

        if (len(first_name) > 50 or len(last_name) > 50 or len(email) > 254
                or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email)
                or not re.fullmatch(r"\+?\d[\d ]{5,18}\d", phone)):
            flash("Please enter a valid name, email address and phone number.", "error")
            return redirect(url_for("register"))

        if (error := password_error(password, email, full_name)):
            audit_event("password_policy_rejected", "denied", anonymous=True)
            flash(error, "error")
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
            audit_event("registration", "success", target_id=user_id, anonymous=True)

        except sqlite3.IntegrityError:
            conn.rollback()
            audit_event("registration", "failure", anonymous=True)


        finally:
            conn.close()

        flash(
            "Registration request processed. You may now try to log in. "
            "Your patient ID is available in your dashboard after login.",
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
    session.setdefault('csrf_token', secrets.token_urlsafe(32))
    return render_template('admin-dashboard.html', patients=patients,
        doctors=doctors, rentals=rentals, chairs=chairs,
        admin_csrf=session['csrf_token'])



# Logout
@app.route("/logout", methods=["POST"])
@login_required
def logout():
    audit_event("logout", "success")
    revoke_session()
    logout_user()
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))


# Start Flask
# Submit a wheelchair rental request
@app.route("/request-wheelchair", methods=["POST"])
@role_required("patient")
def request_wheelchair():

    conn = get_db_connection()
    try:
        conn.execute("BEGIN IMMEDIATE")
        patient_info = conn.execute("SELECT patient_id FROM patients WHERE user_id=?", (current_user.id,)).fetchone()
        if not patient_info: raise ValueError("Patient not found.")
        chair = request.form.get("wheelchair_id", type=int)
        start, end = request.form.get("start_date"), request.form.get("end_date")
        check_booking(conn, patient_info["patient_id"], chair, start, end, new=True)
        cursor = conn.execute("INSERT INTO rentals (patient_id,wheelchair_id,start_date,end_date,status) VALUES (?,?,?,?,'Pending')", (patient_info["patient_id"],chair,start,end))
        conn.commit()
        audit_event("rental_create", "success", target_id=cursor.lastrowid)
        flash("Your wheelchair request was submitted successfully!", "success")
    except ValueError as exc:
        conn.rollback()
        audit_event("rental_create", "denied")
        flash(str(exc), "error")
    finally:
        conn.close()
    return redirect(url_for("patient"))

@app.route("/doctor/rentals/<int:rental_id>/update", methods=["POST"])
@role_required("doctor")
def doctor_update_rental(rental_id):
    conn = get_db_connection()
    try:
        conn.execute("BEGIN IMMEDIATE")
        status = request.form.get("status", "")
        update_rental(conn, rental_id, status, request.form.get("start_date"), request.form.get("end_date"), "doctor", int(current_user.id))
        conn.commit()
        audit_event("doctor_rental_update", "success", target_id=rental_id, rental_status=status)
        flash(f"Rental #{rental_id} updated to {status}.", "success")
    except ValueError as exc:
        conn.rollback()
        audit_event("doctor_rental_update", "denied", target_id=rental_id)
        flash(str(exc), "error")
    finally:
        conn.close()
    return redirect(url_for("doctor"))

@app.route('/admin/api/<kind>/create', methods=['POST'])
@app.route('/admin/api/<kind>/<int:item_id>/<action>', methods=['POST'])
@role_required('admin')
def admin_action(kind, action='create', item_id=None):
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
                    password = payload.get('password','')
                    if (error := password_error(password, email, name)):
                        raise ValueError(error)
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
                    if quantity < peak(conn, item_id):
                        raise ValueError('Stock cannot be below existing reservations.')
                    cur=conn.execute('UPDATE wheelchairs SET model=?,type=?,quantity=? WHERE wheelchair_id=?', (model,chair_type,quantity,item_id))
                    if cur.rowcount==0: raise ValueError('Wheelchair not found.')
            else:
                if conn.execute('SELECT 1 FROM rentals WHERE wheelchair_id=? LIMIT 1', (item_id,)).fetchone():
                    raise ValueError('Wheelchair has rental history. Deletion blocked to preserve records.')
                cur=conn.execute('DELETE FROM wheelchairs WHERE wheelchair_id=?', (item_id,))
                if cur.rowcount==0: raise ValueError('Wheelchair not found.')

        elif kind == 'rental':
            if action == 'cancel':
                update_rental(conn,item_id,'Cancelled',None,None,'admin',int(current_user.id))
            else:
                update_rental(conn,item_id,payload.get('status'),payload.get('start'),payload.get('end'),'admin',int(current_user.id))

        conn.commit()
        audit_event("admin_operation", "success", kind=kind, action=action, target_id=item_id if item_id is not None else conn.execute("SELECT last_insert_rowid()").fetchone()[0])
        return jsonify(ok=True)
    except ValueError as exc:
        conn.rollback()
        audit_event("admin_operation", "failure", kind=kind, action=action, target_id=item_id)
        return jsonify(error=str(exc)), 400
    except sqlite3.IntegrityError:
        conn.rollback()
        audit_event("admin_operation", "failure", kind=kind, action=action, target_id=item_id)
        app.logger.warning("Administrator operation rejected by database constraints.")
        return jsonify(error="The operation conflicts with existing records."), 400
    finally:
        conn.close()


if __name__ == "__main__":
    # V2: avoid exposing Werkzeug/Python versions in the Server header.
    from waitress import serve
    serve(app, host="127.0.0.1", port=5000, ident="WheelCare")
