"""
Doctor_auth.py
==============
Doctor login / signup routes + MySQL integration.
Plug this into your existing dashboard.py (Flask app).

Requirements:
    pip install flask pymysql bcrypt
"""

import re
import bcrypt
import pymysql
import pymysql.cursors
from functools import wraps
from flask import (
    Blueprint, render_template, request,
    redirect, url_for, session, flash
)

# ─────────────────────────────────────────
# Blueprint  (register this in dashboard.py)
# ─────────────────────────────────────────
doctor_bp = Blueprint("doctor", __name__)

# ─────────────────────────────────────────
# MySQL connection config
# ─────────────────────────────────────────
DB_CONFIG = {
    "host":      "localhost",
    "port":      3306,
    "user":      "root",
    "password":  "Root123",
    "database":  "digital_twin_medical",
    "charset":   "utf8mb4",
}


def get_db():
    """Return a fresh PyMySQL connection."""
    return pymysql.connect(**DB_CONFIG)


# ─────────────────────────────────────────
# One-time DB / table initialisation
# ─────────────────────────────────────────
def init_db():
    conn   = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS doctors (
            id              INT AUTO_INCREMENT PRIMARY KEY,
            first_name      VARCHAR(100)  NOT NULL,
            last_name       VARCHAR(100)  NOT NULL,
            email           VARCHAR(255)  NOT NULL UNIQUE,
            phone           VARCHAR(20),
            specialization  VARCHAR(100),
            license_number  VARCHAR(100)  NOT NULL,
            hospital        VARCHAR(255),
            password_hash   VARCHAR(255)  NOT NULL,
            is_active       TINYINT(1)    DEFAULT 1,
            created_at      DATETIME      DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.commit()
    cursor.close()
    conn.close()
    print("[doctor_auth] doctors table ready.")


# ─────────────────────────────────────────
# Auth decorator
# ─────────────────────────────────────────
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "doctor_id" not in session:
            flash("Please log in to continue.", "error")
            return redirect(url_for("doctor.login"))
        return f(*args, **kwargs)
    return decorated


# ─────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────
def _hash_password(plain: str) -> str:
    return bcrypt.hashpw(plain.encode(), bcrypt.gensalt()).decode()


def _check_password(plain: str, hashed: str) -> bool:
    return bcrypt.checkpw(plain.encode(), hashed.encode())


def _valid_email(email: str) -> bool:
    return bool(re.match(r"^[\w\.\+\-]+@[\w\-]+\.[a-z]{2,}$", email, re.I))


# ─────────────────────────────────────────
# Routes
# ─────────────────────────────────────────

@doctor_bp.route("/doctor/login", methods=["GET", "POST"])
def login():
    if "doctor_id" in session:
        return redirect(url_for("doctor_dashboard"))   # ← already logged in → dashboard

    if request.method == "POST":
        email    = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not email or not password:
            flash("Email and password are required.", "error")
            return render_template("Doctor_login.html")

        conn   = get_db()
        cursor = conn.cursor(pymysql.cursors.DictCursor)
        cursor.execute(
            "SELECT * FROM doctors WHERE email = %s AND is_active = 1",
            (email,)
        )
        doctor = cursor.fetchone()
        cursor.close()
        conn.close()

        if doctor and _check_password(password, doctor["password_hash"]):
            session["doctor_id"]    = doctor["id"]
            session["doctor_name"]  = f"{doctor['first_name']} {doctor['last_name']}"
            session["doctor_email"] = doctor["email"]
            flash(f"Welcome back, Dr. {doctor['last_name']}!", "success")
            return redirect(url_for("doctor_dashboard"))   # ← LOGIN → doctor dashboard
        else:
            flash("Invalid email or password. Please try again.", "error")

    return render_template("Doctor_login.html")


@doctor_bp.route("/doctor/signup", methods=["GET", "POST"])
def signup():
    if "doctor_id" in session:
        return redirect(url_for("doctor_dashboard"))   # ← already logged in → dashboard

    if request.method == "POST":
        first_name       = request.form.get("first_name", "").strip()
        last_name        = request.form.get("last_name", "").strip()
        email            = request.form.get("email", "").strip().lower()
        phone            = request.form.get("phone", "").strip()
        specialization   = request.form.get("specialization", "").strip()
        license_number   = request.form.get("license_number", "").strip()
        hospital         = request.form.get("hospital", "").strip()
        password         = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        # ── Validation ──────────────────────────
        errors = []
        if not first_name or not last_name:
            errors.append("First and last name are required.")
        if not _valid_email(email):
            errors.append("Please enter a valid email address.")
        if not license_number:
            errors.append("License number is required.")
        if len(password) < 8:
            errors.append("Password must be at least 8 characters.")
        if password != confirm_password:
            errors.append("Passwords do not match.")

        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("Doctor_signup.html")

        # ── Check duplicate email ────────────────
        conn   = get_db()
        cursor = conn.cursor()
        cursor.execute("SELECT id FROM doctors WHERE email = %s", (email,))
        if cursor.fetchone():
            flash("An account with this email already exists.", "error")
            cursor.close()
            conn.close()
            return render_template("Doctor_signup.html")

        # ── Insert new doctor ────────────────────
        hashed = _hash_password(password)
        cursor.execute("""
            INSERT INTO doctors
                (first_name, last_name, email, phone, specialization,
                 license_number, hospital, password_hash)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        """, (first_name, last_name, email, phone, specialization,
              license_number, hospital, hashed))
        conn.commit()
        cursor.close()
        conn.close()

        flash("Account created successfully! Please log in.", "success")
        return redirect(url_for("doctor.login"))   # ← SIGNUP → login page

    return render_template("Doctor_signup.html")


@doctor_bp.route("/doctor/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("doctor.login"))   # ← LOGOUT → login page