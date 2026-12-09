
import os
import re
import sqlite3

from flask import (
    Flask, render_template, request,
    redirect, url_for, session, flash, g
)
from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)
from flask_wtf.csrf import CSRFProtect
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

app = Flask(__name__)

app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024

CSRFProtect(app)

# Database location
os.makedirs(app.instance_path, exist_ok=True)

DATABASE = os.path.join(
    app.instance_path, "employees.db"
)


# 1. DATABASE CONNECTION

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row

    return g.db


@app.teardown_appcontext
def close_db(error):
    db = g.pop("db", None)

    if db is not None:
        db.close()


# 2. CREATE DATABASE TABLE

def init_db():
    db = get_db()

    db.execute("""
        CREATE TABLE IF NOT EXISTS employees (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            employee_id TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            created_at DATETIME
                DEFAULT CURRENT_TIMESTAMP
        )
    """)

    db.commit()


with app.app_context():
    init_db()


# 3. HOME PAGE

@app.route("/")
def home():
    if "employee_id" in session:
        return redirect(url_for("dashboard"))

    return redirect(url_for("login"))


# 4. EMPLOYEE REGISTRATION

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        employee_id = request.form.get(
            "employee_id", ""
        ).strip().upper()

        name = request.form.get(
            "name", ""
        ).strip()

        password = request.form.get(
            "password", ""
        )

        confirm_password = request.form.get(
            "confirm_password", ""
        )

        # Validate employee ID
        if not re.fullmatch(
            r"[A-Z0-9-]{3,20}", employee_id
        ):
            flash("Enter a valid employee ID.", "error")
            return redirect(url_for("register"))

        # Validate employee name
        if not name or len(name) > 100:
            flash("Enter a valid name.", "error")
            return redirect(url_for("register"))

        # Validate password length
        if not 12 <= len(password) <= 128:
            flash(
                "Password must contain 12-128 characters.",
                "error"
            )
            return redirect(url_for("register"))

        # Confirm password
        if password != confirm_password:
            flash("Passwords do not match.", "error")
            return redirect(url_for("register"))

        # Hash the password
        hashed_password = generate_password_hash(password)

        db = get_db()

        try:
            db.execute("""
                INSERT INTO employees
                (employee_id, name, password_hash)
                VALUES (?, ?, ?)
            """, (employee_id, name, hashed_password))

            db.commit()

        except sqlite3.IntegrityError:
            db.rollback()

            flash(
                "Employee ID already registered.",
                "error"
            )
            return redirect(url_for("register"))

        flash(
            "Registration successful! Please log in.",
            "success"
        )

        return redirect(url_for("login"))

    return render_template("register.html")


# 5. EMPLOYEE LOGIN

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        employee_id = request.form.get(
            "employee_id", ""
        ).strip().upper()

        password = request.form.get("password", "")

        db = get_db()

        employee = db.execute("""
            SELECT * FROM employees
            WHERE employee_id = ?
        """, (employee_id,)).fetchone()

        if (
            employee
            and len(password) <= 128
            and check_password_hash(
                employee["password_hash"],
                password
            )
        ):

            session.clear()

            session["employee_id"] = employee_id

            return redirect(url_for("dashboard"))

        flash(
            "Invalid employee ID or password.",
            "error"
        )

    return render_template("login.html")


# 6. EMPLOYEE DASHBOARD

@app.route("/dashboard")
def dashboard():

    if "employee_id" not in session:
        flash("Please log in first.", "error")
        return redirect(url_for("login"))

    employee = get_db().execute("""
        SELECT employee_id, name, created_at
        FROM employees
        WHERE employee_id = ?
    """, (session["employee_id"],)).fetchone()

    if employee is None:
        session.clear()
        return redirect(url_for("login"))

    return render_template(
        "dashboard.html",
        employee=employee
    )


# 7. EMPLOYEE LOGOUT

@app.route("/logout", methods=["POST"])
def logout():

    session.clear()

    flash(
        "You have logged out successfully.",
        "success"
    )

    return redirect(url_for("login"))


# 8. START LOCAL SERVER

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
