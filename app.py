from functools import wraps
import os
import re
import secrets

from flask import Flask, flash, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from storage import request_store, user_store

app = Flask(__name__)
app.secret_key = (
    os.environ.get("FLASK_SECRET_KEY")
    or os.environ.get("SECRET_KEY")
    or secrets.token_hex(32)
)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

ALLOWED_ROLES = {"Donor", "Recipient", "Admin"}
ALLOWED_BLOOD_GROUPS = {"A+", "A-", "B+", "B-", "AB+", "AB-", "O+", "O-"}
ALLOWED_URGENCIES = {"Normal", "Urgent", "Emergency"}
ROLE_DASHBOARD_ENDPOINTS = {
    "Admin": "admin_dashboard",
    "Donor": "donor_dashboard",
    "Recipient": "recipient_dashboard",
}
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


def login_required(view):
    """Ensure a user is authenticated before accessing a protected route."""

    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if "user_id" not in session:
            flash("Please sign in to access your dashboard.", "error")
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped_view


def _redirect_for_role(role):
    endpoint = ROLE_DASHBOARD_ENDPOINTS.get(role, "dashboard")
    return redirect(url_for(endpoint))


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html", form_data={})

    email = (request.form.get("email") or "").strip().lower()
    password = request.form.get("password") or ""
    form_data = {"email": email}

    if not email or not password:
        return (
            render_template(
                "login.html",
                error="Please enter both your email address and password.",
                form_data=form_data,
            ),
            400,
        )

    user = user_store.get_by_email(email)
    if not user or not check_password_hash(user["password_hash"], password):
        return (
            render_template(
                "login.html",
                error="Invalid email address or password.",
                form_data=form_data,
            ),
            401,
        )

    session.clear()
    session["user_id"] = user["user_id"]
    session["user_name"] = user["name"]
    session["user_role"] = user["role"]

    flash(f"Welcome back, {user['name']}! Signed in as {user['role']}.", "success")
    return _redirect_for_role(user["role"])


@app.route("/logout", methods=["GET", "POST"])
def logout():
    session.clear()
    flash("You have been signed out securely.", "success")
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        return render_template("register.html", form_data={})

    name = (request.form.get("full_name") or request.form.get("name") or "").strip()
    email = (request.form.get("email") or "").strip().lower()
    phone = (request.form.get("phone") or request.form.get("phone_number") or "").strip()
    password = request.form.get("password") or ""
    raw_role = (request.form.get("role") or "").strip()
    role = raw_role.title() if raw_role else ""
    blood_group = (request.form.get("blood_group") or "").strip()
    city = (request.form.get("city") or "").strip()

    form_data = {
        "full_name": name,
        "email": email,
        "phone": phone,
        "role": role or raw_role,
        "blood_group": blood_group,
        "city": city,
    }

    if not name or not email or not phone or not password or not raw_role:
        return (
            render_template(
                "register.html",
                error="All required fields (name, email, phone number, password, and role) must be completed.",
                form_data=form_data,
            ),
            400,
        )

    if not EMAIL_RE.match(email):
        return (
            render_template(
                "register.html",
                error="Please enter a valid email address (for example, name@example.com).",
                form_data=form_data,
            ),
            400,
        )

    if role not in ALLOWED_ROLES:
        return (
            render_template(
                "register.html",
                error="Invalid role selected. Allowed roles are Donor, Recipient, and Admin.",
                form_data=form_data,
            ),
            400,
        )

    if len(password) < 8:
        return (
            render_template(
                "register.html",
                error="Password must be at least 8 characters long.",
                form_data=form_data,
            ),
            400,
        )

    if user_store.get_by_email(email):
        return (
            render_template(
                "register.html",
                error="An account with this email address is already registered.",
                form_data=form_data,
            ),
            409,
        )

    password_hash = generate_password_hash(password)
    user_store.create_user(
        name=name,
        email=email,
        phone=phone,
        password_hash=password_hash,
        role=role,
        blood_group=blood_group,
        city=city,
    )

    return (
        render_template(
            "register.html",
            success=f"Account created for {name} ({role}). You can now sign in.",
            form_data={},
        ),
        201,
    )


@app.route("/dashboard")
@login_required
def dashboard():
    return _redirect_for_role(session.get("user_role"))


@app.route("/dashboard/admin")
@login_required
def admin_dashboard():
    if session.get("user_role") != "Admin":
        return _redirect_for_role(session.get("user_role"))
    return render_template(
        "dashboard.html",
        dashboard_role="Admin",
        user_name=session.get("user_name"),
        blood_requests=request_store.get_all(),
    )


@app.route("/dashboard/donor")
@login_required
def donor_dashboard():
    if session.get("user_role") != "Donor":
        return _redirect_for_role(session.get("user_role"))
    return render_template(
        "dashboard.html",
        dashboard_role="Donor",
        user_name=session.get("user_name"),
        blood_requests=[],
    )


@app.route("/dashboard/recipient")
@login_required
def recipient_dashboard():
    if session.get("user_role") != "Recipient":
        return _redirect_for_role(session.get("user_role"))
    return render_template(
        "dashboard.html",
        dashboard_role="Recipient",
        user_name=session.get("user_name"),
        blood_requests=request_store.get_by_recipient(session.get("user_id")),
    )


@app.route("/request-blood", methods=["GET", "POST"])
def request_blood():
    if request.method == "GET":
        return render_template("request_blood.html", form_data={})

    if "user_id" not in session:
        flash("Please sign in as a Recipient to submit a blood request.", "error")
        return redirect(url_for("login"))

    if session.get("user_role") != "Recipient":
        return (
            render_template(
                "request_blood.html",
                error="Only authenticated Recipients can submit blood requests.",
                form_data={},
            ),
            403,
        )

    patient_name = (request.form.get("patient_name") or "").strip()
    blood_group = (request.form.get("blood_group") or "").strip().upper()
    units_raw = (request.form.get("units") or "").strip()
    hospital_name = (request.form.get("hospital_name") or "").strip()
    location = (request.form.get("location") or request.form.get("city") or "").strip()
    contact_number = (
        request.form.get("contact_number") or request.form.get("contact_phone") or ""
    ).strip()
    raw_urgency = (request.form.get("urgency") or "").strip()
    urgency = raw_urgency.title() if raw_urgency else ""
    description = (
        request.form.get("description") or request.form.get("notes") or ""
    ).strip()

    form_data = {
        "patient_name": patient_name,
        "blood_group": blood_group,
        "units": units_raw,
        "hospital_name": hospital_name,
        "location": location,
        "contact_number": contact_number,
        "urgency": urgency or raw_urgency,
        "description": description,
    }

    if (
        not patient_name
        or not blood_group
        or not units_raw
        or not hospital_name
        or not location
        or not contact_number
        or not raw_urgency
    ):
        return (
            render_template(
                "request_blood.html",
                error="All required fields (patient name, blood group, units, hospital, location, contact number, and urgency) must be completed.",
                form_data=form_data,
            ),
            400,
        )

    if blood_group not in ALLOWED_BLOOD_GROUPS:
        return (
            render_template(
                "request_blood.html",
                error="Invalid blood group selected. Choose one of A+, A-, B+, B-, AB+, AB-, O+, or O-.",
                form_data=form_data,
            ),
            400,
        )

    try:
        units = int(units_raw)
    except ValueError:
        units = 0

    if units < 1 or units > 20:
        return (
            render_template(
                "request_blood.html",
                error="Required units must be a whole number between 1 and 20.",
                form_data=form_data,
            ),
            400,
        )

    if urgency not in ALLOWED_URGENCIES:
        return (
            render_template(
                "request_blood.html",
                error="Invalid urgency level. Allowed values are Normal, Urgent, and Emergency.",
                form_data=form_data,
            ),
            400,
        )

    created = request_store.create_request(
        recipient_id=session["user_id"],
        recipient_name=session.get("user_name", ""),
        patient_name=patient_name,
        blood_group=blood_group,
        units=units,
        hospital_name=hospital_name,
        location=location,
        contact_number=contact_number,
        urgency=urgency,
        description=description,
    )

    return (
        render_template(
            "request_blood.html",
            success=f"Blood request {created['request_id']} submitted successfully (Status: {created['status']}).",
            created_request=created,
            form_data={},
        ),
        201,
    )


if __name__ == "__main__":
    app.run(debug=True)
