import os
import secrets
from datetime import datetime, timezone
from http.client import HTTPConnection, HTTPException, HTTPSConnection
from time import monotonic
from urllib.parse import urlsplit

import click
from dotenv import load_dotenv
from flask import Flask, flash, redirect, render_template, request, session, url_for
from flask_login import (
    LoginManager,
    UserMixin,
    current_user,
    login_required,
    login_user,
    logout_user,
)
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import text
from werkzeug.security import check_password_hash, generate_password_hash

load_dotenv()

app = Flask(__name__)

database_url = os.getenv("DATABASE_URL", "sqlite:///servicecheck.db")
if database_url.startswith("postgres://"):
    database_url = database_url.replace("postgres://", "postgresql://", 1)

app.config["SECRET_KEY"] = os.getenv("SECRET_KEY", secrets.token_hex(32))
app.config["SESSION_COOKIE_SECURE"] = True
app.config["SQLALCHEMY_DATABASE_URI"] = database_url
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)

login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.login_message = "Please log in first."

DEMO_URL = "http://service-check-alb-556869103.us-east-2.elb.amazonaws.com/health"
APPROVED_URLS = (
    DEMO_URL,
    "https://dohjkp7kpab4i.cloudfront.net/health",
)
MAX_RESPONSE_BYTES = 64 * 1024

INCIDENT_FAILURE_THRESHOLD = 3
INCIDENT_SUGGESTIONS = {
    "Failed": "Check whether the endpoint returns the expected HTTP status.",
    "Missing expected text": "Check the endpoint response and the expected text setting.",
    "Timed out": "Check the endpoint response time and the configured timeout.",
    "Connection failed": "Check DNS, network connectivity, and whether the endpoint is running.",
}


class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(255), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


class MonitoredService(db.Model):
    __tablename__ = "monitored_services"

    id = db.Column(db.Integer, primary_key=True)
    owner_id = db.Column(
        db.Integer, db.ForeignKey("users.id"), nullable=False, index=True
    )
    name = db.Column(db.String(100), nullable=False)
    url = db.Column(db.String(2048), nullable=False)
    expected_status = db.Column(db.Integer, nullable=False)
    timeout_seconds = db.Column(db.Integer, nullable=False)
    expected_text = db.Column(db.String(250))
    created_at = db.Column(
        db.DateTime(timezone=True), server_default=db.func.now(), nullable=False
    )


class CheckResult(db.Model):
    __tablename__ = "service_check_results"

    id = db.Column(db.Integer, primary_key=True)
    service_id = db.Column(
        db.Integer,
        db.ForeignKey("monitored_services.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    status = db.Column(db.Integer)
    response_ms = db.Column(db.Integer)
    outcome = db.Column(db.String(30), nullable=False)
    checked_at = db.Column(db.DateTime(timezone=True), nullable=False)


class Incident(db.Model):
    __tablename__ = "service_incidents"

    id = db.Column(db.Integer, primary_key=True)
    service_id = db.Column(
        db.Integer,
        db.ForeignKey("monitored_services.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    opened_at = db.Column(db.DateTime(timezone=True), nullable=False)
    recovered_at = db.Column(db.DateTime(timezone=True))
    failure_outcome = db.Column(db.String(30), nullable=False)
    actual_status = db.Column(db.Integer)
    suggestion = db.Column(db.String(250), nullable=False)


class IncidentReport(db.Model):
    __tablename__ = "incident_reports"

    id = db.Column(db.Integer, primary_key=True)
    service_id = db.Column(
        db.Integer, db.ForeignKey("monitored_services.id", ondelete="CASCADE"),
        nullable=False, index=True,
    )
    title = db.Column(db.String(100), nullable=False)
    description = db.Column(db.String(2000), nullable=False)
    status = db.Column(db.String(20), nullable=False)


REPORT_STATUSES = ("Open", "Investigating", "Resolved")

TIPS = (
    ("Test your backups", "Recovery", "Restore a backup to verify that your data is usable."),
    ("Keep software updated", "Maintenance", "Install security updates and verify the service afterward."),
    ("Use least privilege", "Security", "Grant accounts only the permissions needed for their work."),
    ("Review application logs", "Monitoring", "Look for repeated errors and unexpected sign-in failures."),
)


@app.get("/tips")
@login_required
def tips():
    categories = sorted({tip[1] for tip in TIPS})
    return render_template("tips.html", categories=categories)


@app.get("/api/tips")
@login_required
def search_tips():
    query = request.args.get("query", "").strip().casefold()
    category = request.args.get("category", "")
    sort = request.args.get("sort", "title")

    if len(query) > 100 or sort not in ("title", "category"):
        return {"error": "Enter a shorter search or choose a valid sort."}, 400
    if category and category not in {tip[1] for tip in TIPS}:
        return {"error": "Choose a valid category."}, 400

    matches = [
        {"title": title, "category": group, "description": description}
        for title, group, description in TIPS
        if (not category or category == group)
        and query in f"{title} {group} {description}".casefold()
    ]
    matches.sort(key=lambda tip: (tip[sort].casefold(), tip["title"].casefold()))
    return {"tips": matches}


def update_incident(result):
    incident = Incident.query.filter_by(
        service_id=result.service_id,
        recovered_at=None,
    ).first()

    if result.outcome == "Passed":
        if incident is not None:
            incident.recovered_at = result.checked_at
        return

    if incident is not None:
        return

    recent_checks = (
        CheckResult.query.filter_by(service_id=result.service_id)
        .order_by(CheckResult.id.desc())
        .limit(INCIDENT_FAILURE_THRESHOLD)
        .all()
    )
    if len(recent_checks) != INCIDENT_FAILURE_THRESHOLD:
        return
    if any(check.outcome == "Passed" for check in recent_checks):
        return

    db.session.add(Incident(
        service_id=result.service_id,
        opened_at=result.checked_at,
        failure_outcome=result.outcome,
        actual_status=result.status,
        suggestion=INCIDENT_SUGGESTIONS.get(
            result.outcome, "Review the latest check result and endpoint settings."
        ),
    ))


def valid_form_token():
    expected = session.get("services_csrf", "").encode("ascii")
    submitted = request.form.get("csrf_token", "").encode("utf-8")
    return bool(expected) and secrets.compare_digest(expected, submitted)


def can_check(service):
    return service.url in APPROVED_URLS and 1 <= service.timeout_seconds <= 30


def latest_check(service_id):
    result = (
        CheckResult.query.filter_by(service_id=service_id)
        .order_by(CheckResult.checked_at.desc(), CheckResult.id.desc())
        .first()
    )

    if result is None:
        return None

    return {
        "actual_status": result.status,
        "response_ms": result.response_ms,
        "outcome": result.outcome,
        "checked_at": result.checked_at.isoformat(),
    }


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


@app.route("/")
def home():
    return render_template("home.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("home"))

    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not full_name or not email or not password or not confirm_password:
            flash("Please complete every field.", "error")
        elif password != confirm_password:
            flash("The passwords do not match.", "error")
        elif len(password) < 8:
            flash("The password must be at least 8 characters.", "error")
        elif User.query.filter_by(email=email).first():
            flash("An account with that email already exists.", "error")
        else:
            new_user = User(full_name=full_name, email=email)
            new_user.set_password(password)
            db.session.add(new_user)
            db.session.commit()

            flash("Account created. You can now log in.", "success")
            return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("home"))

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        user = User.query.filter_by(email=email).first()

        if user and user.check_password(password):
            login_user(user)
            flash("You are now logged in.", "success")
            return redirect(url_for("home"))

        flash("The email or password is incorrect.", "error")

    return render_template("login.html")


@app.route("/logout")
@login_required
def logout():
    session.pop("services_csrf", None)
    logout_user()
    flash("You have been logged out.", "success")
    return redirect(url_for("home"))


def service_form_values():
    return {
        "name": request.form.get("name", "").strip(),
        "url": request.form.get("url", "").strip(),
        "expected_status": request.form.get("expected_status", type=int),
        "timeout_seconds": request.form.get("timeout_seconds", type=int),
        "expected_text": request.form.get("expected_text", "").strip() or None,
    }


def service_form_error(values):
    if not 1 <= len(values["name"]) <= 100:
        return "Enter a service name between 1 and 100 characters."
    if values["url"] not in APPROVED_URLS:
        return "Select an approved monitoring URL."
    if not 100 <= (values["expected_status"] or 0) <= 599:
        return "Enter an expected HTTP status between 100 and 599."
    if not 1 <= (values["timeout_seconds"] or 0) <= 30:
        return "Enter a timeout between 1 and 30 seconds."
    if len(values["expected_text"] or "") > 250:
        return "Expected response text must be 250 characters or fewer."
    return None


@app.route("/services", methods=["GET", "POST"])
@login_required
def services():
    if request.method == "POST":
        if not valid_form_token():
            return "Invalid form token. Reload the page and try again.", 400

        values = service_form_values()
        error = service_form_error(values)
        if not error:
            db.session.add(MonitoredService(owner_id=current_user.id, **values))
            db.session.commit()
            flash("Service saved.", "success")
            return redirect(url_for("services"))

        flash(error, "error")

    if "services_csrf" not in session:
        session["services_csrf"] = secrets.token_urlsafe(32)

    return render_template(
        "services.html",
        csrf_token=session["services_csrf"],
        approved_urls=APPROVED_URLS,
    )


@app.route("/services/<int:service_id>/edit", methods=["POST"])
@login_required
def edit_service(service_id):
    if not valid_form_token():
        return "Invalid form token. Reload the page and try again.", 400

    service = MonitoredService.query.filter_by(
        id=service_id, owner_id=current_user.id
    ).first_or_404()
    values = service_form_values()
    error = service_form_error(values)
    if error:
        flash(error, "error")
    else:
        for field, value in values.items():
            setattr(service, field, value)
        db.session.commit()
        flash("Service updated.", "success")

    return redirect(url_for("services"))


@app.route("/services/<int:service_id>/delete", methods=["POST"])
@login_required
def delete_service(service_id):
    if not valid_form_token():
        return "Invalid form token. Reload the page and try again.", 400

    service = MonitoredService.query.filter_by(
        id=service_id, owner_id=current_user.id
    ).with_for_update().first_or_404()
    CheckResult.query.filter_by(service_id=service.id).delete()
    Incident.query.filter_by(service_id=service.id).delete()
    IncidentReport.query.filter_by(service_id=service.id).delete()
    db.session.delete(service)
    db.session.commit()
    flash("Service removed.", "success")
    return redirect(url_for("services"))


def record_service_check(service):
    service_id = service.id
    settings = (
        service.url,
        service.expected_status,
        service.timeout_seconds,
        service.expected_text,
    )

    # Callers check the approved URL list. The HTTP client does not follow redirects.
    target = urlsplit(service.url)
    connection_class = HTTPSConnection if target.scheme == "https" else HTTPConnection
    connection = connection_class(target.hostname, timeout=service.timeout_seconds)
    started = monotonic()
    actual_status = None
    response_ms = None

    try:
        connection.request("GET", target.path)
        with connection.getresponse() as response:
            actual_status = response.status
            response_ms = round((monotonic() - started) * 1000)

            outcome = "Failed"
            if actual_status == service.expected_status:
                if not service.expected_text:
                    outcome = "Passed"
                else:
                    body = response.read(MAX_RESPONSE_BYTES).decode(
                        "utf-8", errors="replace"
                    )
                    if service.expected_text in body:
                        outcome = "Passed"
                    else:
                        outcome = "Missing expected text"
    except TimeoutError:
        outcome = "Timed out"
    except (OSError, HTTPException):
        outcome = "Connection failed"
    finally:
        connection.close()

    current = (
        MonitoredService.query.filter_by(id=service_id)
        .populate_existing()
        .with_for_update()
        .first()
    )
    if current is None or settings != (
        current.url,
        current.expected_status,
        current.timeout_seconds,
        current.expected_text,
    ):
        db.session.rollback()
        return False

    result = CheckResult(
        service_id=service_id,
        status=actual_status,
        response_ms=response_ms,
        outcome=outcome,
        checked_at=datetime.now(timezone.utc),
    )
    db.session.add(result)
    db.session.flush()
    update_incident(result)
    db.session.commit()
    return True


@app.route("/services/<int:service_id>/check", methods=["POST"])
@login_required
def check_service(service_id):
    if not valid_form_token():
        return "Invalid form token. Reload the page and try again.", 400

    service = MonitoredService.query.filter_by(
        id=service_id, owner_id=current_user.id
    ).first_or_404()

    if not can_check(service):
        flash("Update this service to use an approved URL and timeout.", "error")
        return redirect(url_for("services"))

    if record_service_check(service):
        flash("Check recorded.", "success")
    else:
        flash("The service changed before the check finished. Try again.", "error")
    return redirect(url_for("services"))


@app.route("/services/<int:service_id>/history")
@login_required
def service_history(service_id):
    service = MonitoredService.query.filter_by(
        id=service_id, owner_id=current_user.id
    ).first_or_404()
    checks = (
        CheckResult.query.filter_by(service_id=service.id)
        .order_by(CheckResult.checked_at.desc(), CheckResult.id.desc())
        .limit(50)
        .all()
    )
    incidents = (
        Incident.query.filter_by(service_id=service.id)
        .order_by(Incident.opened_at.desc(), Incident.id.desc())
        .limit(50)
        .all()
    )
    reports = (
        IncidentReport.query.filter_by(service_id=service.id)
        .order_by(IncidentReport.id.desc())
        .all()
    )
    if "services_csrf" not in session:
        session["services_csrf"] = secrets.token_urlsafe(32)
    return render_template(
        "service_history.html",
        reports=reports,
        report_statuses=REPORT_STATUSES,
        csrf_token=session["services_csrf"],
        service=service,
        checks=checks,
        incidents=incidents,
        incident_failure_threshold=INCIDENT_FAILURE_THRESHOLD,
    )


@app.post("/services/<int:service_id>/reports")
@app.post("/services/<int:service_id>/reports/<int:report_id>")
@login_required
def change_report(service_id, report_id=None):
    if not valid_form_token():
        return "Invalid form token. Reload the page and try again.", 400

    service = MonitoredService.query.filter_by(
        id=service_id, owner_id=current_user.id
    ).with_for_update().first_or_404()

    report = None
    if report_id is not None:
        report = IncidentReport.query.filter_by(
            id=report_id, service_id=service.id
        ).first_or_404()

    action = request.form.get("action")
    if action == "delete" and report is not None:
        db.session.delete(report)
        message = "Incident report deleted."
    elif action == "save":
        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()
        status = request.form.get("status")

        if (
            not 1 <= len(title) <= 100
            or not 1 <= len(description) <= 2000
            or status not in REPORT_STATUSES
        ):
            flash("Enter a title, a description, and a valid status.", "error")
            return redirect(url_for("service_history", service_id=service.id))

        if report is None:
            report = IncidentReport(service_id=service.id)
            db.session.add(report)
        report.title = title
        report.description = description
        report.status = status
        message = "Incident report saved."
    else:
        return "Invalid report action.", 400

    db.session.commit()
    flash(message, "success")
    return redirect(url_for("service_history", service_id=service.id))


def check_saved_services():
    service_ids = [row.id for row in db.session.query(MonitoredService.id).all()]
    db.session.rollback()
    recorded = 0

    for service_id in service_ids:
        service = db.session.get(MonitoredService, service_id)
        if service is not None and can_check(service) and record_service_check(service):
            recorded += 1
        db.session.remove()

    click.echo(f"Scheduled checks completed. Recorded {recorded} result(s).")


@app.cli.command("check-saved-services")
def run_scheduled_checks():
    if db.engine.dialect.name != "postgresql":
        check_saved_services()
        return

    # Only one scheduled run may hold this PostgreSQL lock at a time.
    with db.engine.connect() as connection:
        if not connection.execute(text("SELECT pg_try_advisory_lock(342003)")).scalar():
            click.echo("Another scheduled run is already active.")
            return
        try:
            check_saved_services()
        finally:
            connection.execute(text("SELECT pg_advisory_unlock(342003)"))


@app.route("/api/services")
def search_services():
    if not current_user.is_authenticated:
        return {"error": "Log in to search your services."}, 401

    search = request.args.get("query", "").strip()
    if len(search) > 100:
        return {"error": "Search must be 100 characters or fewer."}, 400

    query = MonitoredService.query.filter_by(owner_id=current_user.id)

    if search:
        query = query.filter(
            db.func.lower(MonitoredService.name).contains(
                search.lower(), autoescape=True
            )
        )

    matches = query.order_by(MonitoredService.id.desc()).limit(100).all()
    results = []

    for service in matches:
        check_url = None
        if can_check(service):
            check_url = url_for("check_service", service_id=service.id)

        results.append({
            "id": service.id,
            "name": service.name,
            "url": service.url,
            "expected_status": service.expected_status,
            "timeout_seconds": service.timeout_seconds,
            "expected_text": service.expected_text,
            "last_check": latest_check(service.id),
            "check_url": check_url,
            "history_url": url_for("service_history", service_id=service.id),
            "edit_url": url_for("edit_service", service_id=service.id),
            "delete_url": url_for("delete_service", service_id=service.id),
        })

    return {"services": results}


@app.route("/health")
def health():
    return {"status": "healthy"}, 200


with app.app_context():
    with db.engine.begin() as connection:
        # Let one worker at a time check and create PostgreSQL tables.
        if connection.dialect.name == "postgresql":
            connection.execute(text("SELECT pg_advisory_xact_lock(342002)"))
        db.metadata.create_all(bind=connection)


if __name__ == "__main__":
    app.run(debug=True)
