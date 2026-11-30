import os
import secrets
from time import time
from urllib.parse import urlencode

from authlib.integrations.base_client import OAuthError
from authlib.integrations.flask_client import OAuth
from flask import flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_user, logout_user
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from app import User, app, db

issuer = os.environ["COGNITO_ISSUER"]
client_id = os.environ["COGNITO_CLIENT_ID"]
client_secret = os.environ["COGNITO_CLIENT_SECRET"]
domain = os.environ["COGNITO_DOMAIN"].rstrip("/")
site_url = os.environ["SERVICE_CHECK_PUBLIC_URL"].rstrip("/")
callback_url = site_url + "/auth/cognito/callback"
link_timeout = 600

oauth = OAuth(app)
cognito = oauth.register(
    name="cognito",
    client_id=client_id,
    client_secret=client_secret,
    server_metadata_url=issuer.rstrip("/") + "/.well-known/openid-configuration",
    client_kwargs={
        "scope": "openid email",
        "code_challenge_method": "S256",
    },
)


class CognitoIdentity(db.Model):
    __tablename__ = "cognito_identities"

    subject = db.Column(db.String(255), primary_key=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        unique=True,
    )


with app.app_context():
    with db.engine.begin() as connection:
        if connection.dialect.name == "postgresql":
            connection.execute(text("SELECT pg_advisory_xact_lock(342002)"))
        CognitoIdentity.__table__.create(connection, checkfirst=True)


@app.before_request
def require_cognito_session():
    if current_user.is_authenticated and not session.get("cognito_signed_in"):
        logout_user()


def start_cognito_login():
    if current_user.is_authenticated:
        return redirect(url_for("services"))

    session.pop("pending_cognito", None)
    return cognito.authorize_redirect(callback_url)


def finish_cognito_login(user):
    session.clear()
    login_user(user)
    session["cognito_signed_in"] = True
    return redirect(url_for("services"))


app.view_functions["login"] = start_cognito_login
app.view_functions["register"] = start_cognito_login


@app.get("/auth/cognito/callback")
def cognito_callback():
    try:
        token = cognito.authorize_access_token()
    except (OAuthError, ValueError):
        flash("Sign-in could not be completed. Please try again.", "error")
        return redirect(url_for("home"))

    claims = token.get("userinfo") or {}
    subject = claims.get("sub")
    email = str(claims.get("email") or "").strip().lower()

    if not subject or not email or claims.get("email_verified") is not True:
        flash("Confirm your email with Cognito before signing in.", "error")
        return redirect(url_for("home"))

    identity = db.session.get(CognitoIdentity, subject)
    if identity is not None:
        user = db.session.get(User, identity.user_id)
        if user is not None:
            return finish_cognito_login(user)

    session["pending_cognito"] = {
        "subject": subject,
        "email": email,
        "expires": int(time()) + link_timeout,
        "csrf": secrets.token_urlsafe(32),
    }
    return redirect(url_for("cognito_account_setup"))


@app.route("/auth/cognito/account", methods=["GET", "POST"])
def cognito_account_setup():
    pending = session.get("pending_cognito")
    if pending is None or pending["expires"] < int(time()):
        session.pop("pending_cognito", None)
        flash("Sign in again to continue account setup.", "error")
        return redirect(url_for("home"))

    if request.method == "GET":
        return render_template("cognito_account.html", pending=pending)

    submitted = request.form.get("csrf_token", "")
    if not secrets.compare_digest(
        submitted.encode("utf-8"), pending["csrf"].encode("utf-8")
    ):
        return "Invalid form token. Reload the page and try again.", 400

    action = request.form.get("action")
    if action == "link":
        email = request.form.get("legacy_email", "").strip().lower()
        password = request.form.get("legacy_password", "")

        if email != pending["email"]:
            flash("Use the same email you verified with Cognito.", "error")
            return redirect(url_for("cognito_account_setup"))

        user = User.query.filter_by(email=pending["email"]).first()
        if user is None or not user.check_password(password):
            flash("The existing email or password is incorrect.", "error")
            return redirect(url_for("cognito_account_setup"))

        if CognitoIdentity.query.filter_by(user_id=user.id).first():
            flash("That account is already linked to a Cognito sign-in.", "error")
            return redirect(url_for("cognito_account_setup"))

    elif action == "create":
        name = request.form.get("full_name", "").strip()
        if not 1 <= len(name) <= 100:
            flash("Enter a name between 1 and 100 characters.", "error")
            return redirect(url_for("cognito_account_setup"))

        if User.query.filter_by(email=pending["email"]).first():
            flash("An account already uses this email. Link it above.", "error")
            return redirect(url_for("cognito_account_setup"))

        user = User(full_name=name, email=pending["email"])
        user.set_password(secrets.token_urlsafe(48))
        db.session.add(user)

    else:
        return "Unknown account action.", 400

    try:
        db.session.flush()
        db.session.add(CognitoIdentity(subject=pending["subject"], user_id=user.id))
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        flash("That account or sign-in is already linked. Sign in again.", "error")
        return redirect(url_for("home"))

    return finish_cognito_login(user)


def cognito_logout():
    logout_user()
    session.clear()
    query = urlencode({"client_id": client_id, "logout_uri": site_url + "/"})
    return redirect(domain + "/logout?" + query)


app.view_functions["logout"] = cognito_logout