# Authentication application for SO1KS.
#
# This module combines the account database, browser sessions, password hashing,
# Discord sign-in/linking, OAuth authorization, OIDC discovery, token handling,
# rate limiting, internal status checks, and HTTP error pages.
#
# It is an integration service: browser routes create an authenticated session,
# OAuth routes exchange that session for authorization codes and access tokens,
# and internal applications verify account state through the shared-secret endpoint.
from http.client import HTTPException
import re
# Regular expressions enforce username syntax and validate OAuth/email-related strings.

from argon2 import PasswordHasher
# PasswordHasher is the single Argon2 implementation used for registration and password changes.
from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    session,
)
# The Flask helpers above provide rendering, request access, redirects, flash messages, and sessions.
from flask_wtf.csrf import CSRFProtect
# CSRFProtect protects browser form endpoints; token POST is intentionally exempt.
from flask_limiter import Limiter
# Limiter applies route-specific brute-force protection.
from flask_limiter.util import get_remote_address
# The visitor IP address is the limiter's default identity key.
from sqlalchemy import text, func
# SQLAlchemy text executes the health query; func.lower supports case-insensitive matching.
from sqlalchemy.exc import IntegrityError
# IntegrityError catches unique constraints racing at account/database boundaries.

from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError
# These exceptions distinguish malformed hashes and password mismatches from successful verification.
from uuid import UUID
# UUID conversion keeps session IDs out of the database until their shape is validated.

from config import Config
# Config reads environment-backed database, secret, and session settings.
from extensions import db, migrate, authorization_server
# Extensions provide SQLAlchemy, migrations, and the shared OAuth server.
from models import User, PasswordCredential, DiscordAccount
# These account models represent local users and external provider links.
from oidc_models import (
    OAuthClient,
    OAuthAuthorizationCode,
    OAuthToken,
)
# OAuth models persist clients, authorization codes, and issued credentials.

from oauth_grants import (
    SO1KSAuthorizationCodeGrant,
    SO1KSOpenIDCode,
)
# Custom grant classes implement SO1KS authorization-code and OIDC behavior.
from oauth_pkce import RequiredS256CodeChallenge
from oauth_pending import create_pending
# Pending OAuth state is stored in Redis with a short-lived browser-bound reference.
from oauth_pending import consume_validated_pending
# Consuming pending state removes it after a valid login/account redirect.
from oauth_pending import validate_pending

import os
# Environment variables supply secrets, hostnames, database names, and operational flags.
from urllib.parse import quote, urlencode
# URL quoting protects Redis credentials and OAuth parameters in URLs.
import json
# JSON parses account-status and external API responses.
import urllib.request
# urllib performs the internal account-status request.
import urllib.error
# urllib error types are handled by Discord callback exception handling.
import requests
# requests exchanges Discord authorization codes and reads provider identity data.
from authlib.oauth2.rfc6749 import OAuth2Request
from authlib.oauth2.rfc6749.requests import BasicOAuth2Payload

import secrets
# secrets creates cryptographically random OAuth state and browser-binding values.
from joserfc.jwk import RSAKey
# RSAKey loads the public OIDC verification key.
from werkzeug.middleware.proxy_fix import ProxyFix
# ProxyFix normalizes headers from the reverse proxy for host and scheme handling.


class PaymentRequired(HTTPException):
    code = 402
    description = "Payment is required to access this resource."


class VariantAlsoNegotiates(HTTPException):
    code = 506
    description = "The server encountered a content negotiation configuration error."


class InsufficientStorage(HTTPException):
    code = 507
    description = "The server cannot store the representation needed to complete the request."


class LoopDetected(HTTPException):
    code = 508
    description = "The server detected an infinite loop while processing the request."


class NotExtended(HTTPException):
    code = 510
    description = "Further HTTP extensions are required to fulfill the request."


class NetworkAuthenticationRequired(HTTPException):
    code = 511
    description = "Network authentication is required."


# Create the Flask application and load all configuration from environment-backed
# application settings. ProxyFix tells Flask to trust one reverse-proxy hop for
# scheme, host, and client-address headers.
app = Flask(__name__)
# A named Flask application binds templates, static assets, routes, and extension state.
app.config.from_object(Config)
# Config supplies SQLAlchemy and Flask secret settings.
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

# Real OAuth code issuance is enabled after validation of the Redis request.
app.config["OAUTH_CODE_ISSUANCE_ENABLED"] = True
# This process-local kill switch can temporarily block creation of new authorization codes.


@app.context_processor
def discord_page_message():
    # Pop Discord feedback so a refresh does not repeat the same success or error message.
    # Templates read these one-time flash-style messages once and then remove them.
    # This keeps Discord success/errors visible after redirects without duplication.
    return {
        "discord_error": session.pop("discord_error", None),
        "discord_success": session.pop("discord_success", None),
    }

db.init_app(app)
migrate.init_app(app, db)

# Authlib asks this callback for a registered OAuth client whenever it processes
# an authorization or token request. Disabled clients are intentionally invisible.
def query_client(client_id):
    # Authlib calls this whenever it needs to resolve an OAuth client.
    # The enabled filter prevents disabled or revoked integrations from continuing.
    return db.session.scalar(
        db.select(OAuthClient).where(
            OAuthClient.client_id == client_id,
            OAuthClient.enabled.is_(True),
        )
    )


def save_token(token, request):
    # This callback converts Authlib's issued-token dictionary into a persistent row.
    # Bearer is used as the default token type when the grant response does not specify it.
    # Persist the access and refresh credentials only after an authorized grant
    # has been accepted. The request object supplies both client and account.
    oauth_token = OAuthToken(
        client_id=request.client.client_id,
        user_id=request.user.id,
        token_type=token.get("token_type", "Bearer"),
        access_token=token["access_token"],
        refresh_token=token.get("refresh_token"),
        scope=token.get("scope", ""),
        expires_in=token.get("expires_in", 3600),
    )
    db.session.add(oauth_token)
    db.session.commit()
    # Commit the Discord link before showing success or redirecting.
    return oauth_token


authorization_server.init_app(
    app,
    query_client=query_client,
    save_token=save_token,
)

authorization_server.register_grant(
    SO1KSAuthorizationCodeGrant,
    extensions=[
        RequiredS256CodeChallenge(required=True),
        SO1KSOpenIDCode(),
    ],
)

csrf = CSRFProtect(app)
# Browser form POSTs are protected by CSRF unless a route explicitly exempts itself.

# Flask-Limiter stores counters in Redis so rate limits survive process restarts
# and remain consistent across multiple authentication containers.
redis_password = os.environ["REDIS_PASSWORD"]
# Redis credentials are required because pending OAuth state and limiter counters depend on Redis.

if not redis_password:
    # Failing startup is safer than running without the required rate-limit/pending-state storage.
    raise RuntimeError("REDIS_PASSWORD is not configured")

limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=[],
    storage_uri=(
        f"redis://default:{quote(redis_password, safe='')}@"
        f"{os.environ.get('REDIS_HOST', '127.0.0.1')}:"
        f"{os.environ.get('REDIS_PORT', '6379')}/"
        f"{os.environ.get('REDIS_DB', '0')}"
    ),
    storage_options={
        "socket_connect_timeout": 3,
        "socket_timeout": 3,
    },
    key_prefix="so1ks-auth-limiter",
)

password_hasher = PasswordHasher()
# One shared Argon2 instance avoids repeated object setup for password operations.



def complete_login_session(user_id, remember=False):
    # This function is the common session-finalization path for password and Discord login.
    # Establish a fresh browser session after password or Discord authentication.
    # OAuth and logout continuation values are preserved across this session reset.
    user = db.session.get(User, user_id)
    if user is not None and user.is_banned:
        session.clear()
        flash("This account has been banned.", "error")
        return False

    pending_ref = session.get("oauth_pending_ref")
    # Preserve pending OAuth state because it belongs to the browser, not the old login session.
    browser_binding = session.get("oauth_browser_binding")
    # Browser binding links pending state to this exact browser session.
    post_logout_redirect = session.get("post_logout_redirect")
    # Preserve a requested logout destination across the account-session replacement.

    session.clear()
    # Clear every old session value before establishing the new account identity.
    session["user_id"] = str(user_id)
    # Store the UUID as text because Flask sessions use JSON-compatible values.
    session.permanent = remember

    if pending_ref and browser_binding:
        session["oauth_pending_ref"] = pending_ref
        session["oauth_browser_binding"] = browser_binding
    if post_logout_redirect:
        session["post_logout_redirect"] = post_logout_redirect
    return True


@app.before_request
def block_banned_users():
    # This guard protects every route that has a browser session. Static assets
    # bypass it, while API paths return JSON instead of rendering a login redirect.
    if "user_id" not in session:
        # Anonymous requests need no account lookup.
        return None
    if request.path.startswith("/static/"):
        # Static assets do not represent account activity and should remain available.
        return None
    try:
        # Argon2 verification occurs outside the database write transaction.
        # Database lookup is guarded because Flask session values are client-side state.
        # Verification compares the supplied password against the stored Argon2 hash.
        # Resolve the browser UUID and verify the latest account state from the database.
        user = db.session.get(User, UUID(session["user_id"]))
    except (ValueError, TypeError):
        # A malformed session UUID cannot authorize a provider link.
        # Malformed session IDs indicate stale data, tampering, or an old cookie format.
        session.clear()
        return redirect(url_for("login"))
    if user is not None and user.is_banned:
        # Ban enforcement is shared across browser and API routes.
        session.clear()
        if request.path.startswith("/api/"):
            # API clients receive machine-readable ban status instead of an HTML redirect.
            return {"error": "account_banned"}, 403
        # Browser clients are sent back to login after the session is removed.
        return redirect(url_for("login"))
    return None


@app.route("/")
@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def login():
    # GET renders the login form. POST performs a rate-limited local credential
    # lookup, allowing either username or email as the identifier.
    if request.method == "POST":
        # POST is the only branch that reads and verifies credentials.
        # Strip the identifier before matching; passwords are kept exact and never trimmed.
        identifier = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = None
# The initial value distinguishes a missing account from an account with no credential.

        # Empty and oversized identifiers return no lookup instead of issuing a database query.
        if identifier and len(identifier) <= 255:
            # Username and email lookup use case-insensitive matching for a friendly login experience.
            user = db.session.scalar(
                db.select(User).where(
                    (func.lower(User.username) == identifier.lower()) |
                    (func.lower(User.email) == identifier.lower())
                )
            )

        authenticated = False
# Authentication starts false so failed or partial account state cannot pass by accident.

        if user and user.password_credential:
            # Ban the account before password verification so a banned account cannot
            # produce an authenticated session even if it knows the password.
            if user.is_banned:
                flash("This account has been banned.", "error")
                return render_template("login.html"), 403
            try:
                # Argon2 verification deliberately returns false for malformed or mismatched hashes.
                authenticated = PasswordHasher().verify(
                    user.password_credential.password_hash,
                    password
                )
            except (VerificationError, InvalidHashError):
                # Malformed and mismatched hashes both fail authentication without leaking details.
                authenticated = False

        if not authenticated:
            # One generic message avoids revealing whether the username or password was wrong.
            flash("Invalid username/email or password.", "error")
            return render_template("login.html"), 401

        # Authentication success creates a fresh session and may preserve OAuth resume state.
        complete_login_session(
            user.id,
            remember=request.form.get("remember") == "yes",
        )

        if (
            session.get("oauth_pending_ref")
            and session.get("oauth_browser_binding")
        ):
            # Network, HTTP, JSON, and missing-ID failures share a generic user-facing message.
            # Missing or mismatched state is an OAuth verification failure.
            # Resume the original OAuth request rather than sending the user to /account.
            return redirect(url_for("oauth_resume"))

        return redirect("/account")

    return render_template("login.html")



@app.route("/tos")
@app.route("/terms")
def terms_of_service():
    # The terms route is public and renders only the static policy template.
    return render_template("tos.html")


@app.route("/privacy")
@app.route("/privacy-policy")
def privacy_policy():
    # The privacy route is public and intentionally shares no account-specific data.
    return render_template("privacy.html")


@app.route("/account")
def account():
    # The account route validates the session UUID and resolves the latest database
    # record so deleted, invalid, or banned accounts cannot remain logged in.
    # Parse the session value into a UUID before querying, since it came from browser state.
    user_id = session.get("user_id")

    if not user_id:
        # A missing session UUID is an anonymous browser, not a database lookup failure.
        return redirect(url_for("login"))

    try:
        user = db.session.get(User, UUID(user_id))
    except (ValueError, TypeError):
        # Invalid UUID text in session storage is stale or tampered state.
        session.clear()
        return redirect(url_for("login"))

    if user is None:
        # The browser session may outlive deletion of the database account.
        # The account may have been deleted after the browser cookie was issued.
        session.clear()
        return redirect(url_for("login"))
    if user.is_banned:
        # Banned users cannot read their account page, even if their cookie remains valid.
        session.clear()
        return {
            "error": "access_denied",
            "error_description": "This account has been banned.",
        }, 403
    if user.is_banned:
        session.clear()
        return {
            "error": "access_denied",
            "error_description": "This account has been banned.",
        }, 403

    return render_template("account.html", user=user)


def get_discord_credentials():
    # Centralize Discord configuration validation so login and linking use identical
    # client IDs and callback URLs.
    client_id = os.environ.get("DISCORD_CLIENT_ID")
    client_secret = os.environ.get("DISCORD_CLIENT_SECRET")
    redirect_uri = os.environ.get(
        "DISCORD_REDIRECT_URI",
        "https://login.so1ks.org/auth/discord/callback",
    )

    if not client_id or not client_secret:
        raise RuntimeError("Discord OAuth credentials are not configured")

    return client_id, client_secret, redirect_uri


def unique_discord_username(discord_username):
    # Discord display names are normalized into the local username format.
    # Characters are replaced, length is bounded, and numeric suffixes avoid collisions.
    # Convert Discord names to SO1KS username characters before uniqueness checks.
    base = re.sub(r"[^A-Za-z0-9_]", "_", discord_username or "")
    base = re.sub(r"_+", "_", base).strip("_")
    if len(base) < 3:
        # Very short or punctuation-only Discord names receive a readable fallback.
        base = "discord"
    base = base[:30]

    candidate = base
    suffix = 1
    # The loop continues until a case-insensitive username collision is resolved.
    while db.session.scalar(
        db.select(User).where(func.lower(User.username) == candidate.lower())
    ):
        suffix_text = "_" + str(suffix)
        candidate = base[:30 - len(suffix_text)] + suffix_text
        suffix += 1

    return candidate


def fetch_discord_identity(code):
    # Exchange the browser authorization code for a Discord access token, then
    # retrieve the identity's ID, name, email, and verification status.
    # The authorization code is exchanged first because it is required before profile access.
    client_id, client_secret, redirect_uri = get_discord_credentials()

    token_body = urlencode({
        "client_id": client_id,
        "client_secret": client_secret,
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
    }).encode("ascii")

    response = requests.post(
        "https://discord.com/api/v10/oauth2/token",
        data=token_body,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
            "User-Agent": "SO1KS-Auth/1.0",
        },
        timeout=10,
    )
    response.raise_for_status()
    token = response.json()

    access_token = token.get("access_token")
    if not access_token:
        # No access token means the exchange cannot authorize the identity-profile request.
        raise ValueError("Discord did not return an access token")

    response = requests.get(
        "https://discord.com/api/v10/users/@me",
        headers={
            "Authorization": "Bearer " + access_token,
            "User-Agent": "SO1KS-Auth/1.0",
            "Accept": "application/json",
        },
        timeout=10,
    )
    response.raise_for_status()
    identity = response.json()

    if not isinstance(identity.get("id"), str):
        # Discord's stable numeric ID is required to create or locate a local provider link.
        raise ValueError("Discord did not return a user ID")

    return identity


@app.route("/auth/discord/login")
@limiter.limit("10 per minute")
def discord_login():
    # State must be stored before redirecting away because the callback must prove
    # that it belongs to this browser and not a separate cross-site request.
    # Login mode records a random state token and starts Discord authorization.
    # The source parameter supports redirecting a registration visitor back after login.
    client_id, _client_secret, redirect_uri = get_discord_credentials()
    # The secret is not needed to build the authorization redirect, only to exchange the code.
    state = secrets.token_urlsafe(32)
    # State must be unpredictable and stored only in this browser session.
    session["discord_oauth_state"] = state
    session["discord_oauth_mode"] = "login"
    session["discord_oauth_return"] = (
        "register"
        if request.args.get("source") == "register"
        else "login"
    )

    parameters = urlencode({
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": "identify email",
        "state": state,
    })
    return redirect("https://discord.com/oauth2/authorize?" + parameters)


@app.route("/auth/discord/link")
@limiter.limit("10 per minute")
def discord_link():
    # Linking never creates a second account; it only attaches the provider ID to this session.
    # Linking requires an existing SO1KS session. It uses the same Discord flow
    # but attaches the returned Discord ID to that account instead of creating/login.
    if not session.get("user_id"):
        # Linking is available only to an already authenticated SO1KS account.
        return redirect(url_for("login"))

    client_id, _client_secret, redirect_uri = get_discord_credentials()
    state = secrets.token_urlsafe(32)
    session["discord_oauth_state"] = state
    session["discord_oauth_mode"] = "link"
    session["discord_oauth_return"] = "account"

    parameters = urlencode({
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": "identify email",
        "state": state,
    })
    return redirect("https://discord.com/oauth2/authorize?" + parameters)


@app.route("/auth/discord/callback")
@limiter.limit("10 per minute")
def discord_callback():
    # Pop all Discord mode/state values before processing so callback replay cannot reuse them.
    # This callback validates state, exchanges the code, and chooses login versus
    # linking behavior from server-side session values rather than untrusted parameters.
    returned_state = request.args.get("state", "")
    # State returned by Discord is checked against the session value below.
    stored_state = session.pop("discord_oauth_state", "")
    # Pop state immediately so callback replay cannot use it twice.
    mode = session.pop("discord_oauth_mode", "login")
    return_page = session.pop("discord_oauth_return", "login")

    def discord_destination():
        # Centralize all callback redirects so cancelled or failed authorization
        # returns to the page that initiated it.
        # Choose the user-facing return page while preserving account-link intent.
        if mode == "link" or return_page == "account":
            if session.get("user_id"):
                return url_for("account")
        if return_page == "register":
            return url_for("register")
        return url_for("login")

    if (
        not returned_state
        or not stored_state
        or not secrets.compare_digest(returned_state, stored_state)
    ):
        # A mismatch is treated as verification failure, not as an account/link success.
        session["discord_error"] = "Discord sign-in could not be verified. Please try again."
        return redirect(discord_destination())

    if request.args.get("error"):
        # Provider denial/cancellation is not treated as an identity-fetch failure.
        # Discord cancellation is reported as a normal redirect rather than an exchange failure.
        session["discord_error"] = "Discord authorization was cancelled."
        return redirect(discord_destination())

    code = request.args.get("code")
    if not code:
        # Successful authorization responses are required to include a code.
        session["discord_error"] = "Discord did not return an authorization code."
        return redirect(discord_destination())

    try:
        identity = fetch_discord_identity(code)
    except (
        requests.RequestException,
        urllib.error.HTTPError,
        urllib.error.URLError,
        ValueError,
        json.JSONDecodeError,
    ):
        app.logger.exception("Discord OAuth callback failed")
        session["discord_error"] = "Discord sign-in failed. Please try again."
        return redirect(discord_destination())

    discord_id = identity["id"]
    discord_username = (
        identity.get("global_name")
        or identity.get("username")
        or "Discord"
    )

    if mode == "link":
        # Link mode uses the logged-in account rather than creating or selecting another account.
        # Linking mode first verifies session ownership, then prevents Discord-ID reuse.
        user_id = session.get("user_id")
        if not user_id:
            return redirect(url_for("login"))

        try:
            user = db.session.get(User, UUID(user_id))
        except (ValueError, TypeError):
            session.clear()
            return redirect(url_for("login"))

        if user is None:
            session.clear()
            return redirect(url_for("login"))

        existing = db.session.scalar(
            db.select(DiscordAccount).where(
                DiscordAccount.discord_id == discord_id
            )
        )
        if existing and existing.user_id != user.id:
            # Reject provider reassignment if another SO1KS account already owns this Discord ID.
            session["discord_error"] = "That Discord account is already linked to another SO1KS account."
            return redirect(url_for("account"))

        linked = user.discord_account
        if linked is None:
            # Create and attach a new DiscordAccount for a user who has never linked one.
            linked = DiscordAccount(
                discord_id=discord_id,
                username=discord_username,
            )
            linked.user = user
            db.session.add(linked)
        else:
            # No existing Discord link means this identity may belong to a new account.
            # Update the existing link's provider ID and display name.
            linked.discord_id = discord_id
            linked.username = discord_username

        db.session.commit()
        session["discord_success"] = "Discord account linked successfully."
        return redirect(url_for("account"))

    linked = db.session.scalar(
        db.select(DiscordAccount).where(
            DiscordAccount.discord_id == discord_id
        )
    )

    if linked:
        # Existing provider links bypass account creation and enter normal login state.
        if not complete_login_session(linked.user_id):
            return redirect(url_for("login"))
    else:
        email = identity.get("email")
        email_verified = identity.get("verified") is True

        if email:
            # Only a nonempty provider email participates in the duplicate-email check.
            email = email.strip().lower()
            existing_email = db.session.scalar(
                db.select(User).where(User.email == email)
            )
            if existing_email:
                # Avoid attaching an email address that is already authoritative for another account.
                email = None

        user = User(
            username=unique_discord_username(discord_username),
            email=email,
            email_verified=email_verified,
        )
        linked = DiscordAccount(
            discord_id=discord_id,
            username=discord_username,
        )
        linked.user = user
        db.session.add_all([user, linked])
        # One transaction creates both the account and its provider relationship.
        db.session.commit()
        if not complete_login_session(user.id):
            return redirect(url_for("login"))

    if session.get("oauth_pending_ref") and session.get("oauth_browser_binding"):
        return redirect(url_for("oauth_resume"))

    return redirect(url_for("account"))


@app.route("/change-password", methods=["GET"])
def change_password_page():
    # The GET route performs session checks before rendering the password form.
    user_id = session.get("user_id")

    if not user_id:
        return redirect(url_for("login"))

    try:
        user = db.session.get(User, UUID(user_id))
    except (ValueError, TypeError):
        session.clear()
        return redirect(url_for("login"))

    if user is None:
        session.clear()
        return redirect(url_for("login"))

    return render_template("change_password.html", user=user)


@app.route("/account/change-password", methods=["POST"])
@limiter.limit("5 per minute")
def change_password():
    # Password change verifies the current secret, validates the replacement, and
    # hashes only after all checks pass. Argon2 hashing is intentionally repeated per call.
    user_id = session.get("user_id")

    if not user_id:
        return redirect(url_for("login"))

    try:
        user = db.session.get(User, UUID(user_id))
    except (ValueError, TypeError):
        session.clear()
        return redirect(url_for("login"))

    if user is None or user.password_credential is None:
        session.clear()
        return redirect(url_for("login"))

    current_password = request.form.get("current_password", "")
    # The current password is a required proof that the active browser owns the account.
    new_password = request.form.get("new_password", "")
    confirm_password = request.form.get("confirm_password", "")

    try:
        password_matches = password_hasher.verify(
            user.password_credential.password_hash,
            current_password,
        )
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        # Hash failures and wrong passwords follow the same denial path.
        password_matches = False

    if not password_matches:
        # Re-verifying the current password prevents logged-in users from changing secrets blindly.
        flash("Current password is incorrect.", "error")
        return redirect(url_for("change_password_page"))

    if len(new_password) < 8:
        flash("New password must be at least 8 characters.", "error")
        return redirect(url_for("change_password_page"))

    if len(new_password) > 1024:
        flash("New password is too long.", "error")
        return redirect(url_for("change_password_page"))

    if new_password != confirm_password:
        flash("New passwords do not match.", "error")
        return redirect(url_for("change_password_page"))

    if current_password == new_password:
        flash("New password must be different from the current password.", "error")
        return redirect(url_for("change_password_page"))

    try:
        user.password_credential.password_hash = password_hasher.hash(
            new_password
        )
        db.session.commit()
    except Exception:
        # Roll back database work and log the server-side failure for operators.
        db.session.rollback()
        app.logger.exception("Password change failed")
        flash("Something went wrong. Please try again.", "error")
        return redirect(url_for("change_password_page"))

    flash("Password changed successfully.", "success")
    return redirect(url_for("account"))


@app.route("/logout", methods=["POST"])
def logout():
    # Logout deliberately clears the complete Flask session. The SO1KS website is
    # given a cross-service logout redirect when an OAuth browser session requested it.
    post_logout_redirect = session.get("post_logout_redirect")
    session.clear()
    if post_logout_redirect == "https://so1ks.org/":
        return redirect("https://so1ks.org/logout")
    return redirect(url_for("login"))

@app.route("/register", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def register():
    # POST validates the complete username/email/password tuple before hashing.
    # Database constraints remain the final uniqueness guard against races.
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get(
            "confirm_password", ""
        )

        # Validate username
        if not re.fullmatch(r"[A-Za-z0-9_]{3,30}", username):
            flash(
                "Username must be 3\u201330 characters and contain "
                "only letters, numbers, or underscores.",
                "error",
            )

        # Basic email validation
        elif (
            len(email) > 255
            or not re.fullmatch(
                r"[^@\s]+@[^@\s]+\.[^@\s]+", email
            )
        ):
            flash("Enter a valid email address.", "error")

        elif len(password) < 8:
            flash(
                "Password must be at least 8 characters.",
                "error",
            )

        elif len(password) > 1024:
            flash("Password is too long.", "error")

        elif password != confirm_password:
            flash("Passwords do not match.", "error")

        elif db.session.scalar(
            db.select(User).where( 
                func.lower(User.username) == username.lower()
            )
        ):
            flash("That username is unavailable.", "error")

        elif db.session.scalar(
            db.select(User).where(User.email == email)
        ):
            flash(
                "An account with that email already exists.",
                "error",
            )

        else:
            try:
                user = User(
                    username=username,
                    email=email,
                    email_verified=False,
                )

                credential = PasswordCredential(
                    password_hash=password_hasher.hash(password)
                )

                user.password_credential = credential

                db.session.add(user)
                db.session.commit()

                flash(
                    "Account created! You can now sign in.",
                    "success",
                )

                return redirect(url_for("login"))

            except IntegrityError:
                # A concurrent insert may race after the pre-checks; report it without exposing details.
                db.session.rollback()
                flash(
                    "That username or email is unavailable.",
                    "error",
                )

            except Exception:
                db.session.rollback()
                app.logger.exception(
                    "Account registration failed"
                )
                flash(
                    "Something went wrong. Please try again.",
                    "error",
                )

        return render_template(
            "register.html",
            username=username,
            email=email,
        ), 400

    return render_template("register.html")

@app.route("/oauth/authorize", methods=["GET"])
def oauth_authorize():
    # Validate pending OAuth state before asking the user to approve a client.
    user_id = session.get("user_id")
    if user_id:
        # Reject an OAuth authorization before consent if the browser session belongs to a banned user.
        try:
            logged_in_user = db.session.get(User, UUID(user_id))
        except (ValueError, TypeError):
            # A malformed session UUID means the browser session cannot prove its account.
            logged_in_user = None
        if logged_in_user is not None and logged_in_user.is_banned:
            session.clear()
            return {"error": "access_denied", "error_description": "This account has been banned."}, 403

    try:
        # Authlib validates protocol fields and returns a consent grant or an exception.
        grant = authorization_server.get_consent_grant()
    except Exception:
        app.logger.exception(
            "OAuth authorization request validation failed"
        )
        return {
            "error": "invalid_request",
            "error_description": "Invalid OAuth authorization request.",
        }, 400

    if grant is None:
        return {
            "error": "invalid_request",
            "error_description": "Unsupported OAuth authorization request.",
        }, 400

    browser_binding = session.get("oauth_browser_binding")

    if not browser_binding:
        # Create one random browser-binding value for this pending authorization.
        browser_binding = secrets.token_urlsafe(32)
        session["oauth_browser_binding"] = browser_binding

    payload = grant.request.payload
    # The payload contains the protocol values returned by the OAuth authorization request.

    pending_data = {
        "client_id": grant.request.client.client_id,
        "redirect_uri": payload.redirect_uri,
        "scope": grant.request.scope,
        "response_type": payload.response_type,
        "state": payload.state,
        "nonce": payload.data.get("nonce"),
        "code_challenge": payload.data.get("code_challenge"),
        "code_challenge_method": payload.data.get("code_challenge_method"),
        "browser_binding": browser_binding,
    }

    pending_ref = create_pending(pending_data)
    # Redis assigns a reference rather than placing every protocol field in the browser cookie.
    session["oauth_pending_ref"] = pending_ref

    # Preserve the local SO1KS return page so logout can leave the OAuth browser cleanly.
    if grant.request.client.client_id == "so1ks":
        session["post_logout_redirect"] = "https://so1ks.org/"

    if session.get("user_id"):
        return redirect(url_for("oauth_resume"))

    return redirect(url_for("login"))

def validate_pending_oauth_request(pending):
    # Treat Redis-backed OAuth state as untrusted. Revalidate the client, redirect,
    # response type, grant type, scopes, state shape, and PKCE challenge before use.
    if not isinstance(pending, dict):
        # Redis state must be a mapping; strings or expired/corrupt objects are invalid.
        return False

    client_id = pending.get("client_id")

    if not isinstance(client_id, str):
        # A client ID is required for every authorization request.
        return False

    oauth_client = query_client(client_id)

    if oauth_client is None:
        # Unknown or disabled clients cannot resume authorization.
        return False

    redirect_uri = pending.get("redirect_uri")

    if (
        not isinstance(redirect_uri, str)
        or not oauth_client.check_redirect_uri(redirect_uri)
    ):
        # The pending URI must exactly match an allowlisted client redirect.
        return False

    if pending.get("response_type") != "code":
        # This server currently resumes authorization-code requests only.
        return False

    if not oauth_client.check_response_type("code"):
        # The registered client must explicitly permit the requested response mode.
        return False

    if not oauth_client.check_grant_type("authorization_code"):
        # The client must be allowed to use authorization codes.
        return False

    scope = pending.get("scope")

    if not isinstance(scope, str):
        # Scope data must remain a string so it can be parsed consistently.
        return False

    requested_scopes = scope.split()

    if (
        not requested_scopes
        or oauth_client.get_allowed_scope(scope).split()
        != requested_scopes
        or "openid" not in requested_scopes
    ):
        return False

    challenge = pending.get("code_challenge")

    if (
        not isinstance(challenge, str)
        or not re.fullmatch(r"[A-Za-z0-9_-]{43}", challenge)
    ):
        # PKCE S256 challenges are 43-character unpadded base64url values.
        return False

    if pending.get("code_challenge_method") != "S256":
        # Plain PKCE is rejected; S256 is the required challenge method.
        return False

    state = pending.get("state")

    if state is not None and not isinstance(state, str):
        return False

    return True

def rebuild_oauth_authorization_request(pending):
    """
    Reconstruct the original authorization request from
    server-validated, Redis-backed pending parameters.
    """
    if not validate_pending_oauth_request(pending):
        # Never reconstruct or replay state that fails the complete server-side validation.
        raise ValueError("Invalid pending OAuth request")

    parameters = {
        "client_id": pending["client_id"],
        "redirect_uri": pending["redirect_uri"],
        "response_type": pending["response_type"],
        "scope": pending["scope"],
        "code_challenge": pending["code_challenge"],
        "code_challenge_method": pending["code_challenge_method"],
    }

    for optional in ("state", "nonce"):
        if pending.get(optional) is not None:
            # Optional OAuth correlation values are copied only when present.
            parameters[optional] = pending[optional]

    uri = "https://login.so1ks.org/oauth/authorize?" + urlencode(parameters)
    oauth_request = OAuth2Request(
        "GET",
        uri,
        headers={"Host": "login.so1ks.org"},
    )
    oauth_request.payload = BasicOAuth2Payload(parameters)
    return oauth_request

@app.route("/oauth/resume", methods=["GET"])
def oauth_resume():
    # Consume browser-bound pending OAuth state after login or registration.
    # The pending reference is single-use and is removed before code issuance.
    if not session.get("user_id"):
        # Pending authorization requires an account session before code issuance.
        return redirect(url_for("login"))

    reference = session.get("oauth_pending_ref")
    browser_binding = session.get("oauth_browser_binding")

    if not reference or not browser_binding:
        # Either missing value means there is no valid browser-bound pending request.
        return redirect(url_for("account"))

    pending = consume_validated_pending(reference, browser_binding)
    session.pop("oauth_pending_ref", None)
    session.pop("oauth_browser_binding", None)

    if not pending or not validate_pending_oauth_request(pending):
        # Invalid, expired, mismatched, or consumed state returns to the account page.
        return redirect(url_for("account"))

    try:
        user = db.session.get(User, UUID(session["user_id"]))
    except (ValueError, TypeError):
        return redirect(url_for("login"))

    if user is None:
        session.clear()
        return redirect(url_for("login"))

    if not app.config["OAUTH_CODE_ISSUANCE_ENABLED"]:
        # A temporary kill switch prevents new authorization codes without stopping login.
        return {
            "error": "temporarily_unavailable",
            "error_description": "OAuth code issuance is disabled.",
        }, 503

    try:
        oauth_request = rebuild_oauth_authorization_request(pending)
        return authorization_server.create_authorization_response(
            request=oauth_request,
            grant_user=user,
        )
    except Exception:
        db.session.rollback()
        app.logger.exception("OAuth authorization-code creation failed")
        return {
            "error": "server_error",
            "error_description": "Authorization failed.",
        }, 500

@app.route("/oauth/token", methods=["POST"])
@csrf.exempt
def oauth_token():
    # Token clients authenticate outside the browser CSRF model, so this endpoint
    # is exempt from CSRF. Authlib validates grant, client, redirect, PKCE, and scope.
    try:
        # Authlib owns grant dispatch and credential validation for this endpoint.
        return authorization_server.create_token_response()
    except Exception:
        db.session.rollback()
        app.logger.exception("OAuth token exchange failed")
        return {
            "error": "server_error",
            "error_description": "Token issuance failed.",
        }, 500


@app.route("/.well-known/openid-configuration")
def oidc_discovery():
    # OIDC clients read this public document to discover endpoints, algorithms,
    # supported response modes, scopes, grant types, and claim names.
    issuer = "https://login.so1ks.org"
    return {
        "issuer": issuer,
        "authorization_endpoint": issuer + "/oauth/authorize",
        # Authorization starts consent and may redirect to login if no account session exists.
        "token_endpoint": issuer + "/oauth/token",
        # The token endpoint is the confidential/server-to-server exchange.
        "userinfo_endpoint": issuer + "/oauth/userinfo",
        # Userinfo discloses scope-approved account claims.
        "jwks_uri": issuer + "/.well-known/jwks.json",
        # JWKS publishes the public key used to verify issued signed tokens.
        "response_types_supported": ["code"],
        # Only authorization-code exchange is advertised.
        "subject_types_supported": ["public"],
        # Subjects are presented as public opaque account identifiers.
        "id_token_signing_alg_values_supported": ["RS256"],
        # RS256 is the only advertised ID-token signing algorithm.
        "scopes_supported": ["openid", "profile", "email"],
        # OpenID, profile, and email scopes describe the advertised claim set.
        "token_endpoint_auth_methods_supported": ["client_secret_basic"],
        # Confidential clients authenticate with HTTP Basic client credentials.
        "grant_types_supported": ["authorization_code"],
        # Refresh behavior may exist in token storage but is not advertised here as a separate grant.
        "code_challenge_methods_supported": ["S256"],
        # PKCE is mandatory and only S256 is accepted.
        "claims_supported": [
            "sub",
            # Subject identifies the local account without exposing internal details.
            "iss",
            # Issuer identifies this login service.
            "aud",
            # Audience identifies the OAuth client for which a token was issued.
            "iat",
            # Issued-at records when a token became valid.
            "exp",
            # Expiration prevents indefinite use of an access or ID token.
            "nonce",
            # Nonce correlates an OIDC response with its browser request.
            "preferred_username",
            # Preferred username is the local SO1KS account name.
            "name",
            # Name mirrors the username in profile claims.
            "email",
            # Email is disclosed only under the email scope.
            "email_verified",
            # Email verification tracks whether the provider or account flow confirmed it.
            "person_verified",
            # Person verification is a separate administrative status.
            "permissions",
            # Permissions expose authorized capability names.
            "is_banned",
        ],
    }


@app.route("/.well-known/jwks.json")
def oidc_jwks():
    # This endpoint exposes only the public RSA verification key. Signature issuance
    # requires the separate private key and is never performed by this public route.
    with open("/app/oidc_public.pem", "rb") as key_file:
        # Open the public key only; this route never reads or exposes the private signing key.
        public_key = RSAKey.import_key(
            key_file.read(),
            {"kid": "so1ks-oidc-1"},
        )
    # Convert the imported RSA key into the JWK dictionary format.
    jwk = public_key.as_dict()
    jwk["use"] = "sig"
    jwk["alg"] = "RS256"
    jwk["kid"] = "so1ks-oidc-1"
    return {"keys": [jwk]}


@app.route("/internal/users/<uuid:user_id>/status")
def internal_user_status(user_id):
    # Other local services use this endpoint to synchronize ban, verification, and
    # permission state. A constant-time shared-secret comparison prevents timing leaks.
    secret = request.headers.get("X-SO1KS-Internal-Secret")
    expected = os.environ.get("SO1KS_INTERNAL_STATUS_SECRET")
    if not expected or not secret or not secrets.compare_digest(secret, expected):
        return {"error": "forbidden"}, 403
    user = db.session.get(User, user_id)
    if user is None:
        return {"is_banned": False, "found": False}, 404
    return {
        "is_banned": user.is_banned,
        "found": True,
        "username": user.username,
        "person_verified": user.person_verified,
        "permissions": [permission.name for permission in user.permissions],
    }


@app.route("/oauth/userinfo")
def oauth_userinfo():
    # Validate the bearer token, expiry, revocation state, account existence, and
    # scope. Profile/email claims are returned only when their corresponding scope exists.
    authorization = request.headers.get("Authorization", "")
    if not authorization.startswith("Bearer "):
        # The userinfo endpoint requires an explicit Bearer authorization header.
        return {"error": "invalid_token"}, 401

    access_token = authorization.removeprefix("Bearer ").strip()
    oauth_token = db.session.scalar(
        db.select(OAuthToken).where(
            OAuthToken.access_token == access_token,
        )
    )
    if oauth_token is None or oauth_token.is_expired() or oauth_token.is_revoked():
        # Unknown, expired, and revoked credentials are intentionally indistinguishable.
        return {"error": "invalid_token"}, 401

    user = db.session.get(User, oauth_token.user_id)
    if user is None or user.is_banned:
        # Deleted or banned accounts cannot be used to disclose profile claims.
        return {"error": "invalid_token"}, 401

    result = {"sub": str(user.id)}
    scope = oauth_token.get_scope().split()
    if "profile" in scope:
        # Profile scope adds display-name claims.
        result.update({
            "preferred_username": user.username,
            "name": user.username,
        })
    if "email" in scope:
        # Email scope adds address and verification claims.
        result.update({
            "email": user.email,
            "email_verified": user.email_verified,
        })
    result["person_verified"] = user.person_verified
    result["permissions"] = [
        permission.name for permission in user.permissions
    ]
    return result

@app.route("/health/database")
def database_health():
    # The SELECT is a real SQL round trip, not just a Flask-process alive check.
    # A real SELECT proves SQL connectivity rather than merely checking process uptime.
    try:
        db.session.execute(text("SELECT 1"))
        return {"database": "connected"}, 200

    except Exception:
        app.logger.exception(
            "Database health check failed"
        )
        return {"database": "unavailable"}, 503

@app.errorhandler(400)
def bad_request(_error):
    return render_template("http-codes/400.html"), 400


@app.errorhandler(401)
def unauthorized(_error):
    return render_template("http-codes/401.html"), 401


@app.errorhandler(PaymentRequired)
def payment_required(_error):
    return render_template("http-codes/402.html"), 402


@app.errorhandler(403)
def forbidden(_error):
    return render_template("http-codes/403.html"), 403


@app.errorhandler(404)
def not_found(_error):
    return render_template("http-codes/404.html"), 404


@app.errorhandler(405)
def method_not_allowed(_error):
    return render_template("http-codes/405.html"), 405


@app.errorhandler(428)
def precondition_required(_error):
    return render_template("http-codes/428.html"), 428


@app.errorhandler(429)
def too_many_requests(_error):
    return render_template("http-codes/429.html"), 429


@app.errorhandler(431)
def request_header_fields_too_large(_error):
    return render_template("http-codes/431.html"), 431


@app.errorhandler(451)
def unavailable_for_legal_reasons(_error):
    return render_template("http-codes/451.html"), 451


@app.errorhandler(500)
def internal_error(_error):
    return render_template("http-codes/500.html"), 500


@app.errorhandler(501)
def not_implemented(_error):
    return render_template("http-codes/501.html"), 501


@app.errorhandler(502)
def bad_gateway(_error):
    return render_template("http-codes/502.html"), 502


@app.errorhandler(503)
def service_unavailable(_error):
    return render_template("http-codes/503.html"), 503


@app.errorhandler(504)
def gateway_timeout(_error):
    return render_template("http-codes/504.html"), 504


@app.errorhandler(505)
def http_version_not_supported(_error):
    return render_template("http-codes/505.html"), 505


@app.errorhandler(VariantAlsoNegotiates)
def variant_also_negotiates(_error):
    return render_template("http-codes/506.html"), 506


@app.errorhandler(InsufficientStorage)
def insufficient_storage(_error):
    return render_template("http-codes/507.html"), 507


@app.errorhandler(LoopDetected)
def loop_detected(_error):
    return render_template("http-codes/508.html"), 508


@app.errorhandler(NotExtended)
def not_extended(_error):
    return render_template("http-codes/510.html"), 510


@app.errorhandler(NetworkAuthenticationRequired)
def network_authentication_required(_error):
    return render_template("http-codes/511.html"), 511


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5001,
        debug=False,
    )