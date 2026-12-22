import functools
import hmac
import re
import secrets
import threading
import time
from collections import defaultdict
from datetime import datetime, timezone
from urllib.parse import quote
from flask import session, redirect, request, jsonify, render_template, g
from sqlalchemy.exc import IntegrityError
from werkzeug.security import generate_password_hash, check_password_hash

from db.database import get_session
from db.models import User

# Paths reachable with no session at all. Static assets are matched by the
# Flask endpoint name ("static"), not the URL path.
_PUBLIC_PATHS = {"/login", "/logout", "/register"}

# POST endpoints that generate a read-only download rather than mutating
# anything -- exempted from the viewer read-only gate below.
_VIEWER_ALLOWED_POST_PATHS = {"/api/findings/export", "/api/investigation/log-chat"}

_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
_DUMMY_PW_HASH = generate_password_hash("iai-constant-time-dummy-password")

# Simple in-memory sliding-window rate limiter for /login and /register.
_RATE_LOCK = threading.Lock()
_AUTH_ATTEMPTS = defaultdict(list)
_RATE_WINDOW_SECONDS = 300
_MAX_AUTH_ATTEMPTS = 15
_MAX_IP_AUTH_ATTEMPTS = 40

_LOGIN_INFO_MESSAGES = {
    "logged_out": "You have been signed out.",
    "password_changed": "Password updated. Please sign in again.",
    "registered": "Registration submitted! An administrator must approve your account before you can sign in.",
    "session_expired": "Your session expired. Please sign in again.",
}


def _prune_auth_attempts_locked(cutoff: float) -> None:
    """Remove expired timestamps and delete empty buckets to prevent unbounded growth."""
    stale_keys = []
    for k, timestamps in _AUTH_ATTEMPTS.items():
        kept = [t for t in timestamps if t >= cutoff]
        if kept:
            _AUTH_ATTEMPTS[k] = kept
        else:
            stale_keys.append(k)
    for k in stale_keys:
        _AUTH_ATTEMPTS.pop(k, None)


def _is_rate_limited(bucket_key: str, max_attempts: int = _MAX_AUTH_ATTEMPTS) -> bool:
    now = time.time()
    cutoff = now - _RATE_WINDOW_SECONDS
    with _RATE_LOCK:
        if len(_AUTH_ATTEMPTS) > 500:
            _prune_auth_attempts_locked(cutoff)
        attempts = [t for t in _AUTH_ATTEMPTS.get(bucket_key, ()) if t >= cutoff]
        if attempts:
            _AUTH_ATTEMPTS[bucket_key] = attempts
        else:
            _AUTH_ATTEMPTS.pop(bucket_key, None)
        return len(attempts) >= max_attempts


def _record_auth_attempt(bucket_key: str) -> None:
    now = time.time()
    cutoff = now - _RATE_WINDOW_SECONDS
    with _RATE_LOCK:
        if len(_AUTH_ATTEMPTS) > 500:
            _prune_auth_attempts_locked(cutoff)
        _AUTH_ATTEMPTS[bucket_key].append(now)


def _clear_auth_attempts(bucket_key: str) -> None:
    with _RATE_LOCK:
        _AUTH_ATTEMPTS.pop(bucket_key, None)


def get_csrf_token() -> str:
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def _validate_csrf() -> bool:
    expected = session.get("csrf_token")
    if not expected:
        return False
    provided = request.headers.get("X-CSRFToken") or request.form.get("csrf_token") or ""
    if not provided:
        return False
    return hmac.compare_digest(str(expected), str(provided))


def _admin_needs_initial_password_change() -> bool:
    with get_session() as db_session:
        admin = db_session.query(User).filter(User.role == "admin").first()
        return bool(
            admin
            and admin.must_change_password
            and check_password_hash(admin.password_hash, "changeme")
        )


def current_user():
    if hasattr(g, "_current_user_loaded"):
        return g._current_user

    user_id = session.get("user_id")
    if not user_id:
        g._current_user_loaded = True
        g._current_user = None
        return None

    with get_session() as db_session:
        user = db_session.get(User, user_id)
        if (not user
                or user.approval_status != "approved"
                or session.get("session_version") != user.session_version):
            session.clear()
            g._current_user_loaded = True
            g._current_user = None
            return None
        result = {
            "id": user.id,
            "username": user.username,
            "role": user.role,
            "approval_status": user.approval_status,
            "must_change_password": user.must_change_password,
        }
        g._current_user_loaded = True
        g._current_user = result
        return result


def _unauthenticated_response():
    if request.path.startswith("/api/"):
        return jsonify({"success": False, "error": "Authentication required"}), 401
    encoded_next = quote(request.path, safe="/")
    return redirect(f"/login?next={encoded_next}")


def _forbidden_response(message: str = "Admin access required"):
    if request.path.startswith("/api/"):
        return jsonify({"success": False, "error": message}), 403
    return render_template("forbidden.html", message=message), 403


def role_required(*roles):
    """Decorator for routes that need a role stricter than the global gate."""
    def decorator(view):
        @functools.wraps(view)
        def wrapped(*args, **kwargs):
            user = current_user()
            if not user:
                return _unauthenticated_response()
            if user["role"] not in roles:
                return _forbidden_response()
            return view(*args, **kwargs)
        return wrapped
    return decorator


def _safe_next_path(next_path) -> str:
    """Only allow a local, same-origin path for the post-login redirect."""
    if (not next_path or not isinstance(next_path, str)
            or not next_path.startswith("/") or next_path.startswith("//")
            or "://" in next_path or "\\" in next_path
            or any(ord(c) < 0x20 for c in next_path)):
        return "/"
    return next_path


def register_auth(app):
    @app.before_request
    def _global_auth_gate():
        if request.endpoint == "static":
            return None

        # Ensure every browsing session has a CSRF token ready before any POST.
        get_csrf_token()

        # Global CSRF check on every state-changing request.
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            if not _validate_csrf():
                if request.path.startswith("/api/"):
                    return jsonify({"success": False, "error": "Invalid or missing CSRF token. Reload the page and try again."}), 403
                return render_template("forbidden.html", message="Invalid or expired security token (CSRF). Please go back, reload the page, and try again."), 403

        if request.path in _PUBLIC_PATHS:
            return None

        user = current_user()
        if not user:
            return _unauthenticated_response()

        # Maintenance mode blocks non-admin users while letting the admin operate.
        if app.config.get("MAINTENANCE_MODE") and user["role"] != "admin":
            if request.path.startswith("/api/"):
                return jsonify({"success": False, "error": "Server is currently in maintenance mode."}), 503
            return render_template("forbidden.html", message="The server is currently in maintenance mode. Please try again shortly."), 503

        if user["must_change_password"] and request.path not in ("/change-password",):
            if request.path.startswith("/api/"):
                return jsonify({"success": False, "error": "Password change required", "must_change_password": True}), 403
            return redirect("/change-password")

        if (request.path == "/management" or request.path.startswith("/management/")
                or request.path.startswith("/api/management/")):
            if user["role"] != "admin":
                return _forbidden_response()

        # 'viewer' is read-only, enforced globally.
        if user["role"] == "viewer" and request.method in ("POST", "PUT", "PATCH", "DELETE"):
            if request.path not in ("/logout", "/change-password") and request.path not in _VIEWER_ALLOWED_POST_PATHS:
                return _forbidden_response("Viewer accounts are read-only.")
        return None

    @app.context_processor
    def _inject_template_globals():
        return {
            "current_user": current_user(),
            "csrf_token": get_csrf_token(),
        }

    @app.route("/login", methods=["GET", "POST"])
    def login_page():
        show_default_hint = _admin_needs_initial_password_change()
        if request.method == "GET":
            info_key = (request.args.get("info") or "").strip()
            return render_template(
                "login.html",
                error=None,
                info=_LOGIN_INFO_MESSAGES.get(info_key),
                show_default_hint=show_default_hint,
            )

        client_ip = request.remote_addr or "local"
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        rate_key = f"login:{client_ip}:{username.lower()}"
        ip_rate_key = f"login_ip:{client_ip}"

        if _is_rate_limited(rate_key) or _is_rate_limited(ip_rate_key, _MAX_IP_AUTH_ATTEMPTS):
            return render_template(
                "login.html",
                error="Too many failed sign-in attempts. Please wait a few minutes and try again.",
                info=None,
                show_default_hint=show_default_hint,
            ), 429

        with get_session() as db_session:
            user = db_session.query(User).filter(User.username == username).first()
            pw_ok = check_password_hash(user.password_hash, password) if user else check_password_hash(_DUMMY_PW_HASH, password)
            if not user or not pw_ok:
                _record_auth_attempt(rate_key)
                _record_auth_attempt(ip_rate_key)
                return render_template(
                    "login.html",
                    error="Invalid username or password.",
                    info=None,
                    show_default_hint=show_default_hint,
                ), 401

            if user.approval_status == "pending":
                return render_template(
                    "login.html",
                    error="Your account is pending administrator approval. You cannot sign in until approved.",
                    info=None,
                    show_default_hint=show_default_hint,
                ), 403
            if user.approval_status == "rejected":
                return render_template(
                    "login.html",
                    error="Your registration request was rejected by the administrator.",
                    info=None,
                    show_default_hint=show_default_hint,
                ), 403
            if user.approval_status != "approved":
                return render_template(
                    "login.html",
                    error="Your account has been disabled by the administrator.",
                    info=None,
                    show_default_hint=show_default_hint,
                ), 403

            _clear_auth_attempts(rate_key)
            user.last_login_at = datetime.now(timezone.utc).isoformat()
            session.clear()
            session.permanent = True
            session["user_id"] = user.id
            session["session_version"] = user.session_version
            session["csrf_token"] = secrets.token_urlsafe(32)

        next_path = _safe_next_path(request.args.get("next"))
        return redirect(next_path)

    @app.route("/register", methods=["GET", "POST"])
    def register_page():
        if request.method == "GET":
            return render_template("register.html", error=None, success=None)

        client_ip = request.remote_addr or "local"
        rate_key = f"register:{client_ip}"
        if _is_rate_limited(rate_key):
            return render_template(
                "register.html",
                error="Too many registration attempts. Please wait a few minutes and try again.",
                success=None,
            ), 429

        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        confirm_password = request.form.get("confirm_password") or ""

        if not _USERNAME_RE.fullmatch(username):
            return render_template(
                "register.html",
                error="Username must be 3-32 characters using letters, numbers, '.', '_' or '-'.",
                success=None,
            ), 400
        if len(password) < 8:
            return render_template(
                "register.html",
                error="Password must be at least 8 characters.",
                success=None,
            ), 400
        if password != confirm_password:
            return render_template(
                "register.html",
                error="Passwords do not match.",
                success=None,
            ), 400

        try:
            with get_session() as db_session:
                if db_session.query(User).filter(User.username == username).first():
                    _record_auth_attempt(rate_key)
                    return render_template(
                        "register.html",
                        error="That username is already taken.",
                        success=None,
                    ), 400
                db_session.add(User(
                    username=username,
                    password_hash=generate_password_hash(password),
                    role="analyst",
                    approval_status="pending",
                    session_version=1,
                    created_at=datetime.now(timezone.utc).isoformat(),
                    must_change_password=False,
                ))
        except IntegrityError:
            _record_auth_attempt(rate_key)
            return render_template(
                "register.html",
                error="That username is already taken.",
                success=None,
            ), 400

        _record_auth_attempt(rate_key)
        from bridge.hitl_bridge import bridge
        bridge.log_event("AUTH", f"New user registration pending admin approval: {username}", level="WARN")
        return render_template(
            "register.html",
            error=None,
            success="Registration submitted! An administrator must approve your account before you can sign in.",
        ), 201

    @app.route("/logout", methods=["POST"])
    def logout():
        session.clear()
        return redirect("/login")

    @app.route("/change-password", methods=["GET", "POST"])
    def change_password_page():
        user = current_user()
        if not user:
            return redirect("/login")
        if request.method == "GET":
            return render_template("change_password.html", error=None)

        current_password = request.form.get("current_password") or ""
        new_password = request.form.get("new_password") or ""
        confirm_password = request.form.get("confirm_password") or ""

        if len(new_password) < 8:
            return render_template("change_password.html", error="Password must be at least 8 characters."), 400
        if new_password != confirm_password:
            return render_template("change_password.html", error="Passwords do not match."), 400

        with get_session() as db_session:
            db_user = db_session.get(User, user["id"])
            if db_user is None:
                session.clear()
                return redirect("/login")
            if not db_user.must_change_password:
                if not current_password or not check_password_hash(db_user.password_hash, current_password):
                    return render_template("change_password.html", error="Current password is incorrect."), 400
            if check_password_hash(db_user.password_hash, new_password):
                return render_template("change_password.html", error="New password must be different from your current password."), 400
            db_user.password_hash = generate_password_hash(new_password)
            db_user.must_change_password = False
            db_user.session_version = (db_user.session_version or 1) + 1
            session["session_version"] = db_user.session_version
            session["csrf_token"] = secrets.token_urlsafe(32)

        return redirect("/")
