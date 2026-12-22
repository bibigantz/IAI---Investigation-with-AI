import os
import sys

if len(sys.argv) > 1 and sys.argv[1] == "--run-vol3":
    sys.argv = ["vol"] + sys.argv[2:]
    from volatility3.cli import main as _vol_main
    _vol_main()
    sys.exit(0)

if len(sys.argv) > 1 and sys.argv[1] == "--run-collector":
    from collectors.collector import main as _collector_main
    _collector_main(sys.argv[2:])
    sys.exit(0)

if len(sys.argv) > 1 and sys.argv[1] == "--run-ghidra-mcp":
    from core.ghidra_mcp_server import main as _ghidra_mcp_main
    _ghidra_mcp_main()
    sys.exit(0)

import time
from datetime import timedelta
from flask import Flask, jsonify, request

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    except Exception:
        pass
if hasattr(sys.stderr, "reconfigure"):
    try:
        sys.stderr.reconfigure(encoding="utf-8", errors="backslashreplace")
    except Exception:
        pass

from db.database import get_project_root, init_db

PROJECT_ROOT = get_project_root()
# Read-only assets (templates, static) live under sys._MEIPASS when frozen or
# next to app.py when running from source -- independent of IAI_DATA_DIR.
BUNDLE_ROOT = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))

app = Flask(
    __name__,
    template_folder=os.path.join(BUNDLE_ROOT, "templates"),
    static_folder=os.path.join(BUNDLE_ROOT, "static"),
)
app.config["PROJECT_ROOT"] = PROJECT_ROOT
app.config["BUNDLE_ROOT"] = BUNDLE_ROOT
app.config["UPLOAD_FOLDER"] = os.path.join(PROJECT_ROOT, "uploads")
app.config["SERVER_START_TIME"] = time.time()
app.config["MAINTENANCE_MODE"] = False
app.config["APP_VERSION"] = "2.0.0-offline"

# Upload body cap: Unlimited by default so multi-GB RAM dumps and full host
# collection ZIPs never hit HTTP 413; admins can cap via IAI_MAX_UPLOAD_MB or
# System Management -> Upload & Archive Limits.
_raw_max_upload_mb = (os.environ.get("IAI_MAX_UPLOAD_MB") or "").strip()
_max_upload_mb = 0
if _raw_max_upload_mb:
    try:
        _max_upload_mb = max(0, int(_raw_max_upload_mb))
    except ValueError:
        _max_upload_mb = 0
app.config["MAX_CONTENT_LENGTH"] = (_max_upload_mb * 1024 * 1024) if _max_upload_mb > 0 else None

# Session cookie hardening.
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("IAI_COOKIE_SECURE", "0") == "1"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=8)

os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

# Persisted rather than regenerated per-process so restarts don't invalidate
# every logged-in session.
_secret_key_path = os.path.join(PROJECT_ROOT, "instance", ".secret_key")
os.makedirs(os.path.dirname(_secret_key_path), exist_ok=True)
if not os.path.isfile(_secret_key_path) or os.path.getsize(_secret_key_path) < 32:
    _tmp_secret_path = f"{_secret_key_path}.{os.getpid()}.tmp"
    with open(_tmp_secret_path, "wb") as f:
        f.write(os.urandom(32))
    try:
        os.chmod(_tmp_secret_path, 0o600)
    except OSError:
        pass
    os.replace(_tmp_secret_path, _secret_key_path)
with open(_secret_key_path, "rb") as f:
    app.secret_key = f.read()


@app.after_request
def _apply_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    # Strict local-only CSP: zero external CDN/font/script/connect fetches.
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'",
    )
    return response


@app.errorhandler(413)
def _payload_too_large(_e):
    if request.path.startswith("/api/"):
        return jsonify({"success": False, "error": f"Upload exceeds maximum allowed size ({_max_upload_mb} MB)."}), 413
    return "Upload too large.", 413


@app.errorhandler(415)
def _unsupported_media_type(_e):
    if request.path.startswith("/api/"):
        return jsonify({"success": False, "error": "Expected application/json request body."}), 415
    return "Unsupported media type.", 415


init_db()

from web.auth import register_auth
register_auth(app)

from web.routes import register_routes
register_routes(app)

from web.management_routes import register_management_routes
register_management_routes(app)

from web.help_routes import register_help_routes
register_help_routes(app)

from core.retention_scheduler import start_background_checker
_is_debug = os.environ.get("IAI_DEBUG", "0") == "1"
if not _is_debug or os.environ.get("WERKZEUG_RUN_MAIN") == "true":
    start_background_checker(PROJECT_ROOT)


def run_server():
    host = os.environ.get("IAI_HOST", "127.0.0.1")
    try:
        port = int(os.environ.get("IAI_PORT", "5000"))
    except ValueError:
        port = 5000
    print("=" * 60)
    print("[SERVER] IAI (Investigate with AI) Platform Server Starting...")
    print(f"[SERVER] Dashboard URL: http://{host}:{port}/")
    print(f"[SERVER] Data Root: {PROJECT_ROOT}")
    print("=" * 60)
    if _is_debug:
        app.run(host=host, port=port, debug=True)
        return
    try:
        from waitress import serve
        _waitress_max = (_max_upload_mb * 1024 * 1024) if _max_upload_mb > 0 else (100 * 1024 * 1024 * 1024)
        serve(app, host=host, port=port, threads=8, max_request_body_size=_waitress_max)
    except ImportError:
        app.run(host=host, port=port, debug=False, threaded=True)


if __name__ == "__main__":
    run_server()
