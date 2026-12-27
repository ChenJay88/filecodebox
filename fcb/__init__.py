# -*- coding: utf-8 -*-
"""Flask application factory for FileCodeBox."""
import json
import logging
import os

from flask import Flask, abort, g, jsonify, request
from flask.sessions import SecureCookieSessionInterface

from fcb.cleanup import start_cleanup_thread
from fcb.config import ABS_MAX_BYTES, paths
from fcb.db import init_db
from fcb.routes.admin import admin_bp
from fcb.routes.cli import cli_bp
from fcb.routes.collect import collect_bp
from fcb.routes.mcp import mcp_bp
from fcb.routes.p2p import p2p_bp
from fcb.routes.inbox import inbox_bp
from fcb.routes.public import public_bp
from fcb.security import _is_trusted_proxy, issue_upload_ticket, load_or_create_secret_key

_log = logging.getLogger("filecodebox")


def _is_effective_https():
    if request.is_secure:
        return True
    if _is_trusted_proxy((request.remote_addr or "").strip()):
        proto = (request.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
        return proto == "https"
    return False


def _is_api_path():
    p = request.path or ""
    return (
        p.startswith("/api/")
        or p == "/mcp"
        or p.startswith("/mcp/")
        or p == "/upload"
        or p.startswith("/upload/")
        or p.startswith("/raw/")
    )


class AdaptiveSessionInterface(SecureCookieSessionInterface):
    """Set Secure cookie flag automatically on HTTPS while allowing local HTTP self-hosting."""

    def get_cookie_secure(self, app):
        mode = (os.environ.get("COOKIE_SECURE") or "auto").strip().lower()
        if mode in ("1", "true", "yes"):
            return True
        if mode in ("0", "false", "no"):
            return False
        return _is_effective_https()


def create_app(data_dir=None, start_cleanup=True):
    if data_dir:
        paths.configure(data_dir, create=True)
    else:
        paths.configure(os.environ.get("DATA_DIR", "/data"), create=True)

    root_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    static_dir = os.path.join(root_dir, "static")

    app = Flask(__name__, static_folder=static_dir, static_url_path="/static")
    app.session_interface = AdaptiveSessionInterface()
    app.config["MAX_CONTENT_LENGTH"] = ABS_MAX_BYTES + 8 * 1024 * 1024
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["PERMANENT_SESSION_LIFETIME"] = 7 * 24 * 3600

    init_db()
    app.secret_key = load_or_create_secret_key()

    app.register_blueprint(public_bp)
    app.register_blueprint(inbox_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(p2p_bp)
    app.register_blueprint(collect_bp)
    app.register_blueprint(cli_bp)
    app.register_blueprint(mcp_bp)

    @app.before_request
    def _block_static_backups():
        # Never serve editor/deploy backups that happen to sit in static/.
        if request.path.startswith("/static/") and (
            ".bak" in request.path or request.path.endswith("~")
        ):
            abort(404)

    @app.errorhandler(404)
    def handle_404(err):
        if _is_api_path():
            return jsonify({"error": "not_found"}), 404
        return err

    @app.errorhandler(405)
    def handle_405(err):
        if _is_api_path():
            return jsonify({"error": "method_not_allowed"}), 405
        return err

    @app.errorhandler(413)
    def handle_413(err):
        if _is_api_path():
            return jsonify({"error": "too_large"}), 413
        return err

    @app.errorhandler(500)
    def handle_500(err):
        _log.exception("Unhandled server error on %s %s", request.method, request.path)
        if _is_api_path():
            return jsonify({"error": "internal_error"}), 500
        return err

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
        if _is_effective_https():
            resp.headers["Strict-Transport-Security"] = "max-age=15552000"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'wasm-unsafe-eval' https://challenges.cloudflare.com; "
            "worker-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: https:; "
            "connect-src 'self' https: blob:; "
            "frame-src 'self' https://challenges.cloudflare.com; "
            "object-src 'none'; base-uri 'self'; form-action 'self'"
        )
        if request.path.startswith("/static/") and request.args.get("v"):
            resp.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        elif request.path.startswith("/static/") or request.path in (
            "/favicon.ico",
            "/favicon.svg",
            "/apple-touch-icon.png",
        ):
            resp.headers["Cache-Control"] = "public, max-age=604800"
        elif _is_api_path():
            resp.headers.setdefault("Cache-Control", "no-store")
        else:
            resp.headers.setdefault("Cache-Control", "no-cache")
        # Single-use upload ticket: if this request consumed one (or passed
        # Turnstile), hand back the next link in the chain on every JSON
        # response that does not already carry one, so a code_taken retry
        # does not strand the browser without a ticket.
        chain = getattr(g, "ticket_chain", None)
        if chain is not None and resp.mimetype == "application/json" and not resp.direct_passthrough:
            try:
                body = resp.get_json(silent=True)
            except Exception:
                body = None
            if isinstance(body, dict) and "upload_ticket" not in body:
                nxt = issue_upload_ticket(chain)
                if nxt:
                    body["upload_ticket"] = nxt
                    resp.set_data(json.dumps(body))
        return resp

    if start_cleanup:
        start_cleanup_thread()

    return app
