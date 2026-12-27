# -*- coding: utf-8 -*-
"""Flask application factory for FileCodeBox."""
import os

from flask import Flask, request
from flask.sessions import SecureCookieSessionInterface

from fcb.cleanup import start_cleanup_thread
from fcb.config import ABS_MAX_BYTES, paths
from fcb.db import init_db
from fcb.routes.admin import admin_bp
from fcb.routes.cli import cli_bp
from fcb.routes.collect import collect_bp
from fcb.routes.mcp import mcp_bp
from fcb.routes.p2p import p2p_bp
from fcb.routes.public import public_bp
from fcb.security import _is_trusted_proxy, load_or_create_secret_key


class AdaptiveSessionInterface(SecureCookieSessionInterface):
    """Set Secure cookie flag automatically on HTTPS while allowing local HTTP self-hosting."""

    def get_cookie_secure(self, app):
        mode = (os.environ.get("COOKIE_SECURE") or "auto").strip().lower()
        if mode in ("1", "true", "yes"):
            return True
        if mode in ("0", "false", "no"):
            return False
        if request.is_secure:
            return True
        if _is_trusted_proxy((request.remote_addr or "").strip()):
            proto = (request.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
            return proto == "https"
        return False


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
    app.register_blueprint(admin_bp)
    app.register_blueprint(p2p_bp)
    app.register_blueprint(collect_bp)
    app.register_blueprint(cli_bp)
    app.register_blueprint(mcp_bp)

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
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
        if request.path.startswith("/static/") or request.path in (
            "/favicon.ico",
            "/favicon.svg",
            "/apple-touch-icon.png",
        ):
            resp.headers["Cache-Control"] = "public, max-age=604800"
        return resp

    if start_cleanup:
        start_cleanup_thread()

    return app
