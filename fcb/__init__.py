# -*- coding: utf-8 -*-
"""Flask application factory for FileCodeBox."""
import gzip
import json
import logging
import os

from flask import Flask, abort, g, jsonify, request
from flask.sessions import SecureCookieSessionInterface

from fcb.cleanup import start_cleanup_thread
from fcb.logging_setup import configure_logging
from fcb.config import ABS_MAX_BYTES, paths
from fcb.db import effective_max_bytes, effective_single_bytes, init_db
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
        proto = (request.headers.get("X-Forwarded-Proto") or "").split(",")[-1].strip().lower()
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



# ---- Per-route request body limits (H3) ---------------------------------- #
# The global MAX_CONTENT_LENGTH (30GB) is only a backstop. Each route gets
# a limit sized to what it legitimately accepts, applied in before_request
# BEFORE any multipart/JSON parsing or auth work, so an unauthenticated
# client cannot spool gigabytes to disk/tmpfs through a JSON or chunk
# endpoint. Werkzeug enforces request.max_content_length while parsing
# forms/JSON and while reading request.stream (chunked bodies included);
# a declared Content-Length over the limit is rejected immediately.
_JSON_BODY_LIMIT = 1024 * 1024          # init/complete/admin/p2p/manage JSON
_PART_BODY_LIMIT = 11 * 1024 * 1024     # 10MiB chunk + multipart overhead
_MCP_BODY_LIMIT = 25 * 1024 * 1024      # route cap is 24MiB (base64 shares)
_OVERHEAD = 8 * 1024 * 1024             # multipart/encryption overhead


def _configured_limit(single=False):
    """Configured effective upload ceiling + overhead, ABS-capped."""
    try:
        limit = effective_max_bytes()
        if single:
            limit = min(limit, effective_single_bytes())
    except Exception:
        limit = ABS_MAX_BYTES
    return min(limit, ABS_MAX_BYTES) + _OVERHEAD


def _body_limit_for_request():
    if request.method not in ("POST", "PUT", "PATCH", "DELETE"):
        return None
    path = request.path or ""
    if path in ("/api/upload/part", "/api/upload/v3/part"):
        return _PART_BODY_LIMIT
    if path == "/mcp":
        return _MCP_BODY_LIMIT
    if path.startswith("/mcp/upload/"):
        return _configured_limit(single=True)
    if path == "/api/upload":
        # Single-shot (possibly a multi-file encrypted container): the
        # configured per-item total is the ceiling.
        return _configured_limit()
    if path == "/upload" or path.startswith("/upload/"):
        return _configured_limit(single=True)
    if path.startswith("/api/collect/") and path.endswith("/submit"):
        return _configured_limit(single=True)
    if path.startswith("/api/inbox/") and path.endswith("/submit"):
        return _configured_limit(single=True)
    # Everything else with a body is a JSON/form control endpoint
    # (upload init/complete/abort, admin, p2p signaling, collect/inbox
    # create+manage, fetch burned, ...). 1MiB covers the largest legit
    # payloads (multipart etag lists, SDP, file manifests).
    return _JSON_BODY_LIMIT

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
    configure_logging()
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
    def _request_id():
        import secrets as _secrets
        import time as _time

        rid = (request.headers.get("X-Request-ID") or "").strip()
        g.request_id = rid[:64] if rid and all(c.isalnum() or c in "-_" for c in rid) else _secrets.token_hex(8)
        g._req_started = _time.time()

    @app.before_request
    def _limit_request_body():
        limit = _body_limit_for_request()
        if limit is not None:
            request.max_content_length = limit
            if request.content_length is not None and request.content_length > limit:
                abort(413)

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

    _gzip_cache = {}

    @app.after_request
    def security_headers(resp):
        resp.headers.setdefault("X-Request-ID", getattr(g, "request_id", ""))
        if request.path not in ("/api/health", "/healthz") and not request.path.startswith("/static/"):
            import time as _time

            _log.info(
                "request",
                extra={
                    "event": "http.request",
                    "request_id": getattr(g, "request_id", None),
                    "method": request.method,
                    "route": request.url_rule.rule if request.url_rule else "unmatched",
                    "status": resp.status_code,
                    "duration_ms": round((_time.time() - getattr(g, "_req_started", _time.time())) * 1000, 1),
                },
            )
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
        if request.path == "/sw.js":
            # Service worker must never be cached: a stale SW after upgrade
            # can pin old crypto/protocol code against a new backend.
            resp.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
            resp.headers["Pragma"] = "no-cache"
            resp.headers["Expires"] = "0"
        elif request.path.startswith("/static/") or request.path in (
            "/favicon.ico",
            "/favicon.svg",
            "/apple-touch-icon.png",
        ):
            # Zero-build frontend: version query strings are hand-bumped and
            # easy to forget, so always revalidate (ETag/Last-Modified make
            # unchanged assets a cheap 304) instead of immutable caching
            # that can pair old JS with a new backend after upgrade.
            resp.headers["Cache-Control"] = "public, max-age=0, must-revalidate"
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

        # Gzip compress compressible text/JS/CSS/JSON/HTML/SVG responses (512B..2MiB)
        # including Flask static files (direct_passthrough=True) so direct-origin
        # China visitors get ~70-75% smaller first-load payloads.
        if (
            resp.status_code == 200
            and "Range" not in request.headers
            and "Content-Encoding" not in resp.headers
            and "gzip" in (request.headers.get("Accept-Encoding") or "").lower()
            and (resp.mimetype or "").startswith(
                ("text/", "application/javascript", "application/json", "application/manifest+json", "image/svg+xml")
            )
            and resp.mimetype != "text/event-stream"
        ):
            cl = resp.content_length
            can_read = (not resp.direct_passthrough) or (cl is not None and 512 <= cl <= 2 * 1024 * 1024)
            if can_read:
                raw_etag = resp.headers.get("ETag")
                cache_key = (request.path, raw_etag) if (raw_etag and resp.direct_passthrough) else None
                compressed = _gzip_cache.get(cache_key) if cache_key else None
                if compressed is None:
                    if resp.direct_passthrough:
                        resp.direct_passthrough = False
                    data = resp.get_data()
                    if 512 <= len(data) <= 2 * 1024 * 1024:
                        gz = gzip.compress(data, compresslevel=6)
                        if len(gz) < len(data):
                            compressed = gz
                            if cache_key:
                                if len(_gzip_cache) >= 64:
                                    _gzip_cache.clear()
                                _gzip_cache[cache_key] = compressed
                if compressed is not None:
                    if resp.direct_passthrough:
                        resp.direct_passthrough = False
                    resp.set_data(compressed)
                    resp.headers["Content-Encoding"] = "gzip"
                    resp.headers["Content-Length"] = str(len(compressed))
                    resp.headers.pop("Accept-Ranges", None)
                    if raw_etag:
                        resp.headers["ETag"] = (
                            raw_etag[:-1] + '-gzip"' if raw_etag.endswith('"') else raw_etag + "-gzip"
                        )
                    resp.vary.add("Accept-Encoding")
        return resp

    if start_cleanup:
        start_cleanup_thread()

    return app
