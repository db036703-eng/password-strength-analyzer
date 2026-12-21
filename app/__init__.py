"""Flask application factory and security configuration."""

from __future__ import annotations

import logging
import os
import secrets
from typing import Any

from flask import Flask, jsonify, request

from app.routes import bp as main_bp


def _is_api_request() -> bool:
    return request.path.startswith("/api/")


def _is_static_request() -> bool:
    return request.path.startswith("/static/")


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    """Create and configure the Password Strength Analyzer Flask application."""
    app = Flask(__name__, instance_relative_config=False)

    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
        MAX_CONTENT_LENGTH=16 * 1024,  # 16 KiB hard limit on incoming request payloads
        JSON_SORT_KEYS=False,
        PROPAGATE_EXCEPTIONS=False,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_SECURE=True,
    )

    if test_config:
        app.config.update(test_config)

    # Configure safe, minimal application logging (never logs request bodies or passwords).
    app.logger.setLevel(logging.WARNING if not app.debug else logging.INFO)

    app.register_blueprint(main_bp)

    @app.after_request
    def apply_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
        )
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self'; "
            "img-src 'self'; "
            "font-src 'self'; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self'; "
            "object-src 'none'"
        )
        if _is_api_request() or not _is_static_request():
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            response.headers["Pragma"] = "no-cache"
        # Minimize server banner disclosure when running behind dev server
        if "Server" in response.headers:
            response.headers["Server"] = "SentinelKey"
        return response

    @app.errorhandler(400)
    def handle_bad_request(_error):
        if _is_api_request():
            return jsonify({"error": "Invalid request payload."}), 400
        return "Bad Request", 400

    @app.errorhandler(404)
    def handle_not_found(_error):
        if _is_api_request():
            return jsonify({"error": "Endpoint not found."}), 404
        return "Not Found", 404

    @app.errorhandler(405)
    def handle_method_not_allowed(_error):
        if _is_api_request():
            return jsonify({"error": "Method not allowed."}), 405
        return "Method Not Allowed", 405

    @app.errorhandler(413)
    def handle_payload_too_large(_error):
        if _is_api_request():
            return jsonify({"error": "Request payload is too large."}), 413
        return "Payload Too Large", 413

    @app.errorhandler(415)
    def handle_unsupported_media_type(_error):
        if _is_api_request():
            return jsonify({"error": "Content-Type must be application/json."}), 415
        return "Unsupported Media Type", 415

    @app.errorhandler(500)
    def handle_internal_error(_error):
        # Never expose tracebacks or request content
        if _is_api_request():
            return jsonify({"error": "An internal error occurred."}), 500
        return "Internal Server Error", 500

    return app
