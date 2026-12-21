"""Flask blueprint defining web and JSON API routes.

All password processing happens strictly in memory without logging or persistence.
"""

from __future__ import annotations

from flask import Blueprint, jsonify, render_template, request

from app.analyzer import COMMON_PASSWORDS, MAX_PASSWORD_LENGTH, analyze_password
from app.generator import (
    DEFAULT_GENERATED_LENGTH,
    MAX_GENERATED_LENGTH,
    MIN_GENERATED_LENGTH,
    generate_password,
)

bp = Blueprint("main", __name__)


def _parse_json_object() -> tuple[dict | None, tuple | None]:
    """Safely parse a JSON request body and verify it is a JSON object."""
    if not request.is_json:
        return None, (jsonify({"error": "Content-Type must be application/json."}), 415)

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return None, (jsonify({"error": "Request body must be a valid JSON object."}), 400)

    return payload, None


@bp.route("/", methods=["GET"])
def index():
    """Render the main Password Strength Analyzer dashboard."""
    return render_template(
        "index.html",
        dictionary_size=len(COMMON_PASSWORDS),
        min_generated_length=MIN_GENERATED_LENGTH,
        max_generated_length=MAX_GENERATED_LENGTH,
        default_generated_length=DEFAULT_GENERATED_LENGTH,
        max_password_length=MAX_PASSWORD_LENGTH,
    )


@bp.route("/api/health", methods=["GET"])
def health():
    """Lightweight health check endpoint exposing non-sensitive service metadata."""
    return jsonify(
        {
            "status": "ok",
            "stateless": True,
            "dictionary_entries": len(COMMON_PASSWORDS),
            "storage": "none",
        }
    )


@bp.route("/api/analyze", methods=["POST"])
def api_analyze():
    """Analyze a password in memory and return a transparent strength report."""
    payload, error_response = _parse_json_object()
    if error_response is not None:
        return error_response

    if "password" not in payload:
        return jsonify({"error": "Missing required field: 'password'."}), 400

    password = payload["password"]
    if not isinstance(password, str):
        return jsonify({"error": "Field 'password' must be a string."}), 400

    try:
        result = analyze_password(password)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    return jsonify(result), 200


@bp.route("/api/generate", methods=["POST"])
def api_generate():
    """Generate a cryptographically random password using Python's secrets module."""
    payload, error_response = _parse_json_object()
    if error_response is not None:
        return error_response

    length = payload.get("length", DEFAULT_GENERATED_LENGTH)
    if isinstance(length, bool) or not isinstance(length, int):
        return jsonify({"error": "Field 'length' must be an integer."}), 400

    bool_fields = (
        ("uppercase", True),
        ("lowercase", True),
        ("numbers", True),
        ("symbols", True),
        ("exclude_ambiguous", False),
    )
    options: dict[str, bool] = {}
    for field_name, default_value in bool_fields:
        value = payload.get(field_name, default_value)
        if not isinstance(value, bool):
            return jsonify({"error": f"Field '{field_name}' must be a boolean."}), 400
        options[field_name] = value

    try:
        generated = generate_password(
            length=length,
            include_uppercase=options["uppercase"],
            include_lowercase=options["lowercase"],
            include_numbers=options["numbers"],
            include_symbols=options["symbols"],
            exclude_ambiguous=options["exclude_ambiguous"],
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    # Also return its strength evaluation so the UI stays consistent
    analysis = analyze_password(generated["password"])
    generated["analysis"] = analysis
    return jsonify(generated), 200
