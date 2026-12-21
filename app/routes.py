"""Flask blueprint defining web and JSON API routes.

All password processing happens strictly in memory without logging or persistence.
"""

from __future__ import annotations

import json
from typing import Any

from flask import Blueprint, jsonify, render_template, request

from app.analyzer import COMMON_PASSWORDS, MAX_PASSWORD_LENGTH, analyze_password
from app.generator import (
    DEFAULT_GENERATED_LENGTH,
    MAX_GENERATED_LENGTH,
    MIN_GENERATED_LENGTH,
    generate_password,
)

bp = Blueprint("main", __name__)


def _reject_nonstandard_constant(_token: str) -> Any:
    """Reject NaN, Infinity, and -Infinity in JSON payloads."""
    raise ValueError("Non-standard JSON constants are not permitted.")


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject JSON objects with duplicate keys to prevent parser ambiguity."""
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("Duplicate JSON keys are not permitted.")
        obj[key] = value
    return obj


def _parse_json_object() -> tuple[dict[str, Any] | None, tuple | None]:
    """Strictly parse a JSON request body and verify it is a flat, valid JSON object."""
    if not request.is_json:
        return None, (jsonify({"error": "Content-Type must be application/json."}), 415)

    try:
        raw_text = request.get_data(cache=False, as_text=False).decode("utf-8")
        payload = json.loads(
            raw_text,
            parse_constant=_reject_nonstandard_constant,
            object_pairs_hook=_no_duplicate_keys,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
        return None, (jsonify({"error": "Request body must be a valid JSON object."}), 400)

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
