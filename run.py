"""Development entrypoint for the Password Strength Analyzer Flask application."""

from __future__ import annotations

import os
import sys

from app import create_app

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _parse_port(raw_value: str) -> int:
    try:
        port = int(raw_value)
    except ValueError as exc:
        raise SystemExit(f"Invalid FLASK_PORT '{raw_value}': must be an integer (1-65535).") from exc
    if not 1 <= port <= 65535:
        raise SystemExit(f"Invalid FLASK_PORT '{port}': must be between 1 and 65535.")
    return port


app = create_app()

if __name__ == "__main__":
    host = os.environ.get("FLASK_HOST", "127.0.0.1").strip()
    port = _parse_port(os.environ.get("FLASK_PORT", "5000").strip())
    debug = os.environ.get("FLASK_DEBUG", "false").strip().lower() == "true"

    is_loopback = host in _LOOPBACK_HOSTS
    if debug and not is_loopback:
        raise SystemExit(
            "Refusing to start with FLASK_DEBUG=true on non-loopback host "
            f"'{host}' (Werkzeug interactive debugger permits remote code execution)."
        )

    if not is_loopback:
        print(
            f"WARNING: Binding plain HTTP dev server to non-loopback address '{host}'. "
            "Passwords sent to /api/analyze will travel unencrypted unless served behind HTTPS.",
            file=sys.stderr,
        )

    app.run(host=host, port=port, debug=debug)
