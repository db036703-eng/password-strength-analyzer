"""Cryptographically secure password generator powered by Python's `secrets` module.

Security guarantees:
- Uses `secrets.choice` and `secrets.randbelow` (OS CSPRNG) exclusively — never `random`.
- Uses uniform rejection sampling over the combined pool so every valid password
  satisfying all selected character classes is equally likely (zero class or position bias).
- Stateless: never logs or persists generated passwords.
"""

from __future__ import annotations

import secrets
import string
from typing import Any

MIN_GENERATED_LENGTH = 8
MAX_GENERATED_LENGTH = 128
DEFAULT_GENERATED_LENGTH = 18

UPPERCASE_CHARS = string.ascii_uppercase
LOWERCASE_CHARS = string.ascii_lowercase
DIGIT_CHARS = string.digits
SYMBOL_CHARS = "!@#$%^&*()-_=+[]{}|;:,.?/~"

AMBIGUOUS_CHARS = frozenset("O0l1I|`'\";:,.")
_MAX_REJECTION_ATTEMPTS = 512


def _filter_pool(chars: str, exclude_ambiguous: bool) -> str:
    if not exclude_ambiguous:
        return chars
    return "".join(ch for ch in chars if ch not in AMBIGUOUS_CHARS)


def _csprng_shuffle(items: list[str]) -> None:
    """In-place Fisher-Yates shuffle using `secrets.randbelow`."""
    for i in range(len(items) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        items[i], items[j] = items[j], items[i]


def generate_password(
    *,
    length: int = DEFAULT_GENERATED_LENGTH,
    include_uppercase: bool = True,
    include_lowercase: bool = True,
    include_numbers: bool = True,
    include_symbols: bool = True,
    exclude_ambiguous: bool = False,
) -> dict[str, Any]:
    """Generate a uniformly random password satisfying all selected requirements."""
    if isinstance(length, bool) or not isinstance(length, int):
        raise ValueError("Password length must be an integer.")
    if length < MIN_GENERATED_LENGTH or length > MAX_GENERATED_LENGTH:
        raise ValueError(
            f"Password length must be between {MIN_GENERATED_LENGTH} and {MAX_GENERATED_LENGTH}."
        )

    pools: list[tuple[str, str]] = []
    if include_uppercase:
        pools.append(("uppercase", _filter_pool(UPPERCASE_CHARS, exclude_ambiguous)))
    if include_lowercase:
        pools.append(("lowercase", _filter_pool(LOWERCASE_CHARS, exclude_ambiguous)))
    if include_numbers:
        pools.append(("numbers", _filter_pool(DIGIT_CHARS, exclude_ambiguous)))
    if include_symbols:
        pools.append(("symbols", _filter_pool(SYMBOL_CHARS, exclude_ambiguous)))

    if not pools:
        raise ValueError("Select at least one character type (uppercase, lowercase, numbers, or symbols).")

    if length < len(pools):
        raise ValueError(
            f"Password length must be at least {len(pools)} to include every selected character type."
        )

    pool_sets = [frozenset(pool) for _, pool in pools]
    combined_pool = "".join(pool for _, pool in pools)

    # Uniform rejection sampling: every valid string in Σ^L with >=1 char per selected
    # pool is drawn with exact equal probability (avoids over-representing smaller pools).
    password = ""
    for _ in range(_MAX_REJECTION_ATTEMPTS):
        candidate = "".join(secrets.choice(combined_pool) for _ in range(length))
        if all(any(ch in pool_set for ch in candidate) for pool_set in pool_sets):
            password = candidate
            break

    # Cryptographically negligible fallback if rejection cap were ever hit
    if not password:
        password_chars = [secrets.choice(pool) for _, pool in pools]
        remaining = length - len(password_chars)
        password_chars.extend(secrets.choice(combined_pool) for _ in range(remaining))
        _csprng_shuffle(password_chars)
        password = "".join(password_chars)

    return {
        "password": password,
        "length": len(password),
        "options": {
            "uppercase": include_uppercase,
            "lowercase": include_lowercase,
            "numbers": include_numbers,
            "symbols": include_symbols,
            "exclude_ambiguous": exclude_ambiguous,
        },
        "csprng": "Python secrets module",
    }
