"""Pure-Python password strength analysis engine.

Security guarantees:
- Stateless and purely in-memory; never writes to disk or external APIs.
- Never echoes, logs, or returns the plaintext password in results or findings.
- Uses a transparent additive/deductive scoring breakdown rather than a black box.
"""

from __future__ import annotations

import math
import re
import unicodedata
from pathlib import Path
from typing import Any

MAX_PASSWORD_LENGTH = 1024

_COMMON_PASSWORDS_FILE = Path(__file__).with_name("common_passwords.txt")

_LEET_MAP = str.maketrans(
    {
        "@": "a",
        "4": "a",
        "8": "b",
        "3": "e",
        "6": "g",
        "9": "g",
        "!": "i",
        "1": "l",
        "0": "o",
        "$": "s",
        "5": "s",
        "7": "t",
        "+": "t",
        "2": "z",
    }
)

_LEET_ALT_I_MAP = str.maketrans(
    {
        "@": "a",
        "4": "a",
        "8": "b",
        "3": "e",
        "6": "g",
        "9": "g",
        "!": "i",
        "1": "i",
        "0": "o",
        "$": "s",
        "5": "s",
        "7": "t",
        "+": "t",
        "2": "z",
    }
)

_KEYBOARD_ROWS = (
    "`1234567890-=",
    "qwertyuiop[]\\",
    "asdfghjkl;'",
    "zxcvbnm,./",
    "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik,9ol.0p;/",
    "qazwsxedcrfvtgbyhnujmikolp",
    "poiuytrewq",
    "lkjhgfdsa",
    "mnbvcxz",
    "7894561230",
    "147258369",
)

_YEAR_PATTERN = re.compile(r"(?:19[5-9]\d|20[0-3]\d)")
_REPEATED_CHAR_PATTERN = re.compile(r"(.)\1{2,}")
_TRAILING_DECORATION_PATTERN = re.compile(r"^[!@#$%^&*_.\-+0-9]+|[!@#$%^&*_.\-+0-9]+$")
_SEPARATOR_STRIP_PATTERN = re.compile(r"[\s._\-]+")


def _is_control_or_invisible(ch: str) -> bool:
    """Return True for ASCII/Unicode control (Cc) and invisible format (Cf) characters."""
    return unicodedata.category(ch) in {"Cc", "Cf"}


def _fold_diacritics(text: str) -> str:
    """Normalize Unicode accents/diacritics to ASCII equivalents and drop Cf chars."""
    decomposed = unicodedata.normalize("NFKD", text)
    return "".join(
        ch for ch in decomposed if unicodedata.category(ch) not in {"Mn", "Cf"}
    ).lower()


def _load_common_passwords() -> frozenset[str]:
    """Load the local, responsibly sourced weak-password dictionary once."""
    if not _COMMON_PASSWORDS_FILE.is_file():
        return frozenset()
    entries: set[str] = set()
    with _COMMON_PASSWORDS_FILE.open("r", encoding="utf-8") as handle:
        for raw_line in handle:
            line = raw_line.strip().lower()
            if line and not line.startswith("#"):
                entries.add(line)
    return frozenset(entries)


COMMON_PASSWORDS: frozenset[str] = _load_common_passwords()
_COMMON_LONG_SUBSTRINGS: tuple[str, ...] = tuple(
    sorted((word for word in COMMON_PASSWORDS if len(word) >= 6), key=len, reverse=True)
)


def _normalize_leet(text: str, *, one_as_i: bool = False) -> str:
    table = _LEET_ALT_I_MAP if one_as_i else _LEET_MAP
    return text.lower().translate(table)


def _detect_common_password(password: str) -> dict[str, Any]:
    """Check exact, diacritic-folded, leetspeak, reversed, spaced, stripped, and substring matches."""
    lower = password.lower()
    folded = _fold_diacritics(password)

    if lower in COMMON_PASSWORDS or folded in COMMON_PASSWORDS:
        return {"matched": True, "type": "exact", "label": "Exact common password match"}

    leet_l = _normalize_leet(folded, one_as_i=False)
    leet_i = _normalize_leet(folded, one_as_i=True)
    if leet_l in COMMON_PASSWORDS or leet_i in COMMON_PASSWORDS:
        return {
            "matched": True,
            "type": "leetspeak",
            "label": "Common password with character substitutions",
        }

    # Check reversed common words (e.g. "drowssap")
    if len(folded) >= 5:
        rev = folded[::-1]
        rev_leet_l = _normalize_leet(rev, one_as_i=False)
        rev_leet_i = _normalize_leet(rev, one_as_i=True)
        if rev in COMMON_PASSWORDS or rev_leet_l in COMMON_PASSWORDS or rev_leet_i in COMMON_PASSWORDS:
            return {
                "matched": True,
                "type": "reversed",
                "label": "Reversed common password detected",
            }

    # Check spaced/separator-obfuscated common words (e.g. "p a s s w o r d")
    compacted = _SEPARATOR_STRIP_PATTERN.sub("", folded)
    if compacted != folded and len(compacted) >= 5 and (len(compacted) / max(len(folded), 1)) >= 0.45:
        comp_leet_l = _normalize_leet(compacted, one_as_i=False)
        comp_leet_i = _normalize_leet(compacted, one_as_i=True)
        if (
            compacted in COMMON_PASSWORDS
            or comp_leet_l in COMMON_PASSWORDS
            or comp_leet_i in COMMON_PASSWORDS
        ):
            return {
                "matched": True,
                "type": "spaced",
                "label": "Common password obscured with spaces or separators",
            }

    stripped = _TRAILING_DECORATION_PATTERN.sub("", folded)
    if len(stripped) >= 4:
        stripped_leet_l = _normalize_leet(stripped, one_as_i=False)
        stripped_leet_i = _normalize_leet(stripped, one_as_i=True)
        if (
            stripped in COMMON_PASSWORDS
            or stripped_leet_l in COMMON_PASSWORDS
            or stripped_leet_i in COMMON_PASSWORDS
        ):
            # Only penalize heavily when the remaining password is mostly the common base
            if len(stripped) / max(len(lower), 1) >= 0.45:
                return {
                    "matched": True,
                    "type": "base_word",
                    "label": "Common password with predictable prefix/suffix digits or symbols",
                }

    # Check if a common password forms a significant portion of a non-passphrase password
    if len(folded) <= 18:
        candidates = {folded, leet_l, leet_i}
        for word in _COMMON_LONG_SUBSTRINGS:
            if len(word) / max(len(folded), 1) < 0.5:
                continue
            if any(word in candidate for candidate in candidates):
                return {
                    "matched": True,
                    "type": "substring",
                    "label": "Contains a widely used common password or pattern",
                }

    return {"matched": False, "type": "none", "label": ""}


def _find_repeated_runs(password: str) -> dict[str, Any]:
    """Detect runs of 3+ identical characters and repeated substrings."""
    max_run = 0
    total_run_chars = 0
    run_count = 0

    for match in _REPEATED_CHAR_PATTERN.finditer(password):
        span_len = len(match.group(0))
        run_count += 1
        total_run_chars += span_len
        if span_len > max_run:
            max_run = span_len

    # Detect full-string periodic repetition (e.g. "aB1!" * 256)
    periodic_period = 0
    length = len(password)
    if length >= 6:
        lower = password.lower()
        max_period = min(length // 2, 16)
        for p in range(1, max_period + 1):
            unit = lower[:p]
            repeated = (unit * ((length // p) + 1))[:length]
            if repeated == lower:
                periodic_period = p
                break

    # Detect repeated chunks (e.g. "abcabc", "123123", "Pass!Pass!")
    repeated_chunk_len = 0
    if periodic_period >= 2:
        repeated_chunk_len = periodic_period
    elif length >= 6:
        lower = password.lower()
        max_chunk = min(length // 2, 16)
        for chunk_len in range(max_chunk, 1, -1):
            found = False
            for start in range(0, length - (2 * chunk_len) + 1):
                chunk = lower[start : start + chunk_len]
                # Skip uniform chunks already covered by single-char run check
                if len(set(chunk)) == 1:
                    continue
                if lower[start + chunk_len : start + (2 * chunk_len)] == chunk:
                    repeated_chunk_len = chunk_len
                    found = True
                    break
            if found:
                break

    return {
        "has_repeated_chars": run_count > 0,
        "run_count": run_count,
        "max_run_length": max_run,
        "total_run_chars": total_run_chars,
        "has_repeated_chunk": repeated_chunk_len >= 2,
        "repeated_chunk_length": repeated_chunk_len,
        "periodic_period": periodic_period,
    }


def _find_sequential_runs(password: str) -> dict[str, Any]:
    """Detect alphabetical (abc/cba) and numeric (123/321) runs of length >= 3."""
    lower = password.lower()
    length = len(lower)
    alpha_max = 0
    digit_max = 0
    seq_count = 0

    i = 0
    while i < length - 2:
        c0, c1, c2 = ord(lower[i]), ord(lower[i + 1]), ord(lower[i + 2])
        is_alpha_seq = (
            lower[i].isascii()
            and lower[i + 1].isascii()
            and lower[i + 2].isascii()
            and lower[i].isalpha()
            and lower[i + 1].isalpha()
            and lower[i + 2].isalpha()
            and (c1 - c0 == c2 - c1)
            and abs(c1 - c0) == 1
        )
        is_digit_seq = (
            lower[i].isascii()
            and lower[i + 1].isascii()
            and lower[i + 2].isascii()
            and lower[i].isdigit()
            and lower[i + 1].isdigit()
            and lower[i + 2].isdigit()
            and (c1 - c0 == c2 - c1)
            and abs(c1 - c0) == 1
        )

        if is_alpha_seq or is_digit_seq:
            step = c1 - c0
            end = i + 3
            while end < length:
                prev_c = lower[end - 1]
                curr_c = lower[end]
                same_type = (
                    (curr_c.isalpha() and prev_c.isalpha())
                    if is_alpha_seq
                    else (curr_c.isdigit() and prev_c.isdigit())
                )
                if (
                    curr_c.isascii()
                    and same_type
                    and ord(curr_c) - ord(prev_c) == step
                ):
                    end += 1
                else:
                    break
            run_len = end - i
            seq_count += 1
            if is_alpha_seq:
                alpha_max = max(alpha_max, run_len)
            else:
                digit_max = max(digit_max, run_len)
            i = end
        else:
            i += 1

    return {
        "has_alpha_sequence": alpha_max >= 3,
        "alpha_sequence_length": alpha_max,
        "has_digit_sequence": digit_max >= 3,
        "digit_sequence_length": digit_max,
        "sequence_count": seq_count,
    }


def _find_keyboard_walks(password: str) -> dict[str, Any]:
    """Detect adjacent QWERTY keyboard sequences of length >= 4."""
    lower = password.lower()
    longest = 0
    if len(lower) < 4:
        return {"has_keyboard_walk": False, "max_walk_length": 0}

    # Pre-check against forward and reverse keyboard sequences
    for row in _KEYBOARD_ROWS:
        for seq in (row, row[::-1]):
            seq_len = len(seq)
            if seq_len < 4:
                continue
            for win_len in range(min(seq_len, len(lower)), 3, -1):
                if win_len <= longest:
                    break
                for start in range(0, seq_len - win_len + 1):
                    if seq[start : start + win_len] in lower:
                        longest = win_len
                        break

    return {"has_keyboard_walk": longest >= 4, "max_walk_length": longest}


def _measure_pattern_coverage(password: str) -> float:
    """Estimate the fraction of characters covered by predictable sequences/walks."""
    length = len(password)
    if length == 0:
        return 0.0
    lower = password.lower()
    covered = bytearray(length)

    # Mark alphabetical & numeric sequential runs (keeping first 2 chars uncovered)
    i = 0
    while i < length - 2:
        c0, c1, c2 = ord(lower[i]), ord(lower[i + 1]), ord(lower[i + 2])
        is_alpha_seq = (
            lower[i].isascii()
            and lower[i + 1].isascii()
            and lower[i + 2].isascii()
            and lower[i].isalpha()
            and lower[i + 1].isalpha()
            and lower[i + 2].isalpha()
            and (c1 - c0 == c2 - c1)
            and abs(c1 - c0) == 1
        )
        is_digit_seq = (
            lower[i].isascii()
            and lower[i + 1].isascii()
            and lower[i + 2].isascii()
            and lower[i].isdigit()
            and lower[i + 1].isdigit()
            and lower[i + 2].isdigit()
            and (c1 - c0 == c2 - c1)
            and abs(c1 - c0) == 1
        )
        if is_alpha_seq or is_digit_seq:
            step = c1 - c0
            end = i + 3
            while end < length:
                prev_c, curr_c = lower[end - 1], lower[end]
                same_type = (
                    (curr_c.isalpha() and prev_c.isalpha())
                    if is_alpha_seq
                    else (curr_c.isdigit() and prev_c.isdigit())
                )
                if curr_c.isascii() and same_type and ord(curr_c) - ord(prev_c) == step:
                    end += 1
                else:
                    break
            for idx in range(i + 2, end):
                covered[idx] = 1
            i = end
        else:
            i += 1

    # Mark adjacent QWERTY keyboard walks (length >= 4, keeping first 2 chars uncovered)
    for row in _KEYBOARD_ROWS:
        for seq in (row, row[::-1]):
            seq_len = len(seq)
            for start_pw in range(0, length - 3):
                fragment = lower[start_pw : start_pw + 4]
                if fragment in seq:
                    end_pw = start_pw + 4
                    while end_pw < length and lower[start_pw : end_pw + 1] in seq:
                        end_pw += 1
                    for idx in range(start_pw + 2, end_pw):
                        covered[idx] = 1

    return sum(covered) / length


def _estimate_crack_time(effective_entropy_bits: float) -> dict[str, str]:
    """Compute an illustrative offline GPU cracking-time estimate.

    Assumes 10^10 guesses/second (representative of fast unsalted hashes on modern GPUs)
    with average search space = 2^(entropy - 1).
    """
    if effective_entropy_bits <= 0:
        return {"label": "Instant", "assumption": "Offline fast-hash benchmark (~10B guesses/sec)"}

    guesses_per_sec = 1e10
    # Guard against float overflow for very long passwords
    log10_seconds = (effective_entropy_bits - 1.0) * math.log10(2.0) - math.log10(guesses_per_sec)

    if log10_seconds < 0:
        label = "Less than 1 second"
    elif log10_seconds < math.log10(60):
        secs = max(1, int(round(10**log10_seconds)))
        label = f"{secs} second" if secs == 1 else f"{secs} seconds"
    elif log10_seconds < math.log10(3600):
        mins = max(1, int(round((10**log10_seconds) / 60)))
        label = f"{mins} minute" if mins == 1 else f"{mins} minutes"
    elif log10_seconds < math.log10(86400):
        hrs = max(1, int(round((10**log10_seconds) / 3600)))
        label = f"{hrs} hour" if hrs == 1 else f"{hrs} hours"
    elif log10_seconds < math.log10(86400 * 365.25):
        days = max(1, int(round((10**log10_seconds) / 86400)))
        label = f"{days} day" if days == 1 else f"{days} days"
    elif log10_seconds < math.log10(86400 * 365.25 * 1000):
        years = max(1, int(round((10**log10_seconds) / (86400 * 365.25))))
        label = f"{years:,} year" if years == 1 else f"{years:,} years"
    elif log10_seconds < math.log10(86400 * 365.25 * 1e6):
        k_years = (10**log10_seconds) / (86400 * 365.25 * 1e3)
        label = f"{k_years:,.0f} thousand years"
    elif log10_seconds < math.log10(86400 * 365.25 * 1e9):
        m_years = (10**log10_seconds) / (86400 * 365.25 * 1e6)
        label = f"{m_years:,.0f} million years"
    elif log10_seconds < math.log10(86400 * 365.25 * 1e12):
        b_years = (10**log10_seconds) / (86400 * 365.25 * 1e9)
        label = f"{b_years:,.0f} billion years"
    else:
        label = "Trillions+ years"

    return {
        "label": label,
        "assumption": "Illustrative offline fast-hash attack (~10B guesses/sec). Real sites should use slow KDFs like Argon2id.",
    }


def _score_to_rating(score: int) -> tuple[str, str]:
    """Map integer score (0-100) to human-readable label and CSS tier token."""
    if score <= 19:
        return "Very Weak", "very-weak"
    if score <= 39:
        return "Weak", "weak"
    if score <= 59:
        return "Moderate", "moderate"
    if score <= 79:
        return "Strong", "strong"
    return "Very Strong", "very-strong"


def _length_points(length: int) -> int:
    if length == 0:
        return 0
    if length < 8:
        return length * 2
    if length < 12:
        return 16 + (length - 8) * 3
    if length < 16:
        return 28 + (length - 12) * 3
    if length < 20:
        return 40 + (length - 16) * 2
    return 50


def analyze_password(password: str) -> dict[str, Any]:
    """Analyze a password and return a transparent, non-sensitive assessment report."""
    if not isinstance(password, str):
        raise ValueError("Password must be a string.")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise ValueError(f"Password must not exceed {MAX_PASSWORD_LENGTH} characters.")

    length = len(password)

    if length == 0:
        rating, tier = _score_to_rating(0)
        return {
            "is_empty": True,
            "score": 0,
            "rating": rating,
            "tier": tier,
            "length": 0,
            "unique_chars": 0,
            "pool_size": 0,
            "raw_entropy_bits": 0.0,
            "effective_entropy_bits": 0.0,
            "crack_time": _estimate_crack_time(0.0),
            "checks": {
                "min_length_8": False,
                "recommended_length_12": False,
                "strong_length_16": False,
                "has_uppercase": False,
                "has_lowercase": False,
                "has_numbers": False,
                "has_symbols": False,
                "no_repeated_patterns": True,
                "no_common_patterns": True,
                "not_common_password": True,
            },
            "character_counts": {
                "uppercase": 0,
                "lowercase": 0,
                "numbers": 0,
                "symbols": 0,
                "spaces": 0,
            },
            "patterns": [],
            "breakdown": [],
            "suggestions": [
                "Enter a password or generate a random one to evaluate its strength.",
                "Aim for at least 12–16 characters using random characters or a unique multi-word passphrase.",
            ],
            "security_note": (
                "Character variety alone never guarantees security. Length, unpredictability, "
                "and using a unique password for every account matter far more."
            ),
            "variety_warning": False,
        }

    # Character composition (exclude control & invisible format chars from real classes)
    control_count = sum(1 for ch in password if _is_control_or_invisible(ch))
    has_control = control_count > 0
    printable_chars = [ch for ch in password if not _is_control_or_invisible(ch)]

    has_upper = any(ch.isascii() and ch.isupper() for ch in printable_chars)
    has_lower = any(ch.isascii() and ch.islower() for ch in printable_chars)
    has_digit = any(ch.isascii() and ch.isdigit() for ch in printable_chars)
    has_space = any(ch.isspace() for ch in printable_chars)
    has_symbol = any(
        ch.isascii() and not ch.isalnum() and not ch.isspace() for ch in printable_chars
    )
    non_ascii_chars = [ch for ch in printable_chars if ord(ch) > 127]
    if not has_upper and any(ch.isupper() for ch in non_ascii_chars):
        has_upper = True
    if not has_lower and any(ch.islower() for ch in non_ascii_chars):
        has_lower = True
    if not has_symbol and any(not ch.isalnum() and not ch.isspace() for ch in non_ascii_chars):
        has_symbol = True

    upper_count = sum(1 for ch in printable_chars if ch.isupper())
    lower_count = sum(1 for ch in printable_chars if ch.islower())
    digit_count = sum(1 for ch in printable_chars if ch.isdigit())
    space_count = sum(1 for ch in printable_chars if ch.isspace())
    symbol_count = sum(1 for ch in printable_chars if not ch.isalnum() and not ch.isspace())

    whitespace_or_invisible_only = all(ch.isspace() for ch in printable_chars)
    unique_chars = len(set(printable_chars))
    effective_len = len(printable_chars)
    uniqueness_ratio = (unique_chars / effective_len) if effective_len > 0 else 0.0

    # Realistic character pool (standard ASCII pools; avoid single-char non-ASCII inflation)
    pool_size = 0
    if any(ch.isascii() and ch.islower() for ch in printable_chars):
        pool_size += 26
    if any(ch.isascii() and ch.isupper() for ch in printable_chars):
        pool_size += 26
    if has_digit:
        pool_size += 10
    if any(ch.isascii() and not ch.isalnum() and not ch.isspace() for ch in printable_chars):
        pool_size += 32
    if has_space:
        pool_size += 1

    # Add modest, proportional entropy contribution for visible non-ASCII chars
    ascii_printable_count = sum(1 for ch in printable_chars if ch.isascii())
    raw_ascii_entropy = (
        ascii_printable_count * math.log2(pool_size) if pool_size > 1 else 0.0
    )
    non_ascii_bonus = min(len(set(non_ascii_chars)), 16) * 2.5 if non_ascii_chars else 0.0
    if non_ascii_chars and pool_size == 0:
        pool_size = min(max(len(set(non_ascii_chars)) * 2, 2), 64)
        raw_entropy = round(len(non_ascii_chars) * math.log2(pool_size), 1)
    else:
        raw_entropy = round(raw_ascii_entropy + non_ascii_bonus, 1)

    # Pattern detections
    common_check = _detect_common_password(password)
    repeat_check = _find_repeated_runs(password)
    sequence_check = _find_sequential_runs(password)
    keyboard_check = _find_keyboard_walks(password)
    pattern_coverage = _measure_pattern_coverage(password)
    has_year = bool(_YEAR_PATTERN.search(password))

    # Build transparent score breakdown
    breakdown: list[dict[str, Any]] = []
    patterns: list[dict[str, str]] = []
    suggestions: list[str] = []

    # 1. Length contribution (max +50)
    length_pts = _length_points(length)
    breakdown.append(
        {
            "category": "Length",
            "label": f"Password length ({length} characters)",
            "delta": length_pts,
            "detail": (
                "Strong length foundation (16+ chars)."
                if length >= 16
                else "Meets minimum modern guidance (12–15 chars)."
                if length >= 12
                else "Acceptable minimum, though 12+ characters is strongly preferred."
                if length >= 8
                else "Too short; short passwords are vulnerable to rapid brute-force attacks."
            ),
        }
    )

    # 2. Character class diversity (max +20)
    class_count = sum((has_upper, has_lower, has_digit, has_symbol))
    class_pts = class_count * 5
    breakdown.append(
        {
            "category": "Character Diversity",
            "label": f"{class_count} of 4 character classes used",
            "delta": class_pts,
            "detail": "Helpful for expanding the search space, though variety alone does not guarantee safety.",
        }
    )

    # 3. Entropy & uniqueness contribution (max +30)
    # Effective uniqueness dampens heavily repeated passwords
    adjusted_entropy_base = raw_entropy * (0.35 + 0.65 * uniqueness_ratio)
    entropy_pts = min(30, int(round(adjusted_entropy_base / 3.4)))
    breakdown.append(
        {
            "category": "Randomness & Richness",
            "label": f"Character uniqueness ({unique_chars}/{length} unique)",
            "delta": entropy_pts,
            "detail": f"Pool-based theoretical entropy is ~{raw_entropy:.1f} bits before pattern penalties.",
        }
    )

    score = length_pts + class_pts + entropy_pts
    entropy_penalty = 0

    # 4. Penalties (never leak actual characters/substrings!)
    if whitespace_or_invisible_only:
        penalty = 50
        score -= penalty
        entropy_penalty += raw_entropy
        patterns.append(
            {
                "severity": "critical",
                "type": "Whitespace Only",
                "message": "Password contains only whitespace or invisible/control characters.",
            }
        )
        breakdown.append(
            {
                "category": "Penalty",
                "label": "Whitespace or invisible-only password",
                "delta": -penalty,
                "detail": "Contains no visible non-whitespace characters.",
            }
        )
        suggestions.append("Replace whitespace or invisible input with visible random characters or words.")
    elif has_control:
        penalty = 25
        score -= penalty
        patterns.append(
            {
                "severity": "high",
                "type": "Control / Invisible Characters",
                "message": f"Detected {control_count} control or invisible formatting character(s).",
            }
        )
        breakdown.append(
            {
                "category": "Penalty",
                "label": "Control / invisible characters",
                "delta": -penalty,
                "detail": "Control and zero-width characters are rejected by many systems and excluded from entropy.",
            }
        )
        suggestions.append("Remove non-printable control or zero-width characters.")

    if common_check["matched"]:
        match_type = common_check["type"]
        if match_type == "exact":
            penalty = 55
            entropy_penalty += max(raw_entropy - 10, 0)
            severity = "critical"
        elif match_type == "leetspeak":
            penalty = 48
            entropy_penalty += max(raw_entropy - 16, 0)
            severity = "critical"
        elif match_type in {"reversed", "spaced"}:
            penalty = 42
            entropy_penalty += max(raw_entropy - 18, 0)
            severity = "high"
        elif match_type == "base_word":
            penalty = 38
            entropy_penalty += 28
            severity = "high"
        else:
            penalty = 28
            entropy_penalty += 20
            severity = "high"

        score -= penalty
        patterns.append(
            {
                "severity": severity,
                "type": "Common Password",
                "message": common_check["label"] + " (found in local weak-password dictionary).",
            }
        )
        breakdown.append(
            {
                "category": "Penalty",
                "label": "Common password match",
                "delta": -penalty,
                "detail": "Attackers try known breached words and common substitutions (e.g., @ for a, 0 for o) first.",
            }
        )
        suggestions.append(
            "Avoid known common words and predictable substitutions (like @, 0, 1, or adding digits/! at the end)."
        )

    if repeat_check["has_repeated_chars"]:
        penalty = min(28, 12 + (repeat_check["total_run_chars"] - 3) * 3)
        score -= penalty
        entropy_penalty += min(32, 10 + (repeat_check["total_run_chars"] - 3) * 4)
        patterns.append(
            {
                "severity": "medium" if repeat_check["max_run_length"] < 5 else "high",
                "type": "Repeated Characters",
                "message": f"Detected {repeat_check['run_count']} repeated-character run(s) (longest run: {repeat_check['max_run_length']}).",
            }
        )
        breakdown.append(
            {
                "category": "Penalty",
                "label": "Repeated identical characters",
                "delta": -penalty,
                "detail": "Consecutive identical characters drastically reduce real unpredictability.",
            }
        )
        suggestions.append("Remove runs of 3 or more repeated identical characters.")

    if repeat_check["has_repeated_chunk"]:
        penalty = 20
        score -= penalty
        entropy_penalty += 18
        patterns.append(
            {
                "severity": "medium",
                "type": "Repeated Pattern",
                "message": f"Detected a repeated character sequence (chunk length: {repeat_check['repeated_chunk_length']}).",
            }
        )
        breakdown.append(
            {
                "category": "Penalty",
                "label": "Repeated substring pattern",
                "delta": -penalty,
                "detail": "Repeating a shorter block does not add proportional cryptographic strength.",
            }
        )
        suggestions.append("Avoid repeating the same block or phrase inside the password.")

    if unique_chars == 1 and length >= 2:
        entropy_penalty += raw_entropy
        score = min(score, 5)
    elif length >= 8 and uniqueness_ratio < 0.45 and not repeat_check["has_repeated_chars"]:
        penalty = 14
        score -= penalty
        entropy_penalty += 14
        patterns.append(
            {
                "severity": "medium",
                "type": "Low Variety",
                "message": f"Only {unique_chars} distinct characters across a {length}-character password.",
            }
        )
        breakdown.append(
            {
                "category": "Penalty",
                "label": "Low character diversity",
                "delta": -penalty,
                "detail": "Reusing a tiny set of characters weakens effective entropy.",
            }
        )
        suggestions.append("Increase the number of distinct characters throughout the password.")

    if sequence_check["has_alpha_sequence"]:
        seq_len = sequence_check["alpha_sequence_length"]
        penalty = min(22, 10 + (seq_len - 3) * 3)
        score -= penalty
        entropy_penalty += min(24, 10 + (seq_len - 3) * 4)
        patterns.append(
            {
                "severity": "medium" if seq_len < 5 else "high",
                "type": "Alphabetical Sequence",
                "message": f"Detected an alphabetical run (length {seq_len}, forward or reverse).",
            }
        )
        breakdown.append(
            {
                "category": "Penalty",
                "label": "Alphabetical sequence",
                "delta": -penalty,
                "detail": "Predictable runs like 'abc' or 'zyx' are checked early in password cracking.",
            }
        )
        suggestions.append("Replace alphabetical sequences (such as forward/reverse letter runs) with random characters.")

    if sequence_check["has_digit_sequence"]:
        seq_len = sequence_check["digit_sequence_length"]
        penalty = min(25, 12 + (seq_len - 3) * 3)
        score -= penalty
        entropy_penalty += min(26, 12 + (seq_len - 3) * 4)
        patterns.append(
            {
                "severity": "medium" if seq_len < 5 else "high",
                "type": "Numeric Sequence",
                "message": f"Detected a sequential digit run (length {seq_len}, ascending or descending).",
            }
        )
        breakdown.append(
            {
                "category": "Penalty",
                "label": "Numeric sequence",
                "delta": -penalty,
                "detail": "Sequential digits are among the easiest patterns for attackers to guess.",
            }
        )
        suggestions.append("Avoid sequential numbers; use unpredictable characters instead.")

    if keyboard_check["has_keyboard_walk"]:
        walk_len = keyboard_check["max_walk_length"]
        penalty = min(26, 12 + (walk_len - 4) * 3)
        score -= penalty
        entropy_penalty += min(28, 12 + (walk_len - 4) * 4)
        patterns.append(
            {
                "severity": "high",
                "type": "Keyboard Pattern",
                "message": f"Detected an adjacent QWERTY keyboard walk (length {walk_len}).",
            }
        )
        breakdown.append(
            {
                "category": "Penalty",
                "label": "Keyboard walk pattern",
                "delta": -penalty,
                "detail": "Adjacent keyboard paths are included in standard rule-based cracking dictionaries.",
            }
        )
        suggestions.append("Avoid sliding across adjacent keyboard keys in rows or columns.")

    if has_year and length <= 32:
        penalty = 8 if length <= 18 else 6
        score -= penalty
        entropy_penalty += penalty
        patterns.append(
            {
                "severity": "low",
                "type": "Year Pattern",
                "message": "Contains a 4-digit year-like number (1950–2039).",
            }
        )
        breakdown.append(
            {
                "category": "Penalty",
                "label": "Calendar year pattern",
                "delta": -penalty,
                "detail": "Years are commonly appended to passwords and heavily targeted by guessing rules.",
            }
        )
        suggestions.append("Avoid including years, birthdays, or other predictable dates.")

    # Apply hard security caps so catastrophic flaws can never be masked by length/variety
    if whitespace_or_invisible_only:
        score = min(score, 5)
    elif common_check["matched"]:
        if common_check["type"] == "exact":
            score = min(score, 10)
        elif common_check["type"] == "leetspeak":
            score = min(score, 20)
        elif common_check["type"] in {"reversed", "spaced"}:
            score = min(score, 24)
        elif common_check["type"] == "base_word":
            score = min(score, 32)
        else:
            score = min(score, 42)
    elif length < 6:
        score = min(score, 19)
    elif length < 8:
        score = min(score, 36)
    elif unique_chars <= 2:
        score = min(score, 15)
    elif repeat_check["periodic_period"] >= 1 and repeat_check["periodic_period"] <= 6:
        score = min(score, 28)
    elif pattern_coverage >= 0.65:
        score = min(score, 24)
    elif pattern_coverage >= 0.45:
        score = min(score, 44)

    # Clamp final score cleanly into [0, 100]
    score = max(0, min(100, int(round(score))))
    rating, tier = _score_to_rating(score)

    effective_entropy = round(max(0.0, adjusted_entropy_base - entropy_penalty), 1)
    if common_check["matched"] and common_check["type"] == "exact":
        effective_entropy = min(effective_entropy, 8.0)
    elif whitespace_or_invisible_only:
        effective_entropy = 0.0
    elif repeat_check["periodic_period"] >= 1 and pool_size > 1:
        period_entropy = repeat_check["periodic_period"] * math.log2(pool_size) + 4.0
        effective_entropy = round(min(effective_entropy, period_entropy), 1)
    if pattern_coverage >= 0.50:
        coverage_cap = max(8.0, raw_entropy * (1.0 - pattern_coverage) * 0.7)
        effective_entropy = round(min(effective_entropy, coverage_cap), 1)

    # Targeted suggestions based on missing attributes
    if length < 12:
        suggestions.append(
            "Increase length to at least 12–16 characters (length increases guessing difficulty exponentially)."
        )
    elif length < 16 and score < 80:
        suggestions.append("Consider extending to 16+ characters for higher resistance against offline cracking.")

    if not has_upper:
        suggestions.append("Add uppercase letters to broaden the character set.")
    if not has_lower:
        suggestions.append("Add lowercase letters to broaden the character set.")
    if not has_digit:
        suggestions.append("Add unpredictable digits (not years or sequential runs).")
    if not has_symbol:
        suggestions.append("Consider adding symbols or using spaces/hyphens in a longer random passphrase.")

    # Explain the variety-alone misconception when all 4 classes exist yet password is weak/moderate
    variety_warning = class_count == 4 and score < 55
    if variety_warning:
        suggestions.insert(
            0,
            "All 4 character types are present, yet this password remains vulnerable due to short length or predictable patterns. Character variety alone does not guarantee security.",
        )

    if not suggestions:
        suggestions.append(
            "Strong structure detected. Keep it unique to this single account and store it in a reputable password manager."
        )

    # Deduplicate suggestions while preserving priority order
    seen_suggestions: set[str] = set()
    unique_suggestions: list[str] = []
    for tip in suggestions:
        if tip not in seen_suggestions:
            seen_suggestions.add(tip)
            unique_suggestions.append(tip)

    no_repeated = (
        not repeat_check["has_repeated_chars"]
        and not repeat_check["has_repeated_chunk"]
        and not (unique_chars == 1 and length >= 2)
    )
    no_common_patterns = (
        not sequence_check["has_alpha_sequence"]
        and not sequence_check["has_digit_sequence"]
        and not keyboard_check["has_keyboard_walk"]
    )
    not_common_password = not common_check["matched"] and not whitespace_or_invisible_only

    return {
        "is_empty": False,
        "score": score,
        "rating": rating,
        "tier": tier,
        "length": length,
        "unique_chars": unique_chars,
        "pool_size": pool_size,
        "raw_entropy_bits": raw_entropy,
        "effective_entropy_bits": effective_entropy,
        "crack_time": _estimate_crack_time(effective_entropy),
        "checks": {
            "min_length_8": length >= 8,
            "recommended_length_12": length >= 12,
            "strong_length_16": length >= 16,
            "has_uppercase": has_upper,
            "has_lowercase": has_lower,
            "has_numbers": has_digit,
            "has_symbols": has_symbol,
            "no_repeated_patterns": no_repeated,
            "no_common_patterns": no_common_patterns,
            "not_common_password": not_common_password,
        },
        "character_counts": {
            "uppercase": upper_count,
            "lowercase": lower_count,
            "numbers": digit_count,
            "symbols": symbol_count,
            "spaces": space_count,
        },
        "patterns": patterns,
        "breakdown": breakdown,
        "suggestions": unique_suggestions[:6],
        "security_note": (
            "Character variety alone does not guarantee security. A truly unique password "
            "means never reusing it across accounts—store unique credentials in a password manager."
        ),
        "variety_warning": variety_warning,
    }
