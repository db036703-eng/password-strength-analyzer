"""Comprehensive tests for SentinelKey Password Strength Analyzer."""

from __future__ import annotations

import logging
import unittest
from pathlib import Path

from app import create_app
from app.analyzer import COMMON_PASSWORDS, MAX_PASSWORD_LENGTH, analyze_password
from app.generator import (
    AMBIGUOUS_CHARS,
    DIGIT_CHARS,
    LOWERCASE_CHARS,
    SYMBOL_CHARS,
    UPPERCASE_CHARS,
    generate_password,
)


class AnalyzerLogicTests(unittest.TestCase):
    """Unit tests covering password strength analysis rules and edge cases."""

    def test_empty_password(self) -> None:
        result = analyze_password("")
        self.assertTrue(result["is_empty"])
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["rating"], "Very Weak")
        self.assertEqual(result["length"], 0)
        self.assertFalse(result["checks"]["min_length_8"])

    def test_whitespace_only_password(self) -> None:
        result = analyze_password("            ")
        self.assertFalse(result["is_empty"])
        self.assertLessEqual(result["score"], 5)
        self.assertEqual(result["rating"], "Very Weak")
        self.assertFalse(result["checks"]["not_common_password"])
        self.assertTrue(any(p["type"] == "Whitespace Only" for p in result["patterns"]))

    def test_short_password(self) -> None:
        result = analyze_password("aB1!")
        self.assertEqual(result["rating"], "Very Weak")
        self.assertLessEqual(result["score"], 19)
        self.assertFalse(result["checks"]["min_length_8"])
        self.assertTrue(result["checks"]["has_uppercase"])
        self.assertTrue(result["checks"]["has_lowercase"])
        self.assertTrue(result["checks"]["has_numbers"])
        self.assertTrue(result["checks"]["has_symbols"])
        self.assertTrue(result["variety_warning"])

    def test_common_exact_password(self) -> None:
        self.assertIn("password", COMMON_PASSWORDS)
        result = analyze_password("password")
        self.assertEqual(result["rating"], "Very Weak")
        self.assertLessEqual(result["score"], 10)
        self.assertFalse(result["checks"]["not_common_password"])

    def test_common_leetspeak_variety_illusion(self) -> None:
        result = analyze_password("P@ssw0rd!")
        self.assertLessEqual(result["score"], 25)
        self.assertIn(result["rating"], {"Very Weak", "Weak"})
        self.assertTrue(result["variety_warning"])
        self.assertFalse(result["checks"]["not_common_password"])

    def test_common_base_with_year(self) -> None:
        result = analyze_password("Summer2024!")
        self.assertLessEqual(result["score"], 35)
        self.assertFalse(result["checks"]["not_common_password"])

    def test_repeated_characters(self) -> None:
        result = analyze_password("aaaaaaaaaaaa")
        self.assertEqual(result["rating"], "Very Weak")
        self.assertLessEqual(result["score"], 15)
        self.assertFalse(result["checks"]["no_repeated_patterns"])
        self.assertTrue(any(p["type"] == "Repeated Characters" for p in result["patterns"]))

    def test_repeated_chunks(self) -> None:
        result = analyze_password("Zx9!Zx9!Zx9!")
        self.assertFalse(result["checks"]["no_repeated_patterns"])
        self.assertTrue(any(p["type"] == "Repeated Pattern" for p in result["patterns"]))

    def test_sequential_patterns(self) -> None:
        alpha = analyze_password("xK!abcdefg9$")
        self.assertFalse(alpha["checks"]["no_common_patterns"])
        self.assertTrue(any(p["type"] == "Alphabetical Sequence" for p in alpha["patterns"]))

        digits = analyze_password("mQ@12345678z")
        self.assertFalse(digits["checks"]["no_common_patterns"])
        self.assertTrue(any(p["type"] == "Numeric Sequence" for p in digits["patterns"]))

        reverse_digits = analyze_password("mQ@98765432z")
        self.assertFalse(reverse_digits["checks"]["no_common_patterns"])
        self.assertTrue(any(p["type"] == "Numeric Sequence" for p in reverse_digits["patterns"]))

    def test_keyboard_walk_pattern(self) -> None:
        result = analyze_password("m!qwertyuiopZ9")
        self.assertFalse(result["checks"]["no_common_patterns"])
        self.assertTrue(any(p["type"] == "Keyboard Pattern" for p in result["patterns"]))

    def test_long_strong_passphrase(self) -> None:
        # Four unrelated words separated by hyphens
        result = analyze_password("velvet-compass-quartz-lantern")
        self.assertIn(result["rating"], {"Strong", "Very Strong"})
        self.assertGreaterEqual(result["score"], 75)
        self.assertTrue(result["checks"]["strong_length_16"])
        self.assertTrue(result["checks"]["not_common_password"])

    def test_long_random_generated_passwords_score_very_strong(self) -> None:
        for _ in range(25):
            gen = generate_password(length=20)
            analysis = analyze_password(gen["password"])
            self.assertEqual(analysis["rating"], "Very Strong")
            self.assertGreaterEqual(analysis["score"], 80)

    def test_plaintext_never_echoed_in_report(self) -> None:
        sentinel = "S3cr3t-P@ssw0rd-AuditToken-9942!"
        result = analyze_password(sentinel)
        self.assertNotIn(sentinel, str(result))
        self.assertNotIn("AuditToken", str(result))

    def test_max_length_enforcement(self) -> None:
        with self.assertRaises(ValueError):
            analyze_password("A" * (MAX_PASSWORD_LENGTH + 1))

    def test_non_string_rejected(self) -> None:
        with self.assertRaises(ValueError):
            analyze_password(123456)  # type: ignore[arg-type]

    def test_breakdown_always_present_for_non_empty(self) -> None:
        result = analyze_password("T9#mK4!pL8$qR2@v")
        self.assertTrue(len(result["breakdown"]) >= 3)
        self.assertGreaterEqual(result["score"], 0)
        self.assertLessEqual(result["score"], 100)


class GeneratorLogicTests(unittest.TestCase):
    """Unit tests verifying CSPRNG generator guarantees and validation."""

    def test_satisfies_all_selected_requirements(self) -> None:
        for length in (8, 12, 16, 32, 64, 128):
            res = generate_password(length=length)
            pw = res["password"]
            self.assertEqual(len(pw), length)
            self.assertTrue(any(c in UPPERCASE_CHARS for c in pw))
            self.assertTrue(any(c in LOWERCASE_CHARS for c in pw))
            self.assertTrue(any(c in DIGIT_CHARS for c in pw))
            self.assertTrue(any(c in SYMBOL_CHARS for c in pw))

    def test_single_class_options(self) -> None:
        digits_only = generate_password(
            length=12,
            include_uppercase=False,
            include_lowercase=False,
            include_numbers=True,
            include_symbols=False,
        )["password"]
        self.assertTrue(all(c in DIGIT_CHARS for c in digits_only))

        lower_only = generate_password(
            length=16,
            include_uppercase=False,
            include_lowercase=True,
            include_numbers=False,
            include_symbols=False,
        )["password"]
        self.assertTrue(all(c in LOWERCASE_CHARS for c in lower_only))

    def test_exclude_ambiguous(self) -> None:
        for _ in range(10):
            pw = generate_password(length=40, exclude_ambiguous=True)["password"]
            self.assertFalse(any(c in AMBIGUOUS_CHARS for c in pw))

    def test_invalid_options_raise(self) -> None:
        with self.assertRaises(ValueError):
            generate_password(
                length=12,
                include_uppercase=False,
                include_lowercase=False,
                include_numbers=False,
                include_symbols=False,
            )
        with self.assertRaises(ValueError):
            generate_password(length=4)
        with self.assertRaises(ValueError):
            generate_password(length=200)
        with self.assertRaises(ValueError):
            generate_password(length=True)  # type: ignore[arg-type]

    def test_randomness_uniqueness(self) -> None:
        samples = {generate_password(length=16)["password"] for _ in range(50)}
        self.assertEqual(len(samples), 50)


class FlaskRouteAndSecurityTests(unittest.TestCase):
    """Integration tests covering Flask routes, error handling, headers, and zero persistence."""

    def setUp(self) -> None:
        self.project_root = Path(__file__).resolve().parent.parent
        self.app = create_app({"TESTING": True})
        self.client = self.app.test_client()

    def test_index_renders_cleanly_with_security_headers(self) -> None:
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        body = resp.get_data(as_text=True)
        self.assertIn("SentinelKey", body)
        self.assertIn("Password Strength Analyzer", body)
        self.assertIn("localStorage", body)  # mentioned in educational disclaimer only
        self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(resp.headers.get("Referrer-Policy"), "no-referrer")
        self.assertIn("default-src 'self'", resp.headers.get("Content-Security-Policy", ""))

    def test_static_js_never_uses_browser_storage(self) -> None:
        js_path = self.project_root / "app" / "static" / "js" / "app.js"
        js_code = js_path.read_text(encoding="utf-8")
        # Strip comment header before checking active code
        code_lines = [line for line in js_code.splitlines() if not line.strip().startswith(("*", "/*"))]
        active_code = "\n".join(code_lines)
        self.assertNotIn("localStorage", active_code)
        self.assertNotIn("sessionStorage", active_code)
        self.assertNotIn("document.cookie", active_code)
        self.assertNotIn("indexedDB", active_code)

    def test_health_endpoint(self) -> None:
        resp = self.client.get("/api/health")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "ok")
        self.assertTrue(data["stateless"])
        self.assertEqual(data["storage"], "none")
        self.assertIn("no-store", resp.headers.get("Cache-Control", ""))

    def test_analyze_api_and_no_logging_or_persistence(self) -> None:
        sentinel = "UltraRare-TestOnly-Pass#7491!"
        with _CaptureLogs(self.app.logger) as logs:
            resp = self.client.post("/api/analyze", json={"password": sentinel})
            self.assertEqual(resp.status_code, 200)
            self.assertIn("no-store", resp.headers.get("Cache-Control", ""))
            payload = resp.get_json()
            self.assertIn(payload["rating"], {"Very Weak", "Weak", "Moderate", "Strong", "Very Strong"})
            self.assertNotIn(sentinel, resp.get_data(as_text=True))
            self.assertNotIn(sentinel, "\n".join(logs.messages))

        # Ensure no SQLite database or log file was created inside the project
        db_files = list(self.project_root.rglob("*.db")) + list(self.project_root.rglob("*.sqlite*"))
        log_files = list(self.project_root.rglob("*.log"))
        self.assertEqual(db_files, [])
        self.assertEqual(log_files, [])

    def test_analyze_api_validation_errors(self) -> None:
        # Wrong content-type
        resp = self.client.post("/api/analyze", data="password=abc")
        self.assertEqual(resp.status_code, 415)

        # Invalid JSON array instead of object
        resp = self.client.post("/api/analyze", json=["abc"])
        self.assertEqual(resp.status_code, 400)

        # Missing field
        resp = self.client.post("/api/analyze", json={})
        self.assertEqual(resp.status_code, 400)

        # Wrong type
        resp = self.client.post("/api/analyze", json={"password": 999})
        self.assertEqual(resp.status_code, 400)

        # Too long password
        resp = self.client.post("/api/analyze", json={"password": "x" * (MAX_PASSWORD_LENGTH + 5)})
        self.assertEqual(resp.status_code, 400)

    def test_generate_api_and_validation(self) -> None:
        resp = self.client.post(
            "/api/generate",
            json={
                "length": 24,
                "uppercase": True,
                "lowercase": True,
                "numbers": True,
                "symbols": True,
                "exclude_ambiguous": True,
            },
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn("no-store", resp.headers.get("Cache-Control", ""))
        data = resp.get_json()
        self.assertEqual(data["length"], 24)
        self.assertEqual(len(data["password"]), 24)
        self.assertFalse(any(c in AMBIGUOUS_CHARS for c in data["password"]))
        self.assertIn(data["analysis"]["rating"], {"Strong", "Very Strong"})

        # No character classes selected
        bad = self.client.post(
            "/api/generate",
            json={
                "length": 16,
                "uppercase": False,
                "lowercase": False,
                "numbers": False,
                "symbols": False,
            },
        )
        self.assertEqual(bad.status_code, 400)

        # Boolean passed for integer length
        bad_len = self.client.post("/api/generate", json={"length": True})
        self.assertEqual(bad_len.status_code, 400)

        # Non-boolean passed for flag
        bad_flag = self.client.post("/api/generate", json={"length": 16, "symbols": "yes"})
        self.assertEqual(bad_flag.status_code, 400)

    def test_error_handlers_for_unknown_routes_and_methods(self) -> None:
        resp_404 = self.client.get("/api/does-not-exist")
        self.assertEqual(resp_404.status_code, 404)
        self.assertIn("error", resp_404.get_json())

        resp_405 = self.client.get("/api/analyze")
        self.assertEqual(resp_405.status_code, 405)
        self.assertIn("error", resp_405.get_json())


class SecurityAuditRegressionTests(unittest.TestCase):
    """Regression tests for vulnerabilities and accuracy issues found during security audit."""

    def setUp(self) -> None:
        self.app = create_app({"TESTING": True})
        self.client = self.app.test_client()

    def test_deeply_nested_json_returns_400_not_500(self) -> None:
        for depth in (500, 1500, 4000):
            payload = "[" * depth + "]" * depth
            resp = self.client.post("/api/analyze", data=payload, content_type="application/json")
            self.assertEqual(resp.status_code, 400)

    def test_nonstandard_json_constants_and_duplicate_keys_rejected(self) -> None:
        for raw in (
            '{"password": NaN}',
            '{"password": Infinity}',
            '{"password": "abc", "password": "password"}',
        ):
            resp = self.client.post("/api/analyze", data=raw, content_type="application/json")
            self.assertEqual(resp.status_code, 400)

        bad_utf8 = b'{"password": "\xff\xfe"}'
        resp = self.client.post("/api/analyze", data=bad_utf8, content_type="application/json")
        self.assertEqual(resp.status_code, 400)

    def test_control_and_invisible_characters_do_not_inflate_strength(self) -> None:
        ctrl = analyze_password("\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f\x10\x11\x12\x13")
        self.assertEqual(ctrl["rating"], "Very Weak")
        self.assertEqual(ctrl["effective_entropy_bits"], 0.0)
        self.assertFalse(ctrl["checks"]["has_symbols"])

        zwsp = analyze_password("\u200b" * 16)
        self.assertEqual(zwsp["rating"], "Very Weak")
        self.assertEqual(zwsp["effective_entropy_bits"], 0.0)

        mixed_ctrl = analyze_password("k9#Vm2$qL7!pR4\x00x")
        self.assertTrue(any(p["type"] == "Control / Invisible Characters" for p in mixed_ctrl["patterns"]))

    def test_single_non_ascii_char_does_not_inflate_raw_entropy(self) -> None:
        ascii_only = analyze_password("a" * 8 + "e" + "b" * 7)
        with_accent = analyze_password("a" * 8 + "é" + "b" * 7)
        self.assertLess(with_accent["raw_entropy_bits"] - ascii_only["raw_entropy_bits"], 10.0)

    def test_unicode_reversed_and_spaced_common_passwords_detected(self) -> None:
        for weak in ("pàssw0rd123", "drowssap", "p a s s w o r d"):
            result = analyze_password(weak)
            self.assertFalse(result["checks"]["not_common_password"], msg=f"Missed {weak}")
            self.assertLessEqual(result["score"], 32, msg=f"Score too high for {weak}")

    def test_periodic_cycle_keyboard_and_alpha_coverage_capped(self) -> None:
        cycle = analyze_password("aB1!" * 256)
        self.assertLessEqual(cycle["score"], 28)
        self.assertLess(cycle["effective_entropy_bits"], 40.0)

        kb = analyze_password("qwertyuiopasdfghjklzxcvbnm")
        self.assertLessEqual(kb["score"], 24)
        self.assertLess(kb["effective_entropy_bits"], 20.0)

        alpha = analyze_password("zyxwvutsrqponmlkjihgfedcba")
        self.assertLessEqual(alpha["score"], 24)
        self.assertLess(alpha["effective_entropy_bits"], 20.0)

    def test_hardened_security_headers_and_strict_csp(self) -> None:
        resp = self.client.get("/")
        csp = resp.headers.get("Content-Security-Policy", "")
        self.assertIn("img-src 'self'", csp)
        self.assertNotIn("data:", csp)
        self.assertEqual(resp.headers.get("Cross-Origin-Opener-Policy"), "same-origin")
        self.assertEqual(resp.headers.get("Cross-Origin-Resource-Policy"), "same-origin")
        self.assertEqual(resp.headers.get("X-Permitted-Cross-Domain-Policies"), "none")
        self.assertIn("no-store", resp.headers.get("Cache-Control", ""))

    def test_generator_uniform_class_distribution(self) -> None:
        # Check exact combined-pool share (10 digits / 88 total chars = 0.1136) at length=24,
        # and verify position uniformity (no predictable slot bias) at length=8.
        digit_total = 0
        char_total = 0
        for _ in range(2500):
            pw = generate_password(length=24)["password"]
            digit_total += sum(1 for c in pw if c in DIGIT_CHARS)
            char_total += len(pw)
        observed_24 = digit_total / char_total
        expected_24 = 10 / 88
        self.assertAlmostEqual(observed_24, expected_24, delta=0.015)

        pos_counts = [0] * 8
        for _ in range(4000):
            pw = generate_password(length=8)["password"]
            for idx, ch in enumerate(pw):
                if ch in DIGIT_CHARS:
                    pos_counts[idx] += 1
        avg = sum(pos_counts) / 8
        for count in pos_counts:
            self.assertLess(abs(count - avg) / avg, 0.15)

    def test_run_port_validation(self) -> None:
        from run import _parse_port

        self.assertEqual(_parse_port("5000"), 5000)
        for bad in ("0", "-1", "70000", "abc"):
            with self.assertRaises(SystemExit):
                _parse_port(bad)


class _CaptureLogs:
    """Minimal context manager capturing log records emitted during a request."""

    def __init__(self, logger: logging.Logger) -> None:
        self.logger = logger
        self.messages: list[str] = []
        self._handler: logging.Handler | None = None

    def __enter__(self) -> _CaptureLogs:
        parent = self

        class _MemHandler(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                parent.messages.append(self.format(record))

        self._handler = _MemHandler()
        self.logger.addHandler(self._handler)
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._handler is not None:
            self.logger.removeHandler(self._handler)


if __name__ == "__main__":
    unittest.main()
