# SentinelKey — Password Strength Analyzer

A privacy-first, modern Flask web application that evaluates password strength in real time, explains *why* a password scores the way it does, generates cryptographically secure passwords with Python's `secrets` module, and teaches core password hygiene.

---

## Features

- **Transparent Password Strength Analysis**
  - Evaluates password length (with milestones at 8, 12, and 16+ characters).
  - Checks uppercase letters, lowercase letters, digits, and special characters.
  - Detects repeated identical characters (`aaa`), repeated chunks (`Zx9!Zx9!`), alphabetical/numeric sequences (`abc`, `123`, `987`), QWERTY keyboard walks (`qwerty`, `asdfgh`), and 4-digit year tokens.
  - Checks against a curated local dictionary (`app/common_passwords.txt`) including case-insensitive exact matches, leetspeak substitutions (`P@ssw0rd!`), predictable prefixes/suffixes (`Summer2024!`), and embedded common words.
  - Applies hard security caps so character variety alone can never mask weak length or known patterns.
  - Displays a clear 0–100 score mapped to **Very Weak**, **Weak**, **Moderate**, **Strong**, or **Very Strong**, with an itemized score breakdown and illustrative offline fast-hash crack-time estimate.
- **Live Strength Meter**
  - Updates dynamically as you type via debounced, abortable local API requests.
  - Shows a 10-point security requirements checklist, pattern/risk findings, and prioritized actionable suggestions.
- **Cryptographically Secure Password Generator**
  - Powered by Python's `secrets` module (OS CSPRNG) with CSPRNG Fisher-Yates shuffling.
  - Configurable length (`8–128` characters).
  - Toggles for uppercase, lowercase, numbers, symbols, and excluding ambiguous characters (`O, 0, l, 1, I, |`).
  - Guarantees at least one character from every selected class.
  - One-click **Copy**, **Mask/Reveal**, and **Analyze** actions.
- **Cybersecurity Dashboard UI**
  - Dark matte theme with subtle emerald accents, responsive on desktop and mobile.
  - Show/hide password toggle, copy button, clear button (`Esc`), and zero external CDN requests.
  - Concise educational section covering variety vs. security, length & passphrases, password uniqueness (never reusing passwords across accounts), and secure credential storage.

---

## Security & Privacy Design

1. **Zero Logging:** Plaintext passwords are never logged by the application or echoed back in API responses, error messages, or findings.
2. **Zero Persistence:** Deliberately stateless — no SQLite password history table, no files written to disk, and no browser `localStorage`, `sessionStorage`, `cookies`, or `IndexedDB` usage.
   - *Why no password history?* Storing even hashed password history in an evaluation tool expands the attack surface without real benefit. Production authentication services should hash credentials with a slow, memory-hard KDF (**Argon2id**, **scrypt**, or **bcrypt**) with unique per-user salts, and users should rely on a password manager to enforce uniqueness across accounts.
3. **Zero External APIs:** Every evaluation runs locally in memory. All assets (CSS, JS, SVG) are served strictly from the Flask origin under a restrictive Content Security Policy (`default-src 'self'`).
4. **Hardened HTTP Headers:** Includes `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, and `Cache-Control: no-store` on all `/api/*` endpoints.
5. **Input Validation:** Strict JSON object checks, type validation, a 16 KiB payload limit, and a 1,024-character password cap to guard against malformed requests.

---

## Project Structure

```text
password-strength-analyzer/
├── app/
│   ├── __init__.py             # Flask app factory, security headers, error handlers
│   ├── analyzer.py             # Pure-Python strength analysis & scoring engine
│   ├── generator.py            # CSPRNG password generator using `secrets`
│   ├── common_passwords.txt    # Curated local weak-password dictionary
│   ├── routes.py               # Blueprint routes (/, /api/analyze, /api/generate, /api/health)
│   ├── static/
│   │   ├── css/
│   │   │   └── styles.css      # Dark matte responsive dashboard styles
│   │   └── js/
│   │       └── app.js          # Debounced live meter, generator & clipboard logic
│   └── templates/
│       └── index.html          # Semantic HTML5 dashboard template
├── tests/
│   └── test_app.py             # Unit & integration tests (analyzer, generator, API, security)
├── run.py                      # Application entrypoint
├── requirements.txt            # Minimal runtime dependency (Flask)
├── .gitignore
└── README.md
```

---

## Local Dictionary Attribution

`app/common_passwords.txt` is a compact, responsibly curated local list containing widely documented default credentials, keyboard walks, calendar terms, and commonly publicized weak password examples (no offensive or explicit entries). It is intended strictly for offline educational and defensive strength checking.

---

## Installation & Running Locally

### Prerequisites
- Python 3.10+ (tested on Python 3.12)

### Setup

```bash
# 1. Clone the repository
git clone https://github.com/<your-username>/password-strength-analyzer.git
cd password-strength-analyzer

# 2. Create and activate a virtual environment
# Windows (PowerShell)
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# macOS / Linux
python3 -m venv .venv
source .venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the application
python run.py
```

Open your browser at **http://127.0.0.1:5000**.

Optional environment variables:
- `FLASK_HOST` (default `127.0.0.1`)
- `FLASK_PORT` (default `5000`)
- `FLASK_DEBUG` (default `false`)

---

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/` | Renders the web dashboard |
| `GET` | `/api/health` | Returns service health and stateless metadata |
| `POST` | `/api/analyze` | Accepts `{"password": "..."}`, returns score, rating, checks, patterns, breakdown, entropy, crack-time estimate, and suggestions |
| `POST` | `/api/generate` | Accepts `{"length": 18, "uppercase": true, "lowercase": true, "numbers": true, "symbols": true, "exclude_ambiguous": false}`, returns a generated password and its analysis |

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```

Tests verify:
- Empty, whitespace-only, short, long, common, leetspeak, repeated-character, repeated-chunk, sequential, keyboard-walk, and randomly generated passwords.
- Generator guarantees for every character class, length boundaries, ambiguous-character exclusion, and invalid inputs.
- Flask API validation, error handling (`400`, `404`, `405`, `415`), security headers, no browser storage usage, and zero password logging/persistence.

---

## Screenshots

To add screenshots to your GitHub README:

1. Start the app (`python run.py`) and open `http://127.0.0.1:5000`.
2. Create a `docs/screenshots/` folder in the repository.
3. Capture PNG screenshots using your OS screenshot tool (use **sample/fake passwords only**, such as `P@ssw0rd!` or a freshly generated demo password):
   - `docs/screenshots/dashboard-desktop.png` — Main desktop view showing the strength meter, checklist, and score breakdown.
   - `docs/screenshots/generator.png` — Secure password generator panel.
   - `docs/screenshots/mobile.png` — Responsive mobile view (via browser DevTools device toolbar).
4. Embed them in this section:

```markdown
![Desktop Dashboard](docs/screenshots/dashboard-desktop.png)
![Secure Generator](docs/screenshots/generator.png)
![Mobile View](docs/screenshots/mobile.png)
```

---

## License

MIT — free to study, adapt, and extend responsibly.
