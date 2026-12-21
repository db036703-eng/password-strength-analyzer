# SentinelKey — Password Strength Analyzer

An educational, local-use Flask web application that evaluates password strength in real time, explains *why* a password scores the way it does, generates random passwords with Python's `secrets` module, and teaches core password hygiene.

> **Security Disclaimer (Educational / Local Use Only)**
>
> - **Do not enter real account passwords.** Always test with sample or throwaway strings.
> - **Passwords are sent to the local Flask backend:** As you type, the frontend submits input over HTTP to the local `POST /api/analyze` endpoint (and request bodies may remain visible in browser DevTools while open). Do not expose this development server to a LAN, public network, or unencrypted reverse proxy.
> - **Crack-time estimates are illustrative:** Reported entropy and crack times are rough heuristic estimates assuming an offline fast unsalted hash attack (~10 billion guesses/second). They are *not* exact cryptanalysis, and actual resistance depends on real breach corpora, attacker rules, and the target service's hashing algorithm (e.g., Argon2id, scrypt, bcrypt).
> - **Not intended for production deployment:** This application uses Flask's built-in development server without rate limiting or TLS, and relies on a compact local dictionary (966 entries) rather than full breach datasets.

---

## Features

- **Transparent Password Strength Analysis**
  - Evaluates password length (with milestones at 8, 12, and 16+ characters).
  - Checks uppercase letters, lowercase letters, digits, and special characters.
  - Detects repeated identical characters (`aaa`), repeated chunks (`Zx9!Zx9!`), periodic cycles (`aB1!aB1!...`), alphabetical/numeric sequences (`abc`, `123`, `987`), QWERTY keyboard walks (`qwerty`, `asdfgh`), 4-digit year tokens, and control/invisible formatting characters.
  - Checks against a curated local dictionary (`app/common_passwords.txt`) including exact, NFKD diacritic-folded, leetspeak (`P@ssw0rd!`), reversed (`drowssap`), spaced/separator-stripped (`p a s s w o r d`), prefix/suffix (`Summer2024!`), and embedded common-word matches.
  - Applies hard security caps and coverage-based entropy limits so character variety or repetition alone cannot mask weak patterns.
  - Displays a 0–100 score mapped to **Very Weak**, **Weak**, **Moderate**, **Strong**, or **Very Strong**, with an itemized score breakdown and illustrative crack-time estimate.
- **Live Strength Meter**
  - Updates dynamically via debounced, abortable local API requests.
  - Shows a 10-point security requirements checklist, pattern findings, and prioritized recommendations.
- **Secure Password Generator**
  - Uses Python's `secrets` module (OS CSPRNG) with uniform rejection sampling over the combined pool so valid passwords matching selected character classes have no class or slot bias.
  - Configurable length (`8–128` characters) and toggles for uppercase, lowercase, numbers, symbols, and excluding ambiguous characters (`O, 0, l, 1, I, |`).
  - Guarantees at least one character from every selected class, with one-click **Mask/Reveal**, **Copy**, and **Analyze** controls.
- **Matte Graphite Interface**
  - Flat dark matte theme with muted sage-green accents, responsive on desktop and mobile, and zero external CDN requests.
  - Show/hide password toggle, copy button, clear button (`Esc`), and concise educational notes on variety vs. security, length/passphrases, password uniqueness (never reusing passwords across accounts), and credential storage.

---

## Security & Privacy Design

1. **No Application Logging:** Plaintext passwords are not logged by the application or echoed back in API responses, error messages, or findings.
2. **No Persistence:** Deliberately stateless — no SQLite password history table, no files written to disk, and no browser `localStorage`, `sessionStorage`, `cookies`, or `IndexedDB` usage.
   - *Why no password history?* Storing even hashed password history in an evaluation tool adds unnecessary attack surface. Production authentication services should hash passwords with a slow, salted, memory-hard KDF (**Argon2id**, **scrypt**, or **bcrypt**), and users should rely on a password manager to enforce uniqueness across accounts.
3. **No External APIs:** All evaluation logic and static assets stay on the local Flask origin under a restrictive CSP (`default-src 'self'; img-src 'self'`).
4. **Hardened HTTP Headers:** Sets `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `X-Permitted-Cross-Domain-Policies: none`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, `Permissions-Policy`, and `Cache-Control: no-store` on HTML and `/api/*` responses.
5. **Strict Input Validation & Limits:** Enforces `application/json`, rejects `NaN`/`Infinity`, duplicate JSON keys, invalid UTF-8, and deeply nested JSON (`RecursionError`), limits request payloads to 16 KiB, and caps password length at 1,024 characters.
6. **Safe Defaults in `run.py`:** Validates `FLASK_PORT` (`1–65535`), refuses to start with `FLASK_DEBUG=true` on non-loopback hosts, and warns on stderr if bound to a non-loopback address over plain HTTP.

### Known Limitations

- Immutable Python `str` and JavaScript `string` values cannot be securely zeroized from RAM, swap/pagefile, or crash dumps.
- Copied passwords persist in the OS clipboard (and clipboard history, if enabled) until overwritten.
- Generated passwords display unmasked by default for usability (use the **Mask** toggle when needed).
- A 966-entry local dictionary cannot match real-world breach datasets (such as Have I Been Pwned).
- Before any networked or non-local use, run `pip-audit -r requirements.txt` on an internet-connected machine, serve behind HTTPS with request-body logging disabled, and use a production WSGI server with rate limiting.

---

## Project Structure

```text
password-strength-analyzer/
├── app/
│   ├── __init__.py             # Flask app factory, security headers, error handlers
│   ├── analyzer.py             # Pure-Python strength analysis & scoring engine
│   ├── generator.py            # CSPRNG password generator using `secrets`
│   ├── common_passwords.txt    # Curated local weak-password dictionary (966 entries)
│   ├── routes.py               # Blueprint routes (/, /api/analyze, /api/generate, /api/health)
│   ├── static/
│   │   ├── favicon.svg         # Local SVG favicon (keeps CSP img-src 'self')
│   │   ├── css/
│   │   │   └── styles.css      # Flat matte graphite responsive styles
│   │   └── js/
│   │       └── app.js          # Debounced live evaluation, generator & clipboard logic
│   └── templates/
│       └── index.html          # Semantic HTML5 template
├── tests/
│   └── test_app.py             # Unit, integration & security regression tests (37 tests)
├── run.py                      # Local development entrypoint
├── requirements.txt            # Minimal runtime dependency (Flask)
├── .gitignore
├── LICENSE                     # MIT License
└── README.md
```

---

## Local Dictionary Attribution

`app/common_passwords.txt` is a compact, responsibly curated local list of widely documented default credentials, keyboard walks, calendar terms, and commonly publicized weak password examples (no offensive or explicit entries). It is intended strictly for offline educational and defensive strength checking.

---

## Installation & Running Locally

### Prerequisites
- Python 3.10+ (tested on Python 3.12.10)

### Windows (PowerShell)

```powershell
# 1. Clone the repository
git clone https://github.com/<your-username>/password-strength-analyzer.git
cd password-strength-analyzer

# 2. Create and activate a virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the application
python run.py
```

### macOS / Linux

```bash
git clone https://github.com/<your-username>/password-strength-analyzer.git
cd password-strength-analyzer
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python run.py
```

Open **http://127.0.0.1:5000** in your browser.

Optional environment variables:
- `FLASK_HOST` (default `127.0.0.1`)
- `FLASK_PORT` (default `5000`, valid range `1–65535`)
- `FLASK_DEBUG` (default `false`; refused on non-loopback hosts)

---

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/` | Renders the web dashboard |
| `GET` | `/api/health` | Returns service health and stateless metadata |
| `POST` | `/api/analyze` | Accepts `{"password": "..."}`, returns score, rating, checks, patterns, breakdown, entropy, illustrative crack-time estimate, and recommendations |
| `POST` | `/api/generate` | Accepts `{"length": 18, "uppercase": true, "lowercase": true, "numbers": true, "symbols": true, "exclude_ambiguous": false}`, returns a generated password and its analysis |

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```

Latest result: **37 tests passed** (`OK`, `0.395s`), covering:
- Empty, whitespace-only, short, long, common, leetspeak, NFKD diacritic, reversed, spaced, repeated-character, repeated-chunk, periodic-cycle, sequential, keyboard-walk, control/invisible-character, passphrase, and randomly generated passwords.
- Generator class guarantees, length boundaries, ambiguous-character exclusion, uniform distribution/slot-independence checks, and invalid input handling.
- Strict JSON parsing (deep nesting `RecursionError`, `NaN`/`Infinity`, duplicate keys, invalid UTF-8), payload limits, API error handlers (`400`, `404`, `405`, `413`, `415`), security headers/CSP, port validation, no browser storage usage, and no password logging or persistence.

---

## Screenshots

To add screenshots to this README:

1. Start the app (`python run.py`) and open `http://127.0.0.1:5000`.
2. Create a `docs/screenshots/` folder in the repository.
3. Capture PNG screenshots using **fake/sample passwords only** (never real credentials):
   - `docs/screenshots/dashboard-desktop.png` — Main desktop view showing the strength meter, checklist, and score breakdown.
   - `docs/screenshots/generator.png` — Password generator panel.
   - `docs/screenshots/mobile.png` — Responsive mobile view (via browser DevTools device toolbar).
4. Embed them here:

```markdown
![Desktop Dashboard](docs/screenshots/dashboard-desktop.png)
![Password Generator](docs/screenshots/generator.png)
![Mobile View](docs/screenshots/mobile.png)
```

---

## License

Licensed under the [MIT License](LICENSE).
