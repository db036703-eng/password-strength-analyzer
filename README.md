# SentinelKey — Password Strength Analyzer

SentinelKey is a Python Flask-based password strength analyzer that helps users understand how secure their passwords are. It evaluates password patterns, identifies common weaknesses, provides improvement suggestions, and generates random passwords.

The project focuses on password security, secure coding practices, and a simple, responsive user interface.

## Features

### 1. Password Strength Analysis
- Evaluates password length and character variety.
- Checks uppercase, lowercase, numbers, and special characters.
- Detects repeated characters and repeated patterns.
- Identifies common passwords and dictionary-based weaknesses.
- Detects keyboard patterns and sequential characters.
- Identifies predictable patterns such as years and repeated sequences.
- Calculates a password strength score from 0 to 100.
- Displays an overall strength rating and improvement suggestions.

### 2. Live Password Strength Meter
- Updates password analysis as the user types.
- Displays a security checklist.
- Highlights detected weaknesses.
- Provides suggestions to improve password strength.

### 3. Password Generator
- Generates random passwords using Python's `secrets` module.
- Supports configurable password lengths from 8 to 128 characters.
- Allows selection of uppercase, lowercase, numbers, and symbols.
- Includes an option to exclude ambiguous characters.
- Provides copy, reveal, mask, and analyze options.

### 4. User Interface
- Dark matte graphite theme with muted green accents.
- Responsive layout for desktop and mobile screens.
- Password visibility toggle.
- Copy and clear controls.
- No external frontend libraries or CDN dependencies.

---

## Privacy and Security

> **Note:** SentinelKey is a local educational project. Passwords are processed by the Flask backend running on your machine and are not saved to a database or sent to external services. This project is intended for learning and testing, so please use sample passwords instead of your actual account passwords.

Some security considerations:
- Passwords are not intentionally logged or persisted by the application.
- The application does not maintain password history.
- No external password-checking APIs are used.
- Security headers and Content Security Policy are configured.
- API inputs are validated, with request size and password length limits.
- Password generation uses Python's cryptographically secure `secrets` module.

### Known Limitations

- The application uses HTTP on localhost rather than HTTPS.
- Passwords are sent from the browser to the local Flask backend.
- Browser developer tools may expose request contents.
- Python and JavaScript strings cannot be reliably erased from memory.
- Copied passwords may remain in the operating system clipboard.
- The local common-password dictionary contains 966 entries and is not a complete breach-password database.
- Crack-time estimates are illustrative, not guaranteed predictions.
- Flask's built-in development server is intended for development, not production deployment.

---

## Technologies Used

| Technology | Purpose |
|---|---|
| Python | Backend logic |
| Flask | Web framework |
| HTML5 | Page structure |
| CSS3 | Styling and responsive design |
| JavaScript | Live analysis and frontend interactions |
| Python `secrets` | Secure password generation |
| unittest | Automated testing |

---

## Project Structure

```text
password-strength-analyzer/
│
├── app/
│   ├── __init__.py
│   ├── analyzer.py
│   ├── generator.py
│   ├── common_passwords.txt
│   ├── routes.py
│   │
│   ├── static/
│   │   ├── favicon.svg
│   │   ├── css/
│   │   │   └── styles.css
│   │   └── js/
│   │       └── app.js
│   │
│   └── templates/
│       └── index.html
│
├── docs/
│   └── screenshots/
│       ├── dashboard.png
│       ├── analysis.png
│       └── generator.png
│
├── tests/
│   └── test_app.py
│
├── run.py
├── requirements.txt
├── .gitignore
├── LICENSE
└── README.md
```

---

## Screenshots

### Dashboard

![SentinelKey Dashboard](docs/screenshots/dashboard.png)

### Password Analysis

![Password Analysis](docs/screenshots/analysis.png)

### Password Generator

![Password Generator](docs/screenshots/generator.png)

---

## Installation and Setup

### Prerequisites

- Python 3.10 or above
- Git

### Windows (PowerShell)

**1. Clone the repository**

```powershell
git clone https://github.com/db036703-eng/password-strength-analyzer.git
cd password-strength-analyzer
```

**2. Create a virtual environment**

```powershell
python -m venv .venv
```

**3. Activate the environment**

```powershell
.\.venv\Scripts\Activate.ps1
```

**4. Install dependencies**

```powershell
pip install -r requirements.txt
```

**5. Run the application**

```powershell
python run.py
```

Open your browser and visit:

http://127.0.0.1:5000

---

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/` | Displays the main dashboard |
| GET | `/api/health` | Checks application health |
| POST | `/api/analyze` | Analyzes password strength |
| POST | `/api/generate` | Generates a random password |

### Example Analysis Request

```json
{
    "password": "ExamplePassword123!"
}
```

### Example Generator Request

```json
{
    "length": 18,
    "uppercase": true,
    "lowercase": true,
    "numbers": true,
    "symbols": true,
    "exclude_ambiguous": false
}
```

---

## Running Tests

The project includes automated unit, integration, and security regression tests.

Run the test suite using:

```powershell
python -m unittest discover -s tests -v
```

**Latest test result: 37 tests passed.**

The tests cover:

- Password strength analysis.
- Common password detection.
- Repeated and sequential pattern detection.
- Password generator functionality.
- Character selection and length validation.
- API input validation.
- Invalid JSON handling.
- Security headers.
- Error handling.
- Password logging and persistence checks.

### Dependency Security Check

Dependencies were checked using:

```powershell
pip-audit -r requirements.txt
```

The audit reported no known vulnerabilities in the checked dependencies at the time of testing. This does not constitute a security certification of the application.

---

## Future Improvements

- Expand the common-password dictionary.
- Add additional password pattern detection.
- Improve password analysis accuracy.
- Introduce more comprehensive security testing.
- Explore secure deployment using HTTPS and a production WSGI server.

---

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.

---

**Developed as a cybersecurity learning project.**
