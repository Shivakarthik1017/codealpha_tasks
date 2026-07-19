# CodeAlpha Secure Coding Review

A comprehensive security analysis project demonstrating common web application vulnerabilities and their remediations in a Python Flask application. This project serves as an educational resource for understanding secure coding practices.

## Project Structure

```
CodeAlpha_SecureCodingReview/
├── vulnerable/              # Deliberately vulnerable Flask app
│   └── app.py              # Contains 9 categories of vulnerabilities
├── secured/                 # Fully secured version
│   └── app.py              # All vulnerabilities remediated
├── reports/
│   └── security-report.md  # Full security analysis report
├── docs/                   # Additional documentation
├── screenshots/            # Screenshots (add your own)
├── requirements.txt        # Python dependencies
├── .env.example           # Environment variable template
├── .gitignore             # Git ignore rules
├── LICENSE                # MIT License
└── README.md              # This file
```

## Vulnerabilities Covered

| # | Vulnerability | OWASP 2021 | CVSS Score | Risk |
|---|---|---|---|---|
| 1 | **SQL Injection** | A03:2021 - Injection | 9.8 | 🔴 Critical |
| 2 | **Cross-Site Scripting (XSS)** | A03:2021 - Injection | 8.2 | 🟠 High |
| 3 | **Command Injection** | A03:2021 - Injection | 9.5 | 🔴 Critical |
| 4 | **Hardcoded Secrets** | A07:2021 - ID & Auth Failures | 8.6 | 🟠 High |
| 5 | **Weak Authentication** | A07:2021 - ID & Auth Failures | 8.1 | 🟠 High |
| 6 | **Missing Security Headers** | A05:2021 - Security Misconfig | 6.5 | 🟡 Medium |
| 7 | **Insecure File Upload** | A01:2021 - Broken Access Control | 7.8 | 🟠 High |
| 8 | **Path Traversal** | A01:2021 - Broken Access Control | 7.5 | 🟠 High |
| 9 | **Sensitive Info Exposure** | A04:2021 - Insecure Design | 7.2 | 🟠 High |

## Installation

### Prerequisites
- Python 3.8+
- pip

### Setup

```bash
# Clone the repository
git clone https://github.com/yourusername/CodeAlpha_SecureCodingReview.git
cd CodeAlpha_SecureCodingReview

# Create virtual environment
python -m venv venv

# Activate virtual environment
# Windows:
venv\Scripts\activate
# Linux/macOS:
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Setup environment variables (for secured version)
cp .env.example .env
# Edit .env with a secure random secret key
```

## Usage

### Running the Vulnerable Application

```bash
cd vulnerable
python app.py
# Visit http://localhost:5000
```

**Warning:** The vulnerable app is intentionally insecure. Run it in an isolated environment only.

### Running the Secured Application

```bash
cd secured
python app.py
# Visit http://localhost:5000
```

### Running Bandit Static Analysis

```bash
# Run on vulnerable app
bandit -r vulnerable/ -f txt -o reports/bandit-vulnerable.txt
bandit -r vulnerable/ -f json -o reports/bandit-vulnerable.json

# Run on secured app
bandit -r secured/ -f txt -o reports/bandit-secured.txt
bandit -r secured/ -f json -o reports/bandit-secured.json
```

## Vulnerability Demonstrations

### 1. SQL Injection (Critical)
- **Location:** Login, Register, Profile, Search, Admin endpoints
- **Attack:** `admin' OR '1'='1' --` as username bypasses authentication
- **Fix:** Parameterized queries with `?` placeholders

### 2. Cross-Site Scripting (High)
- **Location:** Search results page
- **Attack:** `<script>alert('XSS')</script>` in search query
- **Fix:** Jinja2 auto-escaping (remove `|safe` filter)

### 3. Command Injection (Critical)
- **Location:** Ping tool
- **Attack:** `127.0.0.1 & whoami` executes system commands
- **Fix:** Remove feature or use strict IP validation + subprocess list args

### 4. Hardcoded Secrets (High)
- **Location:** Top of app.py
- **Issue:** SECRET_KEY, DB_PASSWORD, API_KEY in source code
- **Fix:** Environment variables via `.env` file

### 5. Weak Authentication (High)
- **Issue:** MD5 password hashing, no rate limiting, no password policy
- **Fix:** bcrypt hashing, rate limiting, password strength validation

### 6. Missing Security Headers (Medium)
- **Missing:** CSP, HSTS, X-Frame-Options, X-Content-Type-Options
- **Fix:** Comprehensive security headers in `@app.after_request`

### 7. Insecure File Upload (High)
- **Issue:** No file type validation, no size limits
- **Fix:** Extension whitelist, 16MB limit, unique filenames

### 8. Path Traversal (High)
- **Issue:** `../../etc/passwd` access via filename
- **Fix:** Path resolution and validation against upload directory

### 9. Sensitive Info Exposure (High)
- **Issue:** Debug endpoint exposes secrets, credit cards in profile
- **Fix:** Remove debug endpoint, never expose sensitive data

## Security Report

The full security report with detailed findings, CVSS scores, OWASP mapping, and remediation steps is available at:
- **Markdown:** [reports/security-report.md](reports/security-report.md)

## Lessons Learned

1. **Input Validation is Critical** - Never trust user input. Validate, sanitize, and parameterize.
2. **Cryptography Matters** - Use bcrypt for passwords, never MD5/SHA1.
3. **Defense in Depth** - Multiple security layers (headers, rate limiting, validation).
4. **Least Privilege** - Users should only access what they need.
5. **Secret Management** - Never hardcode secrets. Use environment variables.
6. **Secure by Default** - Disable debug in production, add headers by default.
7. **Static Analysis** - Tools like Bandit catch common vulnerabilities early.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Author

**CodeAlpha Cybersecurity Intern**
- GitHub: [@yourusername](https://github.com/yourusername)
- Project: CodeAlpha Cybersecurity Internship