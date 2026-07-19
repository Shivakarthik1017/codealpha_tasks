#!/usr/bin/env python3
"""
CodeAlpha_SecureCodingReview - VULNERABLE Flask Application
This application deliberately contains security vulnerabilities for educational purposes.
DO NOT use this code in production.

Vulnerabilities included:
1. SQL Injection
2. Cross-Site Scripting (XSS)
3. Command Injection
4. Hardcoded Secrets
5. Weak Authentication
6. Missing Security Headers
7. Insecure File Upload
8. Path Traversal
9. Sensitive Information Exposure

Copyright (c) 2026 CodeAlpha Cybersecurity Intern
"""

import os
import sqlite3
import subprocess
import hashlib
from datetime import datetime

from flask import (
    Flask, request, render_template_string, session,
    redirect, url_for, make_response, send_file
)

# ============================================================
# VULNERABILITY 4: Hardcoded Secrets
# ============================================================
SECRET_KEY = "supersecretkey12345"  # Hardcoded secret key
DB_PASSWORD = "password123"  # Hardcoded database password
API_KEY = "sk-live-abc123def456"  # Hardcoded API key

app = Flask(__name__)
app.secret_key = SECRET_KEY

# ============================================================
# Database Setup
# ============================================================
DB_PATH = "users.db"


def init_db():
    """Initialize SQLite database with sample user data."""
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            email TEXT,
            role TEXT DEFAULT 'user',
            credit_card TEXT
        )
    """)
    # Insert sample users
    sample_users = [
        ("admin", hashlib.md5(b"admin123").hexdigest(), "admin@example.com", "admin", "4111-1111-1111-1111"),
        ("user1", hashlib.md5(b"password1").hexdigest(), "user1@example.com", "user", "5500-0000-0000-0004"),
    ]
    for user in sample_users:
        try:
            c.execute(
                "INSERT INTO users (username, password, email, role, credit_card) VALUES (?, ?, ?, ?, ?)",
                user
            )
        except sqlite3.IntegrityError:
            pass
    conn.commit()
    conn.close()


init_db()

# ============================================================
# HTML Templates
# ============================================================
INDEX_TEMPLATE = """
<!DOCTYPE html>
<html>
<head><title>SecureApp - VULNERABLE</title></head>
<body>
    <h1>Welcome to SecureApp (Vulnerable)</h1>
    {% if 'username' in session %}
        <p>Logged in as: {{ session['username'] }}</p>
        <a href="/profile">Profile</a> |
        <a href="/search">Search Users</a> |
        <a href="/upload">Upload File</a> |
        <a href="/ping">Ping</a> |
        <a href="/logout">Logout</a>
    {% else %}
        <a href="/login">Login</a> |
        <a href="/register">Register</a>
    {% endif %}
</body>
</html>
"""

LOGIN_TEMPLATE = """
<!DOCTYPE html>
<html>
<head><title>Login</title></head>
<body>
    <h1>Login</h1>
    <form method="POST">
        Username: <input type="text" name="username"><br>
        Password: <input type="password" name="password"><br>
        <input type="submit" value="Login">
    </form>
    <p><a href="/register">Don't have an account? Register</a></p>
</body>
</html>
"""

REGISTER_TEMPLATE = """
<!DOCTYPE html>
<html>
<head><title>Register</title></head>
<body>
    <h1>Register</h1>
    <form method="POST">
        Username: <input type="text" name="username"><br>
        Password: <input type="password" name="password"><br>
        Email: <input type="text" name="email"><br>
        <input type="submit" value="Register">
    </form>
</body>
</html>
"""

PROFILE_TEMPLATE = """
<!DOCTYPE html>
<html>
<head><title>Profile</title></head>
<body>
    <h1>User Profile</h1>
    <p>Username: {{ username }}</p>
    <p>Email: {{ email }}</p>
    <p>Role: {{ role }}</p>
    <p>Credit Card: {{ credit_card }}</p>
    <a href="/">Back</a>
</body>
</html>
"""

SEARCH_TEMPLATE = """
<!DOCTYPE html>
<html>
<head><title>Search Users</title></head>
<body>
    <h1>Search Users</h1>
    <form method="GET">
        Search by username: <input type="text" name="q">
        <input type="submit" value="Search">
    </form>
    <hr>
    <h2>Results:</h2>
    {{ results|safe }}
    <a href="/">Back</a>
</body>
</html>
"""

PING_TEMPLATE = """
<!DOCTYPE html>
<html>
<head><title>Ping Tool</title></head>
<body>
    <h1>Network Ping Tool</h1>
    <form method="POST">
        IP Address: <input type="text" name="ip">
        <input type="submit" value="Ping">
    </form>
    <hr>
    <pre>{{ output }}</pre>
    <a href="/">Back</a>
</body>
</html>
"""

UPLOAD_TEMPLATE = """
<!DOCTYPE html>
<html>
<head><title>File Upload</title></head>
<body>
    <h1>File Upload</h1>
    <form method="POST" enctype="multipart/form-data">
        <input type="file" name="file">
        <input type="submit" value="Upload">
    </form>
    <hr>
    <h2>Uploaded Files:</h2>
    <ul>
    {% for file in files %}
        <li><a href="/uploads/{{ file }}">{{ file }}</a></li>
    {% endfor %}
    </ul>
    <a href="/">Back</a>
</body>
</html>
"""

ERROR_TEMPLATE = """
<!DOCTYPE html>
<html>
<head><title>Error</title></head>
<body>
    <h1>Error</h1>
    <p>{{ error }}</p>
    <a href="/">Back</a>
</body>
</html>
"""

ADMIN_TEMPLATE = """
<!DOCTYPE html>
<html>
<head><title>Admin Panel</title></head>
<body>
    <h1>Admin Panel</h1>
    <p>Welcome, {{ session['username'] }}!</p>
    <h2>All Users:</h2>
    <table border="1">
        <tr><th>ID</th><th>Username</th><th>Email</th><th>Role</th><th>Credit Card</th></tr>
        {% for user in users %}
        <tr>
            <td>{{ user[0] }}</td>
            <td>{{ user[1] }}</td>
            <td>{{ user[3] }}</td>
            <td>{{ user[4] }}</td>
            <td>{{ user[5] }}</td>
        </tr>
        {% endfor %}
    </table>
    <a href="/">Back</a>
</body>
</html>
"""


# ============================================================
# VULNERABILITY 5: Weak Authentication
# ============================================================

@app.route("/")
def index():
    return render_template_string(INDEX_TEMPLATE)


@app.route("/login", methods=["GET", "POST"])
def login():
    """VULNERABLE: Weak authentication - MD5 hashing, no password policy, no rate limiting."""
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        # VULNERABILITY: Weak password hashing (MD5)
        password_hash = hashlib.md5(password.encode()).hexdigest()

        # VULNERABILITY 1: SQL Injection
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password_hash}'"
        c.execute(query)
        user = c.fetchone()
        conn.close()

        if user:
            session["username"] = user[1]
            session["role"] = user[4]
            return redirect(url_for("index"))
        else:
            return render_template_string(ERROR_TEMPLATE, error="Invalid credentials!")
    return render_template_string(LOGIN_TEMPLATE)


@app.route("/register", methods=["GET", "POST"])
def register():
    """VULNERABLE: No input validation, stores password as MD5."""
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        email = request.form["email"]

        # VULNERABILITY: Weak password hashing
        password_hash = hashlib.md5(password.encode()).hexdigest()

        # VULNERABILITY 1: SQL Injection
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        query = f"INSERT INTO users (username, password, email) VALUES ('{username}', '{password_hash}', '{email}')"
        try:
            c.execute(query)
            conn.commit()
        except sqlite3.IntegrityError:
            conn.close()
            return render_template_string(ERROR_TEMPLATE, error="Username already exists!")
        conn.close()
        return redirect(url_for("login"))
    return render_template_string(REGISTER_TEMPLATE)


@app.route("/profile")
def profile():
    """VULNERABILITY 6: Sensitive Information Exposure - Shows credit card numbers."""
    if "username" not in session:
        return redirect(url_for("login"))

    username = session["username"]

    # VULNERABILITY 1: SQL Injection
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    query = f"SELECT * FROM users WHERE username = '{username}'"
    c.execute(query)
    user = c.fetchone()
    conn.close()

    if user:
        return render_template_string(
            PROFILE_TEMPLATE,
            username=user[1],
            email=user[3],
            role=user[4],
            credit_card=user[5],  # Exposing sensitive data
        )
    return render_template_string(ERROR_TEMPLATE, error="User not found!")


@app.route("/admin")
def admin():
    """VULNERABILITY: No admin privilege check - any logged-in user can access."""
    if "username" not in session:
        return redirect(url_for("login"))

    # VULNERABILITY: Missing authorization check
    # Should check if user is admin but doesn't

    # VULNERABILITY 1: SQL Injection
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    query = "SELECT * FROM users"
    c.execute(query)
    users = c.fetchall()
    conn.close()

    return render_template_string(ADMIN_TEMPLATE, users=users)


@app.route("/search", methods=["GET"])
def search():
    """VULNERABILITY 2: Cross-Site Scripting (XSS) & VULNERABILITY 1: SQL Injection."""
    query = request.args.get("q", "")
    results_html = ""

    if query:
        # VULNERABILITY 1: SQL Injection
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        sql_query = f"SELECT * FROM users WHERE username LIKE '%{query}%'"
        try:
            c.execute(sql_query)
            users = c.fetchall()
            for user in users:
                # VULNERABILITY 2: XSS - user input rendered without escaping
                results_html += f"<p>User: {user[1]} - Email: {user[3]}</p>"
        except Exception as e:
            # VULNERABILITY 9: Information exposure through error messages
            results_html = f"<p>Error: {str(e)}</p>"
        finally:
            conn.close()

    return render_template_string(SEARCH_TEMPLATE, results=results_html)


@app.route("/ping", methods=["GET", "POST"])
def ping():
    """VULNERABILITY 3: Command Injection."""
    output = ""
    if request.method == "POST":
        ip = request.form["ip"]
        # VULNERABILITY: Direct command execution without sanitization
        try:
            result = subprocess.run(
                f"ping -n 4 {ip}",
                shell=True,
                capture_output=True,
                text=True,
                timeout=10
            )
            output = result.stdout + result.stderr
        except Exception as e:
            output = str(e)
    return render_template_string(PING_TEMPLATE, output=output)


@app.route("/upload", methods=["GET", "POST"])
def upload():
    """VULNERABILITY 7: Insecure File Upload & VULNERABILITY 8: Path Traversal."""
    upload_dir = "uploads"
    if not os.path.exists(upload_dir):
        os.makedirs(upload_dir)

    if request.method == "POST":
        file = request.files.get("file")
        if file:
            filename = file.filename
            # VULNERABILITY: No file type validation, no size limit
            # VULNERABILITY: Path traversal via filename
            filepath = os.path.join(upload_dir, filename)
            file.save(filepath)

    files = os.listdir(upload_dir)
    return render_template_string(UPLOAD_TEMPLATE, files=files)


@app.route("/uploads/<path:filename>")
def uploaded_file(filename):
    """VULNERABILITY 8: Path Traversal - Allows access to files outside uploads directory."""
    upload_dir = "uploads"
    # VULNERABILITY: No path sanitization - allows ../ traversal
    return send_file(os.path.join(upload_dir, filename))


@app.route("/debug")
def debug():
    """VULNERABILITY 9: Sensitive Information Exposure - Debug endpoint."""
    info = {
        "app": "SecureApp (Vulnerable)",
        "version": "1.0.0",
        "secret_key": app.secret_key,
        "api_key": API_KEY,
        "db_path": DB_PATH,
        "db_password": DB_PASSWORD,
        "python_version": os.sys.version,
        "environment": dict(os.environ),
        "headers": dict(request.headers),
    }
    return info


@app.route("/logout")
def logout():
    """Logout - clears session."""
    session.clear()
    return redirect(url_for("index"))


# ============================================================
# VULNERABILITY 6: Missing Security Headers
# ============================================================
@app.after_request
def add_security_headers(response):
    """VULNERABILITY: Missing security headers - deliberately omitted."""
    # Missing headers:
    # Content-Security-Policy
    # X-Content-Type-Options: nosniff
    # X-Frame-Options: DENY
    # Strict-Transport-Security
    # X-XSS-Protection
    return response


if __name__ == "__main__":
    # VULNERABILITY: Debug mode enabled in production
    app.run(host="0.0.0.0", port=5000, debug=True)