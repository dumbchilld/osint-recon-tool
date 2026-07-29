"""
Minimal user account store for the web app.

Deliberately simple for a college-project deployment: SQLite file,
stdlib-only password hashing (PBKDF2-HMAC-SHA256 with a random salt per
user) so there's no compiled dependency to fight with (see the Pillow
build issue we hit earlier) and no third-party auth service to configure.

Passwords are NEVER stored or logged in plaintext -- only the salt and
hash. There is no route or admin view anywhere in this app that can
show you a user's actual password; that's true even for the admin
panel, which only lists username/email/signup time.
"""

import hashlib
import os
import secrets
import sqlite3
import datetime

DB_PATH = os.path.join(os.path.dirname(__file__), "..", "users.db")


def _connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    conn = _connect()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT,
            salt TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()


def _hash_password(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 200_000).hex()


def create_user(username: str, email: str, password: str) -> tuple[bool, str]:
    username = username.strip().lower()
    if not username or not password:
        return False, "Username and password are required."
    if len(password) < 8:
        return False, "Password must be at least 8 characters."

    salt = secrets.token_hex(16)
    pw_hash = _hash_password(password, salt)
    created_at = datetime.datetime.utcnow().isoformat() + "Z"

    conn = _connect()
    try:
        conn.execute(
            "INSERT INTO users (username, email, salt, password_hash, created_at) VALUES (?, ?, ?, ?, ?)",
            (username, email.strip(), salt, pw_hash, created_at),
        )
        conn.commit()
        return True, "ok"
    except sqlite3.IntegrityError:
        return False, "That username is already taken."
    finally:
        conn.close()


def verify_user(username: str, password: str) -> bool:
    username = username.strip().lower()
    conn = _connect()
    row = conn.execute("SELECT salt, password_hash FROM users WHERE username = ?", (username,)).fetchone()
    conn.close()
    if not row:
        return False
    return secrets.compare_digest(_hash_password(password, row["salt"]), row["password_hash"])


def list_users() -> list[dict]:
    """Admin view only -- username/email/signup time. Never returns password data."""
    conn = _connect()
    rows = conn.execute("SELECT username, email, created_at FROM users ORDER BY created_at DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]
