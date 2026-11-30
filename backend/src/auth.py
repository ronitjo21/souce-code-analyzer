"""Single-owner local authentication backed by SQLite."""
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from werkzeug.security import generate_password_hash, check_password_hash
from . import config


@contextmanager
def database():
    path = Path(config.DATA_DIR) / "workspace.sqlite3"
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(path), timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("CREATE TABLE IF NOT EXISTS owner (id INTEGER PRIMARY KEY CHECK(id=1), name TEXT NOT NULL, email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, created_at REAL NOT NULL)")
    connection.execute("CREATE TABLE IF NOT EXISTS login_attempts (address TEXT PRIMARY KEY, attempts INTEGER NOT NULL, since REAL NOT NULL)")
    try:
        yield connection
        connection.commit()
    finally:
        connection.close()


def owner():
    with database() as db:
        row = db.execute("SELECT id, name, email FROM owner WHERE id=1").fetchone()
        return dict(row) if row else None


def create_owner(name, email, password):
    name, email = str(name).strip(), str(email).strip().lower()
    if not name or len(name) > 80:
        raise ValueError("Enter a name between 1 and 80 characters.")
    if "@" not in email or len(email) > 254:
        raise ValueError("Enter a valid email address.")
    if not isinstance(password, str) or not 10 <= len(password) <= 256:
        raise ValueError("Use a password between 10 and 256 characters.")
    hashed = generate_password_hash(password, method="pbkdf2:sha256:600000")
    try:
        with database() as db:
            db.execute("INSERT INTO owner VALUES (1, ?, ?, ?, ?)", (name, email, hashed, time.time()))
    except sqlite3.IntegrityError:
        raise ValueError("This workspace already has an owner. Sign in instead.")
    return owner()


def verify(email, password, address):
    now = time.time()
    with database() as db:
        attempt = db.execute("SELECT * FROM login_attempts WHERE address=?", (address,)).fetchone()
        if attempt and now - attempt["since"] < 300 and attempt["attempts"] >= 10:
            return None, True
        row = db.execute("SELECT * FROM owner WHERE id=1").fetchone()
        # Always perform a hash check when an owner exists, even for an unknown email.
        valid_password = bool(row) and check_password_hash(row["password_hash"], str(password))
        if row and valid_password and row["email"] == str(email).strip().lower():
            db.execute("DELETE FROM login_attempts WHERE address=?", (address,))
            return {"id": row["id"], "name": row["name"], "email": row["email"]}, False
        if not attempt or now - attempt["since"] >= 300:
            db.execute("INSERT OR REPLACE INTO login_attempts VALUES (?, 1, ?)", (address, now))
        else:
            db.execute("UPDATE login_attempts SET attempts=attempts+1 WHERE address=?", (address,))
        return None, False
