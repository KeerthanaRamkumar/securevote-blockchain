"""
database.py
SQLite persistence layer for the voting system.

Tables:
  users        - voter accounts (login credentials + registration status)
  admins       - admin accounts
  parties      - contesting parties/candidates
  credentials  - WebAuthn biometric public keys, one per user, used to
                 verify the device's real fingerprint/Face ID sensor at vote time
  election     - single-row table holding election state (published or not)
"""

import sqlite3
import os
from werkzeug.security import generate_password_hash, check_password_hash

DB_PATH = os.path.join(os.path.dirname(__file__), "voting.db")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    c = conn.cursor()

    c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            voter_id TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            has_voted INTEGER DEFAULT 0,
            webauthn_user_handle TEXT UNIQUE
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS admins (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS parties (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL,
            symbol TEXT
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS credentials (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            credential_id BLOB NOT NULL,
            public_key BLOB NOT NULL,
            sign_count INTEGER DEFAULT 0,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS election (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            published INTEGER DEFAULT 0,
            winner TEXT
        )
    """)
    c.execute("INSERT OR IGNORE INTO election (id, published, winner) VALUES (1, 0, NULL)")

    # seed a default admin if none exists
    c.execute("SELECT COUNT(*) as cnt FROM admins")
    if c.fetchone()["cnt"] == 0:
        c.execute(
            "INSERT INTO admins (username, password_hash) VALUES (?, ?)",
            ("admin", generate_password_hash("admin123")),
        )

    # seed sample parties if none exist
    c.execute("SELECT COUNT(*) as cnt FROM parties")
    if c.fetchone()["cnt"] == 0:
        sample_parties = [
            ("National Progress Party", "🌾"),
            ("United Development Front", "☀️"),
            ("People's Justice Alliance", "🕊️"),
        ]
        c.executemany("INSERT INTO parties (name, symbol) VALUES (?, ?)", sample_parties)

    conn.commit()
    conn.close()


# ---------------- user helpers ----------------

def create_user(username, voter_id, name, email, password, webauthn_user_handle):
    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO users (username, voter_id, name, email, password_hash, webauthn_user_handle) VALUES (?, ?, ?, ?, ?, ?)",
            (username, voter_id, name, email, generate_password_hash(password), webauthn_user_handle),
        )
        conn.commit()
        return True, None
    except sqlite3.IntegrityError as e:
        return False, str(e)
    finally:
        conn.close()


def get_user_by_username(username):
    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    conn.close()
    return row


def get_user_by_login(identifier):
    """identifier can be voter_id or email"""
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM users WHERE voter_id = ? OR email = ?", (identifier, identifier)
    ).fetchone()
    conn.close()
    return row


def get_user_by_id(user_id):
    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    conn.close()
    return row


def verify_password(user_row, password):
    return check_password_hash(user_row["password_hash"], password)


def mark_voted(user_id):
    conn = get_db()
    conn.execute("UPDATE users SET has_voted = 1 WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()


# ---------------- admin helpers ----------------

def get_admin_by_username(username):
    conn = get_db()
    row = conn.execute("SELECT * FROM admins WHERE username = ?", (username,)).fetchone()
    conn.close()
    return row


# ---------------- party helpers ----------------

def get_all_parties():
    conn = get_db()
    rows = conn.execute("SELECT * FROM parties ORDER BY id").fetchall()
    conn.close()
    return rows


def add_party(name, symbol):
    conn = get_db()
    try:
        conn.execute("INSERT INTO parties (name, symbol) VALUES (?, ?)", (name, symbol))
        conn.commit()
        return True
    except sqlite3.IntegrityError:
        return False
    finally:
        conn.close()


# ---------------- credential (WebAuthn) helpers ----------------

def add_credential(user_id, credential_id, public_key, sign_count):
    conn = get_db()
    conn.execute(
        "INSERT INTO credentials (user_id, credential_id, public_key, sign_count) VALUES (?, ?, ?, ?)",
        (user_id, credential_id, public_key, sign_count),
    )
    conn.commit()
    conn.close()


def get_credentials_for_user(user_id):
    conn = get_db()
    rows = conn.execute("SELECT * FROM credentials WHERE user_id = ?", (user_id,)).fetchall()
    conn.close()
    return rows


def get_credential_by_id(credential_id):
    conn = get_db()
    row = conn.execute("SELECT * FROM credentials WHERE credential_id = ?", (credential_id,)).fetchone()
    conn.close()
    return row


def update_sign_count(credential_id, new_count):
    conn = get_db()
    conn.execute("UPDATE credentials SET sign_count = ? WHERE credential_id = ?", (new_count, credential_id))
    conn.commit()
    conn.close()


# ---------------- election state ----------------

def publish_results(winner):
    conn = get_db()
    conn.execute("UPDATE election SET published = 1, winner = ? WHERE id = 1", (winner,))
    conn.commit()
    conn.close()


def get_election_state():
    conn = get_db()
    row = conn.execute("SELECT * FROM election WHERE id = 1").fetchone()
    conn.close()
    return row
