"""SQLite storage. The server only ever stores hashes, public keys and opaque ciphertext."""
import os
import sqlite3
from contextlib import contextmanager

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,          -- Argon2id (salt embedded)
    enc_public_key TEXT NOT NULL,         -- PEM, for RSA-OAEP key wrapping
    sig_public_key TEXT NOT NULL,         -- PEM, for signature verification
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,          -- SHA-256 of the token, never the token itself
    username TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS failed_logins (
    username TEXT PRIMARY KEY,
    count INTEGER NOT NULL,
    first_ts INTEGER NOT NULL,
    locked_until INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sender TEXT NOT NULL,
    recipient TEXT NOT NULL,
    counter INTEGER NOT NULL,
    payload TEXT NOT NULL,                -- opaque ciphertext blob (base64), never parsed
    created_at INTEGER NOT NULL,
    delivered INTEGER NOT NULL DEFAULT 0,
    UNIQUE(sender, recipient, counter)
);
"""


def db_path() -> str:
    return os.environ.get("P2_DB", "chat.db")


@contextmanager
def get_db():
    conn = sqlite3.connect(db_path())
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db():
    with get_db() as db:
        db.executescript(SCHEMA)
