"""Untrusted relay server for the E2EE chat (Member A).

The server never sees plaintext or private keys: it authenticates users, stores
public keys, and relays opaque ciphertext blobs with minimal metadata.
"""
import base64
import hashlib
import re
import secrets
import sqlite3
import time
from contextlib import asynccontextmanager
from typing import Optional

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from .db import get_db, init_db

# ---- security parameters (document and justify these in the report) ----
MAX_FAILED = 5            # failed logins before lockout
FAIL_WINDOW = 15 * 60     # seconds in which failures are counted
LOCKOUT = 15 * 60         # lockout duration (seconds)
SESSION_TTL = 60 * 60     # session lifetime (seconds)
MAX_PAYLOAD = 64 * 1024   # max ciphertext blob size (chars)
USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,32}$")

ph = PasswordHasher()  # Argon2id with library defaults
DUMMY_HASH = ph.hash("dummy-password-for-constant-time")  # avoids user enumeration by timing


@asynccontextmanager
async def lifespan(app):
    init_db()
    yield


app = FastAPI(title="P2 Secure Chat Server", lifespan=lifespan)


# ---------------- models ----------------
class RegisterIn(BaseModel):
    username: str
    password: str = Field(min_length=10, max_length=128)
    enc_public_key: str = Field(max_length=4096)
    sig_public_key: str = Field(max_length=4096)


class LoginIn(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=128)


class MessageIn(BaseModel):
    recipient: str = Field(max_length=64)
    counter: int = Field(ge=1)
    payload: str = Field(max_length=MAX_PAYLOAD)


# ---------------- helpers ----------------
def _sha256(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def _load_pem(pem: str):
    try:
        return load_pem_public_key(pem.encode())
    except Exception:
        raise HTTPException(400, "Invalid public key (PEM expected)")


def current_user(authorization: Optional[str] = Header(default=None)) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Not authenticated")
    token_hash = _sha256(authorization[7:])
    now = int(time.time())
    with get_db() as db:
        row = db.execute(
            "SELECT username FROM sessions WHERE token_hash=? AND expires_at>?",
            (token_hash, now),
        ).fetchone()
    if not row:
        raise HTTPException(401, "Not authenticated")
    return row["username"]


# ---------------- routes ----------------
@app.post("/register", status_code=201)
def register(body: RegisterIn):
    if not USERNAME_RE.match(body.username):
        raise HTTPException(400, "Username must be 3-32 chars: letters, digits, underscore")
    enc = _load_pem(body.enc_public_key)
    if not isinstance(enc, RSAPublicKey) or enc.key_size < 2048:
        raise HTTPException(400, "Encryption key must be RSA, 2048 bits or more")
    if not isinstance(_load_pem(body.sig_public_key), Ed25519PublicKey):
        raise HTTPException(400, "Signature key must be Ed25519")
    pw_hash = ph.hash(body.password)
    try:
        with get_db() as db:
            db.execute(
                "INSERT INTO users VALUES (?,?,?,?,?)",
                (body.username, pw_hash, body.enc_public_key, body.sig_public_key, int(time.time())),
            )
    except sqlite3.IntegrityError:
        raise HTTPException(409, "Username already taken")
    return {"username": body.username}


@app.post("/login")
def login(body: LoginIn):
    now = int(time.time())
    with get_db() as db:
        db.execute("BEGIN IMMEDIATE")
        st = db.execute("SELECT * FROM failed_logins WHERE username=?", (body.username,)).fetchone()
        if st and st["locked_until"] > now:
            raise HTTPException(429, "Too many attempts, try again later")

        user = db.execute("SELECT * FROM users WHERE username=?", (body.username,)).fetchone()
        stored = user["password_hash"] if user else DUMMY_HASH
        try:
            ph.verify(stored, body.password)
            ok = user is not None
        except (VerifyMismatchError, InvalidHashError):
            ok = False

        if not ok:
            if st and now - st["first_ts"] <= FAIL_WINDOW:
                count, first = st["count"] + 1, st["first_ts"]
            else:
                count, first = 1, now
            locked = now + LOCKOUT if count >= MAX_FAILED else 0
            db.execute(
                "INSERT OR REPLACE INTO failed_logins VALUES (?,?,?,?)",
                (body.username, count, first, locked),
            )
            db.commit()
            raise HTTPException(401, "Invalid credentials")  # same message for unknown user / bad password

        db.execute("DELETE FROM failed_logins WHERE username=?", (body.username,))
        db.execute("DELETE FROM sessions WHERE expires_at<=?", (now,))
        token = secrets.token_urlsafe(32)  # 256 bits from the OS CSPRNG
        db.execute(
            "INSERT INTO sessions VALUES (?,?,?)", (_sha256(token), body.username, now + SESSION_TTL)
        )
    return {"token": token, "expires_in": SESSION_TTL}


@app.post("/logout")
def logout(authorization: str = Header(...), user: str = Depends(current_user)):
    with get_db() as db:
        db.execute("DELETE FROM sessions WHERE token_hash=?", (_sha256(authorization[7:]),))
    return {"ok": True}


@app.get("/users/{username}/keys")
def get_keys(username: str, user: str = Depends(current_user)):
    with get_db() as db:
        row = db.execute(
            "SELECT enc_public_key, sig_public_key FROM users WHERE username=?", (username,)
        ).fetchone()
    if not row:
        raise HTTPException(404, "Unknown user")
    return {"username": username, "enc_public_key": row["enc_public_key"], "sig_public_key": row["sig_public_key"]}


@app.post("/messages", status_code=201)
def send_message(body: MessageIn, user: str = Depends(current_user)):
    """Store an opaque ciphertext blob. The counter is replay protection layer 1 (server side);
    the client MUST also sign the counter inside the payload (layer 2, the one the server can't forge)."""
    try:
        base64.b64decode(body.payload, validate=True)  # format check only, no decryption
    except Exception:
        raise HTTPException(400, "payload must be base64")
    with get_db() as db:
        if not db.execute("SELECT 1 FROM users WHERE username=?", (body.recipient,)).fetchone():
            raise HTTPException(404, "Unknown recipient")
        last = db.execute(
            "SELECT MAX(counter) AS m FROM messages WHERE sender=? AND recipient=?",
            (user, body.recipient),
        ).fetchone()["m"]
        if last is not None and body.counter <= last:
            raise HTTPException(409, "Replay or out-of-order message rejected")
        try:
            cur = db.execute(
                "INSERT INTO messages (sender,recipient,counter,payload,created_at) VALUES (?,?,?,?,?)",
                (user, body.recipient, body.counter, body.payload, int(time.time())),
            )
        except sqlite3.IntegrityError:
            raise HTTPException(409, "Replay or out-of-order message rejected")
    return {"id": cur.lastrowid}


@app.get("/messages")
def fetch_messages(user: str = Depends(current_user)):
    with get_db() as db:
        db.execute("BEGIN IMMEDIATE")
        rows = db.execute(
            "SELECT id, sender, counter, payload, created_at FROM messages "
            "WHERE recipient=? AND delivered=0 ORDER BY id",
            (user,),
        ).fetchall()
        db.execute("UPDATE messages SET delivered=1 WHERE recipient=? AND delivered=0", (user,))
    return [dict(r) for r in rows]
