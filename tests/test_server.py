import base64
import sqlite3
import time

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.hazmat.primitives import serialization as ser
from fastapi.testclient import TestClient

PUB = ser.PublicFormat.SubjectPublicKeyInfo
PEM = ser.Encoding.PEM


@pytest.fixture(scope="module")
def keys():
    r = rsa.generate_private_key(65537, 2048).public_key().public_bytes(PEM, PUB).decode()
    e = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(PEM, PUB).decode()
    return r, e


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("P2_DB", str(tmp_path / "t.db"))
    from src.server.app import app
    with TestClient(app) as c:
        yield c


def reg(c, keys, name, pw="correct-horse-battery"):
    return c.post("/register", json={"username": name, "password": pw,
                                     "enc_public_key": keys[0], "sig_public_key": keys[1]})


def login(c, name, pw="correct-horse-battery"):
    return c.post("/login", json={"username": name, "password": pw})


def auth(c, name):
    return {"Authorization": "Bearer " + login(c, name).json()["token"]}


def blob(s=b"ciphertext"):
    return base64.b64encode(s).decode()


def test_register_and_duplicate(client, keys):
    assert reg(client, keys, "alice").status_code == 201
    assert reg(client, keys, "alice").status_code == 409


def test_weak_password_and_bad_key_rejected(client, keys):
    assert reg(client, keys, "bob", pw="short").status_code == 422
    r = client.post("/register", json={"username": "bob", "password": "long-enough-pw",
                                       "enc_public_key": "junk", "sig_public_key": keys[1]})
    assert r.status_code == 400


def test_password_is_argon2id_and_token_is_hashed(client, keys, tmp_path):
    reg(client, keys, "alice")
    tok = login(client, "alice").json()["token"]
    db = sqlite3.connect(str(tmp_path / "t.db"))
    pw = db.execute("select password_hash from users").fetchone()[0]
    assert pw.startswith("$argon2id$")
    assert tok not in [r[0] for r in db.execute("select token_hash from sessions")]


def test_wrong_password_same_error_as_unknown_user(client, keys):
    reg(client, keys, "alice")
    a = login(client, "alice", "wrong-password-1")
    b = login(client, "ghost", "wrong-password-1")
    assert a.status_code == b.status_code == 401
    assert a.json() == b.json()


def test_bruteforce_lockout(client, keys):
    reg(client, keys, "alice")
    for _ in range(5):
        assert login(client, "alice", "bad-password-xx").status_code == 401
    assert login(client, "alice", "bad-password-xx").status_code == 429
    assert login(client, "alice").status_code == 429  # even the correct password is refused


def test_requires_auth(client, keys):
    assert client.get("/messages").status_code == 401
    assert client.post("/messages", json={"recipient": "x", "counter": 1, "payload": blob()}).status_code == 401


def test_relay_and_replay_rejection(client, keys):
    reg(client, keys, "alice"); reg(client, keys, "bob")
    ha, hb = auth(client, "alice"), auth(client, "bob")
    m = {"recipient": "bob", "counter": 1, "payload": blob()}
    assert client.post("/messages", json=m, headers=ha).status_code == 201
    assert client.post("/messages", json=m, headers=ha).status_code == 409      # replay
    m["counter"] = 0 + 1
    assert client.post("/messages", json={**m, "counter": 5}, headers=ha).status_code == 201
    assert client.post("/messages", json={**m, "counter": 3}, headers=ha).status_code == 409  # reorder
    got = client.get("/messages", headers=hb).json()
    assert [x["counter"] for x in got] == [1, 5] and got[0]["sender"] == "alice"
    assert client.get("/messages", headers=hb).json() == []  # delivered once


def test_server_stores_only_opaque_blob(client, keys, tmp_path):
    reg(client, keys, "alice"); reg(client, keys, "bob")
    h = auth(client, "alice")
    client.post("/messages", json={"recipient": "bob", "counter": 1, "payload": blob(b"\x00\x01opaque")}, headers=h)
    db = sqlite3.connect(str(tmp_path / "t.db"))
    cols = [c[1] for c in db.execute("pragma table_info(messages)")]
    assert "plaintext" not in cols and "content" not in cols


def test_logout_invalidates_token(client, keys):
    reg(client, keys, "alice")
    h = auth(client, "alice")
    assert client.post("/logout", headers=h).status_code == 200
    assert client.get("/messages", headers=h).status_code == 401
