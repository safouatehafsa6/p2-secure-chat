"""Shared helpers for the attack demo scripts (lab only, against our own local server)."""
import os
import secrets
import ssl
import sys

import httpx
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

BASE = os.environ.get("P2_URL", "https://localhost:8443")
CERT = os.environ.get("P2_CERT", "certs/cert.pem")
PW = "correct-horse-battery"

if not BASE.startswith("https://localhost") and not BASE.startswith("https://127.0.0.1"):
    sys.exit("Refusing to run: attacks are allowed ONLY against your own local lab server.")


def client() -> httpx.Client:
    ctx = ssl.create_default_context(cafile=CERT)  # we trust only our own lab certificate
    return httpx.Client(base_url=BASE, verify=ctx, timeout=15)


def new_keys():
    pub = ser.PublicFormat.SubjectPublicKeyInfo
    r = rsa.generate_private_key(65537, 2048).public_key().public_bytes(ser.Encoding.PEM, pub).decode()
    e = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(ser.Encoding.PEM, pub).decode()
    return r, e


def register(c, name, pw=PW):
    r, e = new_keys()
    return c.post("/register", json={"username": name, "password": pw, "enc_public_key": r, "sig_public_key": e})


def rand_name(prefix):
    return f"{prefix}_{secrets.token_hex(3)}"


class Log:
    """Print and save evidence to results/<file>."""
    def __init__(self, filename):
        os.makedirs("results", exist_ok=True)
        self.f = open(os.path.join("results", filename), "w", encoding="utf-8")

    def __call__(self, line=""):
        print(line)
        self.f.write(line + "\n")

    def close(self):
        self.f.close()
