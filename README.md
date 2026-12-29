# P2 - Secure Messaging Application (E2EE)

Course project (cybersecurity). Team: Hafsa Masrour, safouatehafsa6.

End-to-end encrypted chat. The server is untrusted: it authenticates users, stores public keys and relays
ciphertext with minimal metadata. It never sees plaintext or private keys.

## Features
- Registration and login: Argon2id password hash, lockout after 5 failures, random session tokens (stored hashed).
- Keys generated on the client (RSA-3072 for encryption, Ed25519 for signatures); private keys stored encrypted on disk.
- Hybrid encryption: fresh AES-256-GCM key per message, wrapped with RSA-OAEP (SHA-256).
- Ed25519 signature over sender, recipient, counter, wrapped key, nonce and ciphertext.
- Replay and reordering protection: signed counters, checked by the server and by the receiving client.
- Key fingerprints (SHA-256), confirmed at first contact; an alert is raised if a contact's key changes.
- TLS between client and server.

## Install
Windows (PowerShell):
```
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```
Linux / macOS: `source .venv/bin/activate` instead of the second line.

## Run
Terminal 1 (server):
```
python scripts/gen_dev_cert.py
uvicorn src.server.app:app --ssl-keyfile certs/key.pem --ssl-certfile certs/cert.pem --port 8443
```
Terminal 2 (clients; the lab certificate is `certs/cert.pem`):
```
python -m src.client.cli register alice
python -m src.client.cli register bob
python -m src.client.cli send alice bob "hello"
python -m src.client.cli read bob
python -m src.client.cli me alice        # shows your fingerprint
```
Each command asks for the account password and/or the key passphrase. At first contact the client shows the
contact's fingerprint: compare it out-of-band (phone, in person) before answering `o`.

## Reproduce the results
```
pytest -q                                 # unit and server tests (19)
python scripts/attack_bruteforce.py       # -> results/attack_bruteforce.txt
python scripts/attack_replay.py           # -> results/attack_replay.txt
python scripts/attack_e2ee.py             # -> results/attack_e2ee.txt (eavesdropping, tampering, replay, key substitution)
```
The attack scripts need the server running and only target `https://localhost`. They play a malicious server by
editing the local lab database. Wireshark capture: see `docs/report.md` (section 6.5).

## Repository layout
- `docs/`    threat model, protocol specification, API contract, report, AI declaration
- `src/`     `server/` (FastAPI + SQLite), `client/` (keys, CLI), `common/` (crypto)
- `tests/`   automated tests
- `scripts/` TLS certificate generation and attack demonstrations
- `results/` evidence logs (no secrets)

## AI usage declaration
See `docs/ai_usage.md`.

## References
- RFC 8017, PKCS #1 v2.2 (RSA-OAEP).
- RFC 8032, Edwards-Curve Digital Signature Algorithm (Ed25519).
- NIST SP 800-38D, Galois/Counter Mode (AES-GCM).
- RFC 9106, Argon2 memory-hard function.
- RFC 8446, TLS 1.3.
- Python `cryptography` library, `argon2-cffi`, FastAPI, httpx (documentation).
- Marlinspike, Perrin, *The Double Ratchet Algorithm*, Signal, 2016.
