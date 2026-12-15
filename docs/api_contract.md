# Server API contract (Member A -> Member B)
Base URL: https://localhost:8443  (TLS, self-signed in the lab). Auth: `Authorization: Bearer <token>`.

| Method | Path | Body | Result |
|--------|------|------|--------|
| POST | /register | username, password (>=10 chars), enc_public_key (PEM, RSA), sig_public_key (PEM, Ed25519/RSA) | 201 / 409 / 400 |
| POST | /login | username, password | {token, expires_in} / 401 / 429 (lockout) |
| POST | /logout | - | ok |
| GET | /users/{u}/keys | - | enc_public_key, sig_public_key (client MUST show/verify fingerprint) |
| POST | /messages | recipient, counter (int, strictly increasing per sender->recipient), payload (base64 blob) | 201 / 409 (replay) |
| GET | /messages | - | [{id, sender, counter, payload, created_at}] (delivered once) |

## What Member B must put INSIDE `payload` (the server never parses it)
enc_key (RSA-OAEP wrapped AES key), nonce, ciphertext+GCM tag, **and a signature over (sender, recipient, counter, nonce, ciphertext)**.
The server's counter check is layer 1 only; the signed counter inside the payload is what a malicious server cannot forge.
