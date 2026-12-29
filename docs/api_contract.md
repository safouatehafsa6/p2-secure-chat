# Server API contract
Base URL: https://localhost:8443 (TLS, self-signed in the lab). Auth: `Authorization: Bearer <token>`.

| Method | Path | Body | Result |
|--------|------|------|--------|
| POST | /register | username, password (>=10 chars), enc_public_key (PEM, RSA >= 2048 bits), sig_public_key (PEM, Ed25519) | 201 / 409 / 400 |
| POST | /login | username, password | {token, expires_in} / 401 / 429 (lockout) |
| POST | /logout | - | ok |
| GET | /users/{u}/keys | - | enc_public_key, sig_public_key (client shows and verifies the fingerprint) |
| POST | /messages | recipient, counter (int, strictly increasing per sender->recipient), payload (base64) | 201 / 409 (replay) |
| GET | /messages | - | [{id, sender, counter, payload, created_at}] (delivered once) |

## Inside `payload` (the server never parses it)
base64(JSON) with `enc_key` (RSA-OAEP wrapped AES key), `nonce`, `ciphertext` (AES-GCM, tag included) and `signature`
(Ed25519) over (sender, recipient, counter, enc_key, nonce, ciphertext), each field preceded by its 4-byte length.
The server's counter check is layer 1; the signed counter checked by the receiver is the layer a malicious server cannot forge.
