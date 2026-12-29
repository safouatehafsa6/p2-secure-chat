# Protocol specification

All client-server traffic uses TLS. The server is untrusted: it never receives plaintext or private keys.

## 1. Registration and login

1. The client generates two key pairs: RSA-3072 (encryption) and Ed25519 (signature).
2. Private keys are stored locally, encrypted with a passphrase (PKCS8).
3. `POST /register` sends username, password and both public keys. The server stores an Argon2id hash of the password.
4. `POST /login` returns a random session token valid for one hour. The server stores only its SHA-256 hash.
5. After 5 failed logins within 15 minutes, the account is locked for 15 minutes.

## 2. Key verification

`GET /users/{name}/keys` returns a contact's public keys.
The client computes a fingerprint: SHA-256 over the two PEM keys (encryption, then signature).

- First contact: the user compares the fingerprint out-of-band and confirms it. The client stores it.
- Later: if the fingerprint differs from the stored one, the client raises an alert and stops.

## 3. Message format

Request: `POST /messages` with `recipient`, `counter`, `payload`.

`payload` = base64(JSON) with four base64 fields:

| Field | Content |
|-------|---------|
| `enc_key` | AES key encrypted with the recipient's RSA key (OAEP, SHA-256) |
| `nonce` | 12 random bytes |
| `ciphertext` | AES-256-GCM output, authentication tag included |
| `signature` | Ed25519 signature of the sender |

A new AES-256 key and nonce are generated for every message.

Signed data: `sender`, `recipient`, `counter`, `enc_key`, `nonce`, `ciphertext`, in this order,
each preceded by its length (4 bytes, big-endian). The counter is encoded as decimal text.

## 4. Verification on reception

For each message returned by `GET /messages`:

1. Check the sender's fingerprint.
2. Reject if `counter` is not greater than the last accepted counter from this sender.
3. Verify the signature.
4. Decrypt the AES key, then the ciphertext (the GCM tag is checked).
5. Save the new counter, then display the message.

Any failure rejects the message.

## 5. Sequence diagram

```mermaid
sequenceDiagram
    participant A as Alice (client)
    participant S as Server (untrusted)
    participant B as Bob (client)
    A->>S: register (password, public keys)
    B->>S: register (password, public keys)
    A->>S: login
    S-->>A: session token
    A->>S: get Bob's public keys
    S-->>A: public keys
    Note over A,B: fingerprints compared out-of-band
    Note over A: encrypt, then sign
    A->>S: recipient, counter, payload
    Note over S: stores ciphertext and metadata only
    B->>S: login, get messages
    S-->>B: sender, counter, payload
    B->>S: get Alice's public keys
    S-->>B: public keys
    Note over B: check fingerprint, counter, signature, then decrypt
```

## 6. Limitations

- No forward secrecy: a stolen RSA private key decrypts captured past messages.
- The server sees metadata: sender, recipient, time and size.
- A key substitution before the first fingerprint comparison is detected only if users really compare.
- A rejected message is not sent again, because the server marks it as delivered.
- The local `state.json` (counters, fingerprints) is not protected against someone with access to the disk.
