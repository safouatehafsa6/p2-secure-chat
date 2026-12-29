# Threat model

## 1. Assets
- Message content (confidentiality, integrity)
- Users' private keys
- Users' passwords / credentials
- Identity of the sender (authenticity)
- Metadata (who talks to whom, when, size) - partially exposed

## 2. Adversaries
| Adversary | Capabilities | Goal |
|-----------|--------------|------|
| Passive eavesdropper | Reads network traffic | Read messages |
| Active MITM | Modifies/replays/injects packets | Tamper, impersonate |
| Curious / malicious server | Sees all stored data, can swap public keys | Read messages, MITM users |
| Stolen device | Access to disk | Extract private key |
| Online attacker | Many login attempts | Guess passwords |

## 3. Assumptions
- Client devices are not compromised while in use.
- Users compare key fingerprints out-of-band at least once.
- Vetted crypto libraries are correct; OS randomness is secure.

## 4. Security goals -> mechanism
| Goal | Mechanism |
|------|-----------|
| Confidentiality | AES-256-GCM per message + RSA-OAEP key wrap |
| Integrity | GCM tag + signature |
| Authenticity | RSA-PSS or Ed25519 signature |
| Replay protection | Per-conversation counter + nonce, reject duplicates |
| Key substitution detection | Fingerprint verification |
| Password safety | Argon2id + rate limiting |
| Transport protection | TLS (complementary to E2EE) |
| Key theft at rest | Private keys encrypted with a passphrase (PKCS8) |

## 5. Out of scope / known limitations (be honest)
- Metadata protection (server sees sender, recipient, timing, size)
- Compromised endpoints / malware on client
- No forward secrecy in the base design (bonus: X25519)
- Denial of service. The per-username lockout can be abused to lock a victim out of their account.
- Local state (`keys/<user>/state.json`: counters and trusted fingerprints) is not protected against an attacker with disk access.
- The first fingerprint comparison depends on users really comparing out-of-band.
- A message rejected by the receiver is not delivered again (the server marks it delivered).
- Passwords weaker than the 10-character minimum are refused, but the passphrase protecting private keys has no strength check.
- The lab TLS certificate is self-signed and trusted explicitly by the client.

## 6. Attack tests (evidence in results/)
| Attack | Test | Result |
|--------|------|--------|
| Online brute force | scripts/attack_bruteforce.py | lockout after 5 failures |
| Eavesdropping / curious server | scripts/attack_e2ee.py [1], Wireshark capture | only ciphertext visible |
| Message tampering | tests/test_crypto.py, attack_e2ee.py [2] | rejected (invalid signature) |
| Replay / reordering | attack_replay.py, attack_e2ee.py [3] | rejected by server and by client |
| Key substitution by the server | attack_e2ee.py [4] | alert, message not sent |
