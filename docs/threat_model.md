# Threat model (DRAFT - to review together)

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

## 5. Out of scope / known limitations (be honest)
- Metadata protection (server sees sender, recipient, timing, size)
- Compromised endpoints / malware on client
- No forward secrecy in the base design (bonus: X25519)
- Denial of service
