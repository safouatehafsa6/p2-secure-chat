# Design and Evaluation of a Secure End-to-End Encrypted Messaging Application

Hafsa Masrour, safouatehafsa6 - Cybersecurity course, project P2 - December 2026

## Abstract
We design, implement and test a secure chat application in which the server is untrusted. Messages are encrypted
end to end with a hybrid scheme (AES-256-GCM, RSA-OAEP), signed with Ed25519, protected against replay by signed
counters, and public keys are verified through fingerprints. We test four attacks (eavesdropping, tampering, replay,
key substitution) and brute force against the login, and we state what the design does not protect: metadata,
compromised endpoints, and forward secrecy.

## 1. Introduction and problem statement
Messaging services must protect confidentiality and integrity even if the network and the server are hostile.
Our goal is a minimal application, built only on vetted libraries, whose design is justified by an explicit threat
model and checked by concrete attacks. Interface quality is out of scope.

## 2. Related work
- Signal / Double Ratchet: provides forward secrecy and post-compromise security through ephemeral key agreement.
  Our design is simpler and has neither.
- TLS 1.3 protects the channel between client and server only; the server still sees plaintext without E2EE.
  We use both, as they are complementary.
- PGP: users manage long-term keys and verify fingerprints, as in our design, but without sessions or counters.

## 3. Threat model
See `docs/threat_model.md`: assets, adversaries (passive eavesdropper, active man-in-the-middle, curious or malicious
server, stolen device, online password guesser), assumptions and out-of-scope threats.

## 4. Design and protocol
See `docs/protocol_spec.md`. Key choices:
- Two key pairs per user (RSA-3072 to wrap keys, Ed25519 to sign): separate usages limit the impact of a flaw.
- A fresh AES-256 key and a random 12-byte nonce per message: no nonce reuse.
- The signature covers sender, recipient, counter, wrapped key, nonce and ciphertext, each length-prefixed, so a
  server cannot move a message to another conversation or change its counter without detection.
- Passwords: Argon2id with salt; session tokens: 256 random bits, stored hashed; lockout after 5 failures in 15 minutes.

## 5. Implementation
Python 3, FastAPI and SQLite on the server; `cryptography` and `argon2-cffi` for primitives; a command-line client.
No cryptographic primitive is implemented by the team. Private keys are written encrypted (PKCS8, passphrase) and
never sent. The client stores sent and received counters and trusted fingerprints in `keys/<user>/state.json`.

## 6. Experimental results
### 6.1 Automated tests
19 tests pass: registration, Argon2id storage, hashed tokens, identical errors for unknown user and bad password,
lockout, authentication, relay and replay at the server, opaque storage, and end-to-end encryption and tampering.
### 6.2 Brute force
`results/attack_bruteforce.txt`: 5 failures then HTTP 429, even with the correct password.
### 6.3 Eavesdropping, tampering, replay, key substitution
`results/attack_e2ee.txt`: the stored payload does not contain the plaintext; a modified ciphertext is rejected
(invalid signature); a re-delivered message is rejected (old counter); a substituted key triggers an alert and nothing is sent.
### 6.4 Server weaknesses found during review
Three issues were found and reproduced: lockout bypassed by parallel requests (40 wrong passwords tested, none blocked),
a message possibly marked delivered without being sent, and weak RSA keys accepted. All three issues were fixed (BEGIN IMMEDIATE transactions in /login and /messages; RSA >= 2048 bits and Ed25519 enforced at registration) and the 19 tests still pass.
### 6.5 Traffic capture
We captured the loopback traffic on port 8443 while a message was sent from tom to lea (`results/capture_tls.pcapng`, `results/wireshark_tls.png`). The capture shows a TLS 1.3 handshake followed only by encrypted "Application Data" records. A search for the plaintext "message secret" in the capture file returns no match (`results/wireshark_recherche.png`); a control search for a string known to be in the file ("Loopback") does match, so the search method works. An eavesdropper on the network therefore sees no readable content. Because TLS also encrypts this channel, the capture shows transport protection, not end-to-end encryption alone; the end-to-end property is shown by the server-side test in `results/attack_e2ee.txt`, where the stored payload does not contain the plaintext.

## 7. Discussion and limitations
- No forward secrecy: a stolen RSA private key decrypts all captured past messages. Bonus: X25519 ephemeral keys or a ratchet.
- Metadata (sender, recipient, time, size) is visible to the server.
- Compromised endpoints are out of scope.
- Fingerprint checking is manual: key substitution at first contact goes unnoticed if users do not compare.
- The username lockout enables denial of service against a victim.
- Local state is unprotected against disk access; a rejected message cannot be received again.
- Tests are demonstrations, not a formal proof.

## 8. Conclusion
The application meets the seven required features and resists the tested attacks. The main gaps are forward secrecy
and metadata protection, which we state openly.

## References
RFC 8017; RFC 8032; NIST SP 800-38D; RFC 9106; RFC 8446; Marlinspike and Perrin, *The Double Ratchet Algorithm*, 2016;
documentation of `cryptography`, `argon2-cffi`, FastAPI.

## Appendix: AI usage declaration
See `docs/ai_usage.md`.
