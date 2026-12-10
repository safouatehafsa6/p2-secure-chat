# Work split
**Member A (server & network security):** API/server, DB (ciphertext+metadata only), registration/auth, brute-force protection, sessions, TLS, Wireshark, server-side replay check, attacks: key substitution, brute force.
**Member B (client & crypto):** CLI client, key generation + encrypted private key storage, hybrid encryption (AES-GCM + RSA-OAEP), signatures, client counters/nonces, fingerprints, attacks: message tampering, eavesdropping.
**Together:** threat model, protocol spec, integration tests, report, defense.
