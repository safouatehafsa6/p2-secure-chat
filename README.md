# P2 - Secure Messaging Application (E2EE)

Course project (cybersecurity). Team: <Member A>, <Member B>.

## Goal
Minimal end-to-end encrypted chat. The server is untrusted: it only stores and relays ciphertext + metadata.
Focus: security design, protocol, attack tests, honest analysis (not UI).

## Stack
Python 3, FastAPI (server), CLI client, `cryptography`, `argon2-cffi`, TLS.

## Install
```
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Run
TODO: server command, client commands.

## Reproduce results
TODO: how to run tests/ and attack scripts, where evidence goes (results/).

## Repository layout
- docs/     threat model, protocol spec, report, slides
- src/      server/, client/, common/ (crypto helpers)
- tests/    automated tests + attack tests
- results/  logs, screenshots, Wireshark captures (no secrets)

## AI usage declaration
See docs/ai_usage.md.
## References
TODO (cite every reused code, library, text).
