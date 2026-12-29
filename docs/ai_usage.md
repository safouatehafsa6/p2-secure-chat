# AI usage declaration
| Tool | Purpose | Date | Section/files concerned |
|------|---------|------|-------------------------|
| Claude (Anthropic) | Review of the server code; found and tested 3 weaknesses (parallel brute-force bypass, message loss in /messages, weak keys accepted) | 2026-12-16 | src/server/app.py |
| Claude (Anthropic) | Generated code, explained step by step to the team: key management | 2026-12-16 | src/client/keys.py |
| Claude (Anthropic) | Generated code: hybrid encryption, signatures and tampering tests | 2026-12-16 | src/common/crypto.py, tests/test_crypto.py |
| Claude (Anthropic) | Generated code: command-line client (counters, fingerprints) | 2026-12-16 | src/client/cli.py |
| Claude (Anthropic) | Generated code: attack demonstrations (eavesdropping, tampering, replay, key substitution) | 2026-12-16 | scripts/attack_e2ee.py |
| Claude (Anthropic) | Drafted documentation | 2026-12-16 / 2026-12-29 | docs/protocol_spec.md, docs/threat_model.md, docs/api_contract.md, README.md, docs/report.md |

All team members must be able to explain and defend every line. Check with the instructor that generated code is allowed.
