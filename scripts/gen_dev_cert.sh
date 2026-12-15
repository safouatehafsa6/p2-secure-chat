#!/usr/bin/env bash
# Self-signed TLS cert for LOCAL LAB use only. Never commit certs/ (see .gitignore).
set -e
mkdir -p certs
openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
  -keyout certs/key.pem -out certs/cert.pem \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
echo "Run: uvicorn src.server.app:app --ssl-keyfile certs/key.pem --ssl-certfile certs/cert.pem --port 8443"
