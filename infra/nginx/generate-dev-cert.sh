#!/bin/sh
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CERT_DIR="${SCRIPT_DIR}/certs"
mkdir -p "${CERT_DIR}"

openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
    -keyout "${CERT_DIR}/wathiq.key" \
    -out "${CERT_DIR}/wathiq.crt" \
    -subj "/CN=localhost/O=WATHIQ Cybercrime Platform/C=JO" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"

chmod 600 "${CERT_DIR}/wathiq.key"
echo "✓ Generated TLS 1.3 demo certificate in ${CERT_DIR}"
