#!/bin/sh
set -eu

echo "[vault-init] Waiting for HashiCorp Vault at ${VAULT_ADDR}..."
for i in $(seq 1 30); do
    if vault status >/dev/null 2>&1; then
        break
    fi
    sleep 1
done

# Only generate and store the master key if it does not already exist in Vault KV v2.
if vault kv get -field=master_key_base64 secret/wathiq/kms >/dev/null 2>&1; then
    echo "[vault-init] Existing 256-bit master key found at secret/wathiq/kms."
    exit 0
fi

if [ -n "${WATHIQ_MASTER_KEY_B64:-}" ]; then
    MASTER_KEY="${WATHIQ_MASTER_KEY_B64}"
else
    MASTER_KEY="$(head -c 32 /dev/urandom | base64 | tr -d '\n')"
fi

# NEW-M-07: Pipe the master key over stdin so it never appears in /proc/<pid>/cmdline.
printf '{"master_key_base64":"%s"}' "${MASTER_KEY}" | vault kv put secret/wathiq/kms - >/dev/null
unset MASTER_KEY
echo "[vault-init] Seeded 256-bit AES master key into HashiCorp Vault (secret/wathiq/kms)."
