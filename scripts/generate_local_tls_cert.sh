#!/bin/sh
# Generate an ephemeral self-signed ECDSA P-256 TLS certificate for local/staging Docker testing ONLY.
# Never commit generated keys/certificates or use self-signed certs for public production endpoints.
set -eu

OUT_DIR="${1:-certs}"
DAYS="${TLS_CERT_DAYS:-30}"

mkdir -p "$OUT_DIR"
TMP_CFG="$(mktemp)"
trap 'rm -f "$TMP_CFG"' EXIT

cat > "$TMP_CFG" <<'EOF'
[req]
default_bits       = 256
prompt             = no
default_md         = sha256
distinguished_name = dn
x509_extensions    = v3_req

[dn]
CN = localhost
O  = NEXUS-AI Local TLS

[v3_req]
subjectAltName   = @alt_names
keyUsage         = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth

[alt_names]
DNS.1 = localhost
IP.1  = 127.0.0.1
IP.2  = ::1
EOF

openssl ecparam -name prime256v1 -genkey -noout -out "$OUT_DIR/tls.key"
openssl req -new -x509 -nodes -sha256 -days "$DAYS" \
  -key "$OUT_DIR/tls.key" \
  -out "$OUT_DIR/tls.crt" \
  -config "$TMP_CFG" \
  -extensions v3_req

# Readable by non-root Nginx container UID 101 across Docker Desktop & Linux hosts.
# For Linux production hosts, prefer `chown root:101 tls.key && chmod 0640 tls.key`.
chmod 0644 "$OUT_DIR/tls.crt"
chmod 0644 "$OUT_DIR/tls.key"

echo "Generated local TLS certificate ($OUT_DIR/tls.crt) and key ($OUT_DIR/tls.key) valid for ${DAYS} days."
