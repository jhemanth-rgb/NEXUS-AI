#!/bin/sh
set -eu

TLS_ENABLED="${NEXUS_TLS_ENABLED:-true}"
CERT_FILE="${NEXUS_TLS_CERT_FILE:-/etc/nginx/certs/tls.crt}"
KEY_FILE="${NEXUS_TLS_KEY_FILE:-/etc/nginx/certs/tls.key}"
HTTPS_PORT="${NEXUS_HTTPS_PORT:-8443}"

case "$TLS_ENABLED" in
  true|TRUE|1|yes|YES)
    if [ ! -r "$CERT_FILE" ] || [ ! -r "$KEY_FILE" ]; then
      echo "ERROR: NEXUS_TLS_ENABLED=true requires readable certificate ('$CERT_FILE') and private key ('$KEY_FILE')." >&2
      echo "Hint: Run ./scripts/generate_local_tls_cert.sh for local testing, or mount production certificates read-only at /etc/nginx/certs." >&2
      exit 1
    fi

    if [ "$HTTPS_PORT" = "443" ]; then
      NEXUS_HTTPS_REDIRECT_SUFFIX=""
    else
      NEXUS_HTTPS_REDIRECT_SUFFIX=":${HTTPS_PORT}"
    fi
    export NEXUS_TLS_CERT_FILE="$CERT_FILE"
    export NEXUS_TLS_KEY_FILE="$KEY_FILE"
    export NEXUS_HTTPS_REDIRECT_SUFFIX

    cp /etc/nginx/security-headers-https.conf /tmp/nexus-security-headers.conf
    envsubst '${NEXUS_TLS_CERT_FILE} ${NEXUS_TLS_KEY_FILE} ${NEXUS_HTTPS_REDIRECT_SUFFIX}' \
      < /etc/nginx/templates/nginx-tls.conf.template \
      > /tmp/nginx-runtime.conf
    ;;
  false|FALSE|0|no|NO)
    echo "WARNING: NEXUS_TLS_ENABLED=false — serving unencrypted HTTP on port 8080 for local development ONLY (NOT production-secure)." >&2
    cp /etc/nginx/security-headers-http.conf /tmp/nexus-security-headers.conf
    cp /etc/nginx/templates/nginx-http.conf.template /tmp/nginx-runtime.conf
    ;;
  *)
    echo "ERROR: Invalid NEXUS_TLS_ENABLED='$TLS_ENABLED' (expected 'true' or 'false')." >&2
    exit 1
    ;;
esac

nginx -t -c /tmp/nginx-runtime.conf
exec nginx -c /tmp/nginx-runtime.conf -g "daemon off;"
