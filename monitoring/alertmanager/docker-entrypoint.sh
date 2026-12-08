#!/bin/sh
# Runtime entrypoint for Alertmanager (Stage 10E.1).
# Builds /tmp/alertmanager.runtime.yml with mounted secret file references (`url_file`,
# `credentials_file`, `smtp_auth_password_file`) without ever printing secrets or passing
# credentials on process command lines. Invalid/missing external credentials fall back safely
# to /etc/alertmanager/alertmanager.yml (local no-op receiver).

set -eu
umask 077

STATIC_CONFIG="/etc/alertmanager/alertmanager.yml"
RUNTIME_CONFIG="/tmp/alertmanager.runtime.yml"

GROUP_WAIT="${ALERTMANAGER_GROUP_WAIT:-15s}"
GROUP_INTERVAL="${ALERTMANAGER_GROUP_INTERVAL:-2m}"
REPEAT_INTERVAL="${ALERTMANAGER_REPEAT_INTERVAL:-4h}"
CRIT_GROUP_WAIT="${ALERTMANAGER_CRITICAL_GROUP_WAIT:-10s}"
CRIT_GROUP_INTERVAL="${ALERTMANAGER_CRITICAL_GROUP_INTERVAL:-1m}"
CRIT_REPEAT_INTERVAL="${ALERTMANAGER_CRITICAL_REPEAT_INTERVAL:-1h}"
WARN_GROUP_WAIT="${ALERTMANAGER_WARNING_GROUP_WAIT:-30s}"
WARN_GROUP_INTERVAL="${ALERTMANAGER_WARNING_GROUP_INTERVAL:-5m}"
WARN_REPEAT_INTERVAL="${ALERTMANAGER_WARNING_REPEAT_INTERVAL:-6h}"

validate_http_url_file() {
    f="$1"
    [ -r "$f" ] && [ -s "$f" ] || return 1
    first_line="$(head -n 1 "$f" | tr -d '\r\n')"
    printf '%s' "$first_line" | grep -Eq '^https?://[A-Za-z0-9._:-]+(/.*)?$'
}

resolve_url_file() {
    dest_file="$1"
    file_var_path="$2"
    raw_url="$3"
    default_secret="$4"

    if [ -n "$file_var_path" ]; then
        if validate_http_url_file "$file_var_path"; then
            printf '%s\n' "$file_var_path"
            return 0
        fi
        return 2
    fi

    if [ -n "$raw_url" ]; then
        printf '%s\n' "$raw_url" > "$dest_file"
        chmod 0600 "$dest_file"
        if validate_http_url_file "$dest_file"; then
            printf '%s\n' "$dest_file"
            return 0
        fi
        rm -f "$dest_file"
        return 2
    fi

    if [ -e "$default_secret" ]; then
        if validate_http_url_file "$default_secret"; then
            printf '%s\n' "$default_secret"
            return 0
        fi
        return 2
    fi

    return 1
}

EXTERNAL_CONFIGURED=0
EXTERNAL_INVALID=0

resolve_pair_with_fallback() {
    dest_file="$1"
    specific_file="$2"
    specific_url="$3"
    shared_file="$4"
    shared_url="$5"
    specific_secret="$6"
    shared_secret="$7"

    rc=0
    res="$(resolve_url_file "$dest_file" "$specific_file" "$specific_url" "$specific_secret")" || rc=$?
    if [ "$rc" -eq 0 ]; then
        printf '%s\n' "$res"
        return 0
    elif [ "$rc" -eq 2 ]; then
        return 2
    fi

    rc=0
    res="$(resolve_url_file "$dest_file" "$shared_file" "$shared_url" "$shared_secret")" || rc=$?
    if [ "$rc" -eq 0 ]; then
        printf '%s\n' "$res"
        return 0
    elif [ "$rc" -eq 2 ]; then
        return 2
    fi

    return 1
}

CRIT_HOOK_FILE=""
rc=0
CRIT_HOOK_FILE="$(resolve_pair_with_fallback "/tmp/.am_crit_url" "${ALERTMANAGER_CRITICAL_WEBHOOK_URL_FILE:-}" "${ALERTMANAGER_CRITICAL_WEBHOOK_URL:-}" "${ALERTMANAGER_WEBHOOK_URL_FILE:-}" "${ALERTMANAGER_WEBHOOK_URL:-}" "/run/secrets/alertmanager_critical_webhook_url" "/run/secrets/alertmanager_webhook_url")" || rc=$?
if [ "$rc" -eq 2 ]; then
    CRIT_HOOK_FILE=""
    EXTERNAL_INVALID=1
fi

WARN_HOOK_FILE=""
rc=0
WARN_HOOK_FILE="$(resolve_pair_with_fallback "/tmp/.am_warn_url" "${ALERTMANAGER_WARNING_WEBHOOK_URL_FILE:-}" "${ALERTMANAGER_WARNING_WEBHOOK_URL:-}" "${ALERTMANAGER_WEBHOOK_URL_FILE:-}" "${ALERTMANAGER_WEBHOOK_URL:-}" "/run/secrets/alertmanager_warning_webhook_url" "/run/secrets/alertmanager_webhook_url")" || rc=$?
if [ "$rc" -eq 2 ]; then
    WARN_HOOK_FILE=""
    EXTERNAL_INVALID=1
fi

BEARER_FILE=""
CANDIDATE_BEARER="${ALERTMANAGER_WEBHOOK_BEARER_TOKEN_FILE:-/run/secrets/alertmanager_webhook_bearer_token}"
if [ -n "${ALERTMANAGER_WEBHOOK_BEARER_TOKEN_FILE:-}" ] || [ -e "/run/secrets/alertmanager_webhook_bearer_token" ]; then
    if [ -r "$CANDIDATE_BEARER" ] && [ -s "$CANDIDATE_BEARER" ]; then
        BEARER_FILE="$CANDIDATE_BEARER"
    else
        EXTERNAL_INVALID=1
    fi
fi

SMTP_ENABLED=0
SMTP_PW_FILE=""
if [ -n "${ALERTMANAGER_SMTP_SMARTHOST:-}" ] || [ -n "${ALERTMANAGER_SMTP_TO:-}" ]; then
    if [ -z "${ALERTMANAGER_SMTP_SMARTHOST:-}" ] || [ -z "${ALERTMANAGER_SMTP_TO:-}" ] || [ -z "${ALERTMANAGER_SMTP_FROM:-}" ]; then
        EXTERNAL_INVALID=1
    else
        SMTP_ENABLED=1
        CANDIDATE_SMTP_PW="${ALERTMANAGER_SMTP_PASSWORD_FILE:-/run/secrets/alertmanager_smtp_password}"
        if [ -n "${ALERTMANAGER_SMTP_PASSWORD_FILE:-}" ] || [ -e "/run/secrets/alertmanager_smtp_password" ]; then
            if [ -r "$CANDIDATE_SMTP_PW" ] && [ -s "$CANDIDATE_SMTP_PW" ]; then
                SMTP_PW_FILE="$CANDIDATE_SMTP_PW"
            else
                EXTERNAL_INVALID=1
            fi
        fi
    fi
fi

if [ -n "$CRIT_HOOK_FILE" ] || [ -n "$WARN_HOOK_FILE" ] || [ "$SMTP_ENABLED" -eq 1 ]; then
    EXTERNAL_CONFIGURED=1
fi

write_webhook_block() {
    url_file_path="$1"
    cat << EOF >> "$RUNTIME_CONFIG"
    webhook_configs:
      - url_file: ${url_file_path}
        send_resolved: true
        max_alerts: 25
EOF
    if [ -n "$BEARER_FILE" ]; then
        cat << EOF >> "$RUNTIME_CONFIG"
        http_config:
          authorization:
            type: Bearer
            credentials_file: ${BEARER_FILE}
EOF
    fi
}

write_email_block() {
    target_to="$1"
    cat << EOF >> "$RUNTIME_CONFIG"
    email_configs:
      - to: ${target_to}
        send_resolved: true
EOF
}

FINAL_CONFIG="$STATIC_CONFIG"

if [ "$EXTERNAL_INVALID" -eq 1 ]; then
    echo "WARN: Invalid or unreadable external Alertmanager credentials/configuration detected; external alert delivery is DISABLED. Retaining safe local no-op receiver ('nexus-local-dev')." >&2
elif [ "$EXTERNAL_CONFIGURED" -eq 0 ]; then
    echo "INFO: External Alertmanager receivers are unconfigured; retaining safe local no-op receiver ('nexus-local-dev')." >&2
    cat > "$RUNTIME_CONFIG" << EOF
global:
  resolve_timeout: 5m

route:
  receiver: nexus-local-dev
  group_by: ["alertname", "severity", "component"]
  group_wait: ${GROUP_WAIT}
  group_interval: ${GROUP_INTERVAL}
  repeat_interval: ${REPEAT_INTERVAL}
  routes:
    - matchers:
        - severity="critical"
      receiver: nexus-critical
      group_wait: ${CRIT_GROUP_WAIT}
      group_interval: ${CRIT_GROUP_INTERVAL}
      repeat_interval: ${CRIT_REPEAT_INTERVAL}
      continue: false
    - matchers:
        - severity="warning"
      receiver: nexus-warning
      group_wait: ${WARN_GROUP_WAIT}
      group_interval: ${WARN_GROUP_INTERVAL}
      repeat_interval: ${WARN_REPEAT_INTERVAL}
      continue: false

inhibit_rules:
  - source_matchers:
      - alertname="NexusBackendDown"
    target_matchers:
      - component=~"backend|api"
      - alertname!="NexusBackendDown"
    equal: ["job"]
  - source_matchers:
      - alertname="NexusRedisDown"
    target_matchers:
      - alertname="NexusBackendNotReady"

receivers:
  - name: nexus-local-dev
  - name: nexus-critical
  - name: nexus-warning
EOF
    if amtool check-config "$RUNTIME_CONFIG" >/dev/null 2>&1; then
        FINAL_CONFIG="$RUNTIME_CONFIG"
    fi
else
    cat > "$RUNTIME_CONFIG" << EOF
global:
  resolve_timeout: 5m
EOF
    if [ "$SMTP_ENABLED" -eq 1 ]; then
        cat >> "$RUNTIME_CONFIG" << EOF
  smtp_from: ${ALERTMANAGER_SMTP_FROM}
  smtp_smarthost: ${ALERTMANAGER_SMTP_SMARTHOST}
  smtp_require_tls: ${ALERTMANAGER_SMTP_REQUIRE_TLS:-true}
EOF
        if [ -n "${ALERTMANAGER_SMTP_USERNAME:-}" ]; then
            printf '  smtp_auth_username: %s\n' "${ALERTMANAGER_SMTP_USERNAME}" >> "$RUNTIME_CONFIG"
        fi
        if [ -n "$SMTP_PW_FILE" ]; then
            printf '  smtp_auth_password_file: %s\n' "$SMTP_PW_FILE" >> "$RUNTIME_CONFIG"
        fi
    fi

    cat >> "$RUNTIME_CONFIG" << EOF

route:
  receiver: nexus-local-dev
  group_by: ["alertname", "severity", "component"]
  group_wait: ${GROUP_WAIT}
  group_interval: ${GROUP_INTERVAL}
  repeat_interval: ${REPEAT_INTERVAL}
  routes:
    - matchers:
        - severity="critical"
      receiver: nexus-critical
      group_wait: ${CRIT_GROUP_WAIT}
      group_interval: ${CRIT_GROUP_INTERVAL}
      repeat_interval: ${CRIT_REPEAT_INTERVAL}
      continue: false
    - matchers:
        - severity="warning"
      receiver: nexus-warning
      group_wait: ${WARN_GROUP_WAIT}
      group_interval: ${WARN_GROUP_INTERVAL}
      repeat_interval: ${WARN_REPEAT_INTERVAL}
      continue: false

inhibit_rules:
  - source_matchers:
      - alertname="NexusBackendDown"
    target_matchers:
      - component=~"backend|api"
      - alertname!="NexusBackendDown"
    equal: ["job"]
  - source_matchers:
      - alertname="NexusRedisDown"
    target_matchers:
      - alertname="NexusBackendNotReady"

receivers:
  - name: nexus-local-dev
  - name: nexus-critical
EOF
    if [ -n "$CRIT_HOOK_FILE" ]; then
        write_webhook_block "$CRIT_HOOK_FILE"
    fi
    if [ "$SMTP_ENABLED" -eq 1 ]; then
        write_email_block "${ALERTMANAGER_CRITICAL_EMAIL_TO:-${ALERTMANAGER_SMTP_TO}}"
    fi

    printf '  - name: nexus-warning\n' >> "$RUNTIME_CONFIG"
    if [ -n "$WARN_HOOK_FILE" ]; then
        write_webhook_block "$WARN_HOOK_FILE"
    fi
    if [ "$SMTP_ENABLED" -eq 1 ] && [ "${ALERTMANAGER_EMAIL_WARNINGS:-true}" = "true" ]; then
        write_email_block "${ALERTMANAGER_WARNING_EMAIL_TO:-${ALERTMANAGER_SMTP_TO}}"
    fi

    if amtool check-config "$RUNTIME_CONFIG" >/dev/null 2>&1; then
        chmod 0600 "$RUNTIME_CONFIG"
        FINAL_CONFIG="$RUNTIME_CONFIG"
        echo "INFO: Alertmanager configured with validated external receiver(s)." >&2
    else
        echo "WARN: Rendered Alertmanager external configuration failed amtool check-config; external delivery is DISABLED. Falling back safely to local no-op receiver." >&2
        rm -f "$RUNTIME_CONFIG"
        FINAL_CONFIG="$STATIC_CONFIG"
    fi
fi

exec /bin/alertmanager \
  --config.file="$FINAL_CONFIG" \
  --storage.path=/alertmanager \
  --cluster.listen-address= \
  "$@"
