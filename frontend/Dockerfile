# Multi-stage React + Hardened TLS Nginx production frontend image (Stage 10D.5)
FROM node:22-alpine AS builder

WORKDIR /build

COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci

COPY frontend/ ./

# Build-time API base URL defaults to '/' for clean same-origin /api/v1 routing behind Nginx.
# Never pass backend secrets as build arguments.
ARG VITE_API_BASE_URL=/
ENV VITE_API_BASE_URL=${VITE_API_BASE_URL}

RUN npm run build

FROM nginxinc/nginx-unprivileged:1.29-alpine

USER 0
RUN apk update \
    && apk upgrade --no-cache \
    && rm -rf /var/cache/apk/*

COPY --chown=101:101 frontend/nginx-security-headers-https.conf /etc/nginx/security-headers-https.conf
COPY --chown=101:101 frontend/nginx-security-headers-http.conf /etc/nginx/security-headers-http.conf
COPY --chown=101:101 frontend/nginx-common-locations.conf /etc/nginx/nexus-common-locations.conf
COPY --chown=101:101 frontend/nginx-tls.conf.template /etc/nginx/templates/nginx-tls.conf.template
COPY --chown=101:101 frontend/nginx-http.conf.template /etc/nginx/templates/nginx-http.conf.template
COPY --chown=101:101 --chmod=0755 frontend/docker-entrypoint.sh /docker-entrypoint-nexus.sh
COPY --from=builder --chown=101:101 /build/dist /usr/share/nginx/html

USER 101:101
EXPOSE 8080 8443

HEALTHCHECK --interval=15s --timeout=5s --retries=3 --start-period=10s \
    CMD ["sh", "-c", "if [ \"${NEXUS_TLS_ENABLED:-true}\" = \"true\" ]; then curl -fsSk https://127.0.0.1:8443/nginx-health >/dev/null; else curl -fsS http://127.0.0.1:8080/nginx-health >/dev/null; fi"]

ENTRYPOINT ["/docker-entrypoint-nexus.sh"]
