FROM postgres:16-alpine

# Patch base OS packages and remove unused PostgreSQL server privilege-drop helpers (container runs strictly as 10002:10002)
RUN apk update \
    && apk upgrade --no-cache \
    && apk add --no-cache age rclone python3 tzdata ca-certificates \
    && rm -f /usr/local/bin/gosu /usr/local/bin/su-exec \
    && rm -rf /var/cache/apk/* \
    && addgroup -S -g 10002 backup \
    && adduser -S -u 10002 -G backup backup \
    && mkdir -p /backups /app /etc/nexus-backup \
    && chown -R backup:backup /backups /app /etc/nexus-backup

COPY --chown=backup:backup backup/nexus_backup.py /app/nexus_backup.py

USER 10002:10002
WORKDIR /app

ENTRYPOINT ["python3", "-u", "/app/nexus_backup.py"]
CMD ["daemon"]
