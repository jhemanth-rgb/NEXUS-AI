FROM postgres:16-alpine

RUN apk add --no-cache age rclone python3 tzdata ca-certificates \
    && addgroup -S -g 10002 backup \
    && adduser -S -u 10002 -G backup backup \
    && mkdir -p /backups /app /etc/nexus-backup \
    && chown -R backup:backup /backups /app /etc/nexus-backup

COPY --chown=backup:backup backup/nexus_backup.py /app/nexus_backup.py

USER 10002:10002
WORKDIR /app

ENTRYPOINT ["python3", "-u", "/app/nexus_backup.py"]
CMD ["daemon"]
