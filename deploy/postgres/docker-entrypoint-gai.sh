#!/usr/bin/env bash
# Wrapper entrypoint enabling PostgreSQL WAL archiving for RPO <= 15 minutes (WP-10 T8).
# Keeps the exact upstream PGDATA volume and major version (no initdb on existing volumes).
set -euo pipefail

if [[ "${1:-}" == "postgres" || "${1:-}" == -* ]]; then
  if [[ "${1:-}" == "postgres" ]]; then
    shift
  fi
  exec /usr/local/bin/docker-entrypoint.sh postgres \
    -c wal_level=replica \
    -c archive_mode=on \
    -c archive_timeout=900 \
    -c "archive_command=/usr/local/bin/pgbackrest-archive-push.sh %p" \
    "$@"
fi

exec /usr/local/bin/docker-entrypoint.sh "$@"
