#!/usr/bin/env bash
# PostgreSQL archive_command wrapper (WP-10 T8 Condition C1).
# Exits 0 without archiving ONLY when an explicit disabled marker file is present.
# Missing both pgbackrest.conf and the disabled marker returns non-zero so Postgres
# retains unarchived WAL segments and retries until the config is rendered cleanly.
set -euo pipefail

RUN_DIR="${GAI_PGBR_RUN_DIR:-/run/gai-pgbackrest}"
CONF="${RUN_DIR}/pgbackrest.conf"
DISABLED="${RUN_DIR}/disabled"

if [[ -s "$CONF" ]]; then
  exec pgbackrest --config="$CONF" --stanza=gai archive-push "$1"
fi

if [[ -f "$DISABLED" ]]; then
  exit 0
fi

echo "pgbackrest-archive-push: neither $CONF nor $DISABLED is present; refusing to discard WAL" >&2
exit 1
