# gai-postgres: PostgreSQL + pgvector with pinned pgBackRest for WAL archiving and PITR (WP-10 T8).
ARG BASE_IMAGE=pgvector/pgvector:0.8.7-pg16-bookworm
FROM ${BASE_IMAGE}

RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && apt-get install -y --no-install-recommends pgbackrest=2.60.1-1.pgdg12+1 \
 && rm -rf /var/lib/apt/lists/* \
 && install -d -m 750 -o postgres -g postgres /etc/pgbackrest /var/log/pgbackrest /var/spool/pgbackrest

COPY deploy/postgres/pgbackrest-archive-push.sh /usr/local/bin/pgbackrest-archive-push.sh
COPY deploy/postgres/docker-entrypoint-gai.sh /usr/local/bin/docker-entrypoint-gai.sh
RUN chmod 755 /usr/local/bin/pgbackrest-archive-push.sh /usr/local/bin/docker-entrypoint-gai.sh

ENTRYPOINT ["/usr/local/bin/docker-entrypoint-gai.sh"]
CMD ["postgres"]
