"""Alembic environment for the GAI database.

The connection URL is read from GAI_DATABASE_URL, e.g.
postgresql+psycopg://gai:<password>@postgres:5432/gai
install.sh sets it from the password stored in OpenBao.
"""
import os

from alembic import context
from sqlalchemy import create_engine, pool

config = context.config


def _url() -> str:
    url = os.environ.get("GAI_DATABASE_URL")
    if not url:
        raise SystemExit("GAI_DATABASE_URL is not set")
    return url


def run_migrations_offline() -> None:
    context.configure(url=_url(), literal_binds=True, version_table_schema="gai")
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    engine = create_engine(_url(), poolclass=pool.NullPool)
    with engine.connect() as connection:
        # The version table lives in the gai schema; create the schema first so
        # Alembic can write its bookkeeping row there.
        connection.exec_driver_sql("CREATE SCHEMA IF NOT EXISTS gai")
        connection.commit()
        context.configure(connection=connection, version_table_schema="gai")
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
