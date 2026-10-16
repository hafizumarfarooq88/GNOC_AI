"""Database connection and audit helper functions."""
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import psycopg
from psycopg.types.json import Jsonb

from gai.config import get_settings


@contextmanager
def connect(url: str | None = None) -> Iterator[psycopg.Connection]:
    """Provide a managed psycopg 3 database connection."""
    db_url = url or get_settings().gai_database_url
    if not db_url:
        raise ValueError("GAI_DATABASE_URL is not set")

    clean_url = db_url.replace("postgresql+psycopg://", "postgresql://")
    with psycopg.connect(clean_url) as conn:
        yield conn


def audit(
    conn: psycopg.Connection,
    actor: str,
    action: str,
    object_type: str | None = None,
    object_id: str | int | None = None,
    detail: dict[str, Any] | None = None,
) -> int:
    """Record an audit row in gai.audit_log with actor_type='system'."""
    obj_id_str = str(object_id) if object_id is not None else None
    detail_val = Jsonb(detail) if detail is not None else None

    query = """
        INSERT INTO gai.audit_log (actor_type, actor, action, object_type, object_id, detail)
        VALUES ('system', %s, %s, %s, %s, %s)
        RETURNING id
    """
    cur = conn.execute(query, (actor, action, object_type, obj_id_str, detail_val))
    row = cur.fetchone()
    return int(row[0]) if row else 0
