"""Bulk seed 100,000 sanitized FCRs, intents, devices, and coverage rows for CI load testing."""
from __future__ import annotations

import argparse
import datetime
import io
import json
import os
import sys

import psycopg


def seed_database(database_url: str, count: int = 100_000) -> dict[str, int]:
    """Populate ``count`` valid FCR rows + intents via COPY FROM STDIN, then VACUUM ANALYZE."""
    clean_url = database_url.replace("postgresql+psycopg://", "postgresql://")
    statuses = ("received", "analyzing", "awaiting_approval", "completed")
    base_ts = datetime.datetime(2026, 9, 1, 0, 0, tzinfo=datetime.UTC)

    with psycopg.connect(clean_url, autocommit=True) as conn:
        dev_rows = conn.execute(
            """
            INSERT INTO gai.devices (name, platform, role, mgmt_host, netbox_id)
            VALUES
              ('fw-dc1-edge01', 'asa', 'perimeter', '192.0.2.1', 101),
              ('fw-dc2-edge01', 'asa', 'perimeter', '198.51.100.1', 102)
            ON CONFLICT (name) DO UPDATE SET enabled = EXCLUDED.enabled
            RETURNING id, name
            """
        ).fetchall()
        dev1_id = int(dev_rows[0][0])

        # Skip re-seeding if count rows already exist.
        existing = conn.execute("SELECT count(*) FROM gai.fcrs").fetchone()
        if existing and int(existing[0]) >= count:
            bounds = conn.execute("SELECT min(id), max(id), count(*) FROM gai.fcrs").fetchone()
            assert bounds is not None
            return {"min_id": int(bounds[0]), "max_id": int(bounds[1]), "count": int(bounds[2])}

        buf = io.StringIO()
        for i in range(1, count + 1):
            ts = (base_ts + datetime.timedelta(minutes=i)).isoformat()
            st = statuses[i % len(statuses)]
            req = f"requester-{i % 200}@example.com"
            owner = f"owner-{i % 50}@example.com"
            buf.write(
                f"word_upload\tSD-{100000 + i}\tApproved partner access\t"
                f"GCR-{i:06d}\tGNOC-CR-{i:06d}\tFCR-{i:06d}\t"
                f"Allow partner {i % 500} HTTPS service\t{req}\t{st}\t"
                f"RFC 5737 load benchmark access\t{owner}\t{ts}\n"
            )
        buf.seek(0)
        with conn.cursor() as cur:
            with cur.copy(
                "COPY gai.fcrs (source, sd_ticket, email_subject, gcr_number, gnoc_cr_number, "
                "fcr_number, summary, requester, status, business_reason, rule_owner, received_at) "
                "FROM STDIN"
            ) as cp:
                cp.write(buf.read())

        bounds = conn.execute("SELECT min(id), max(id), count(*) FROM gai.fcrs").fetchone()
        assert bounds is not None and bounds[0] is not None
        min_id, max_id, total = int(bounds[0]), int(bounds[1]), int(bounds[2])

        # Bulk-insert matching intents using set-based INSERT SELECT in Postgres (<1s for 100k).
        conn.execute(
            """
            INSERT INTO gai.fcr_intents (fcr_id, version, schema_version, intent, status, created_by)
            SELECT f.id, 1, '1',
                   jsonb_build_object(
                     'flows',
                     jsonb_build_array(
                       jsonb_build_object(
                         'row', 1,
                         'source', '192.0.2.' || ((f.id % 250) + 1)::text,
                         'destination', '198.51.100.' || (((f.id * 3) % 250) + 1)::text,
                         'protocol', 'tcp',
                         'port', '443'
                       )
                     )
                   ),
                   'final', 'load_seed'
              FROM gai.fcrs f
             WHERE NOT EXISTS (SELECT 1 FROM gai.fcr_intents fi WHERE fi.fcr_id = f.id)
            """
        )
        # Seed representative coverage rows for indexed search/detail realism.
        conn.execute(
            """
            INSERT INTO gai.coverage_results (fcr_id, intent_id, device_id, engine, verdict, result)
            SELECT fi.fcr_id, fi.id, %s, 'asa_engine', 'uncovered',
                   jsonb_build_object('acl', 'inside_in', 'rule', 'inside_partner_' || (fi.fcr_id %% 500)::text)
              FROM gai.fcr_intents fi
             WHERE fi.fcr_id <= %s
               AND NOT EXISTS (SELECT 1 FROM gai.coverage_results cr WHERE cr.fcr_id = fi.fcr_id)
            """,
            (dev1_id, min_id + min(5000, count) - 1),
        )
        conn.execute("VACUUM ANALYZE gai.fcrs;")
        conn.execute("VACUUM ANALYZE gai.fcr_intents;")
        conn.execute("VACUUM ANALYZE gai.coverage_results;")
        conn.execute("VACUUM ANALYZE gai.devices;")

    return {"min_id": min_id, "max_id": max_id, "count": total}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", type=int, default=100_000)
    args = parser.parse_args()
    url = os.environ["GAI_DATABASE_URL"]
    summary = seed_database(url, count=args.count)
    sys.stdout.write(json.dumps(summary) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
