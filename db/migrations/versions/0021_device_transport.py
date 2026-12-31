"""Per-device transport (ssh | telnet) so scheduled and portal backups can reach Telnet-only lab IOS.

Product decision 2026-12-31 (QA-D-1): Telnet is an opt-in transport for IOS / IOS-XE lab devices
without SSH. The column defaults to ssh; a CHECK refuses telnet for any other platform. Two small
SECURITY DEFINER helpers for gai_worker (set one device's transport from the inventory sync, and
list the devices that are not ssh) avoid changing the existing upsert and target-list functions.
The worker still refuses Telnet unless GAI_ALLOW_TELNET=1.

Revision ID: 0021
Revises: 0020
Create Date: 2026-12-31
"""
from __future__ import annotations

from alembic import op

revision = "0021"
down_revision = "0020"
branch_labels = None
depends_on = None

UPGRADE_SQL = r"""
ALTER TABLE gai.devices
  ADD COLUMN IF NOT EXISTS transport text NOT NULL DEFAULT 'ssh',
  ADD CONSTRAINT devices_transport_chk CHECK (transport IN ('ssh', 'telnet')),
  ADD CONSTRAINT devices_telnet_ios_only_chk CHECK (transport = 'ssh' OR platform IN ('ios', 'iosxe'));

CREATE OR REPLACE FUNCTION gai.worker_set_device_transport(p_name text, p_transport text)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, gai
AS $$
BEGIN
  IF p_transport NOT IN ('ssh', 'telnet') THEN
    RAISE EXCEPTION 'transport must be ssh or telnet, not %', p_transport;
  END IF;
  UPDATE gai.devices SET transport = p_transport WHERE name = p_name;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'device % does not exist', p_name;
  END IF;
END;
$$;

CREATE OR REPLACE FUNCTION gai.worker_device_transports()
RETURNS TABLE(name text, transport text)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, gai
AS $$
  SELECT d.name, d.transport FROM gai.devices d WHERE d.transport <> 'ssh' ORDER BY d.name;
$$;

REVOKE ALL ON FUNCTION gai.worker_set_device_transport(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION gai.worker_device_transports() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gai.worker_set_device_transport(text, text) TO gai_worker;
GRANT EXECUTE ON FUNCTION gai.worker_device_transports() TO gai_worker;
"""

DOWNGRADE_SQL = r"""
DROP FUNCTION IF EXISTS gai.worker_device_transports();
DROP FUNCTION IF EXISTS gai.worker_set_device_transport(text, text);
ALTER TABLE gai.devices
  DROP CONSTRAINT IF EXISTS devices_telnet_ios_only_chk,
  DROP CONSTRAINT IF EXISTS devices_transport_chk,
  DROP COLUMN IF EXISTS transport;
"""


def upgrade() -> None:
    op.execute(UPGRADE_SQL)


def downgrade() -> None:
    op.execute(DOWNGRADE_SQL)
