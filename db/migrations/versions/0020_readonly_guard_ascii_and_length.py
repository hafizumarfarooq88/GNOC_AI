"""QA-C-20: read-only SQL guard accepts plain printable ASCII commands of at most 512 characters.

Zero-width, byte-order-mark, bidi and look-alike characters passed ``gai.show_command_allowed`` and
the Python guard, and commands had no length limit. Same rule as ``gai.drivers.readonly.check``;
the shared vectors keep both in step. Downgrade restores the 0018 body.

Revision ID: 0020
Revises: 0019
Create Date: 2026-12-31
"""
from __future__ import annotations

from alembic import op

revision = "0020"
down_revision = "0019"
branch_labels = None
depends_on = None

NEW_FUNCTION = r"""
CREATE OR REPLACE FUNCTION gai.show_command_allowed(
  p_platform text,
  p_command text
) RETURNS boolean
LANGUAGE plpgsql
IMMUTABLE
AS $$
DECLARE
  v_plat text;
  v_cmd text;
  v_segs text[];
  v_word text;
  v_allowed text[] := ARRAY['begin', 'count', 'egrep', 'exclude', 'grep', 'head', 'include', 'json', 'last', 'no-more', 'section', 'sort', 'uniq', 'wc', 'xml']::text[];
  v_refused text[] := ARRAY['append', 'cut', 'diff', 'email', 'end', 'format', 'human', 'less', 'redirect', 'save', 'sed', 'tee', 'tr', 'vsh', 'xmlin', 'xmlout']::text[];
  v_fs text := 'archive|bootdisk|bootflash|cache|cns|config|crashinfo|debug|disk|flash|ftp|harddisk|http|https|image|logflash|logging|modflash|null|nvram|rcp|running-config|scp|sftp|slavebootflash|slot|smb|startup-config|sup-active|sup-bootflash|sup-local|sup-remote|sup-standby|syslog|system|tar|tftp|tmpsys|unix|usb|usbflash|volatile|webvpn|xmodem|ymodem';
BEGIN
  IF p_platform IS NULL OR p_command IS NULL THEN
    RETURN false;
  END IF;

  v_plat := lower(btrim(p_platform, ' '));
  IF v_plat NOT IN ('asa', 'ftd', 'ios', 'iosxe', 'nxos', 'onyx') THEN
    RETURN false;
  END IF;

  -- Reject newlines, ASCII/C1 control characters and Unicode line/paragraph separators before trimming.
  IF p_command ~ '[\x01-\x1f\x7f-\x9f\u2028\u2029]' THEN
    RETURN false;
  END IF;

  -- QA-C-20: plain printable ASCII only (no zero-width, BOM, bidi or look-alike characters), at
  -- most 512 characters.
  IF p_command ~ '[^\x20-\x7e]' OR length(p_command) > 512 THEN
    RETURN false;
  END IF;

  v_cmd := lower(regexp_replace(btrim(p_command, ' '), ' +', ' ', 'g'));
  IF v_cmd = '' THEN
    RETURN false;
  END IF;

  -- ';' chains commands; '>' / '>>' / '<' redirect output to or read from a file on IOS-XE and NX-OS
  -- (`show running-config > bootflash:x` writes to the device).
  IF v_cmd ~ '[;<>]' THEN
    RETURN false;
  END IF;

  IF v_plat = 'asa' THEN
    IF NOT (starts_with(v_cmd, 'show ') OR starts_with(v_cmd, 'dir ') OR v_cmd = 'more system:running-config') THEN
      RETURN false;
    END IF;
  ELSE
    IF NOT (starts_with(v_cmd, 'show ') OR starts_with(v_cmd, 'dir ')) THEN
      RETURN false;
    END IF;
  END IF;

  IF v_cmd ~ '\y(conf|configure|write|copy|delete|erase|reload|debug|clear)\y' THEN
    RETURN false;
  END IF;

  -- NX-OS `| email` sends output off the device; the others write files.
  IF v_cmd ~ '\|\s*(redirect|tee|append|save|email)\y' THEN
    RETURN false;
  END IF;

  -- QA-H-1 / QA-H-2 (migration 0018): output destinations and abbreviated pipe keywords.
  -- The one read-only file-system path (ASA unmasked backup, exact match; other platforms were
  -- refused by the prefix check above).
  IF v_cmd = 'more system:running-config' THEN
    RETURN true;
  END IF;
  -- Any URL sends output off the device.
  IF v_cmd ~ '[a-z][a-z0-9+.-]*://' THEN
    RETURN false;
  END IF;
  -- A path on a device file system (`disk0:/x`, `flash:x`, `file flash:`) writes a file.
  IF v_cmd ~ ('\yfile[[:space:]]+(' || v_fs || ')[0-9]*:') THEN
    RETURN false;
  END IF;
  IF v_cmd ~ ('(^|[[:space:]|=])(' || v_fs || ')[0-9]*:[^[:space:]]') THEN
    RETURN false;
  END IF;
  -- After the first '|', the word must be an allowed filter, in full or as an abbreviation that
  -- cannot also mean a refused modifier. Later '|' (regex alternation or NX-OS chaining) may not
  -- start a word the CLI could read as a refused modifier.
  v_segs := string_to_array(v_cmd, '|');
  FOR i IN 2 .. COALESCE(array_length(v_segs, 1), 0) LOOP
    v_word := split_part(btrim(v_segs[i], ' '), ' ', 1);
    IF v_word = '' THEN
      RETURN false;
    END IF;
    IF i = 2 THEN
      IF NOT (v_word = ANY (v_allowed)) THEN
        IF NOT EXISTS (SELECT 1 FROM unnest(v_allowed) AS k WHERE starts_with(k, v_word)) THEN
          RETURN false;
        END IF;
        IF EXISTS (SELECT 1 FROM unnest(v_refused) AS k WHERE starts_with(k, v_word)) THEN
          RETURN false;
        END IF;
      END IF;
    ELSIF EXISTS (SELECT 1 FROM unnest(v_refused) AS k WHERE starts_with(k, v_word)) THEN
      RETURN false;
    END IF;
  END LOOP;

  RETURN true;
END;
$$;
"""

# Exactly the body released in migration 0018.
OLD_FUNCTION = r"""
CREATE OR REPLACE FUNCTION gai.show_command_allowed(
  p_platform text,
  p_command text
) RETURNS boolean
LANGUAGE plpgsql
IMMUTABLE
AS $$
DECLARE
  v_plat text;
  v_cmd text;
  v_segs text[];
  v_word text;
  v_allowed text[] := ARRAY['begin', 'count', 'egrep', 'exclude', 'grep', 'head', 'include', 'json', 'last', 'no-more', 'section', 'sort', 'uniq', 'wc', 'xml']::text[];
  v_refused text[] := ARRAY['append', 'cut', 'diff', 'email', 'end', 'format', 'human', 'less', 'redirect', 'save', 'sed', 'tee', 'tr', 'vsh', 'xmlin', 'xmlout']::text[];
  v_fs text := 'archive|bootdisk|bootflash|cache|cns|config|crashinfo|debug|disk|flash|ftp|harddisk|http|https|image|logflash|logging|modflash|null|nvram|rcp|running-config|scp|sftp|slavebootflash|slot|smb|startup-config|sup-active|sup-bootflash|sup-local|sup-remote|sup-standby|syslog|system|tar|tftp|tmpsys|unix|usb|usbflash|volatile|webvpn|xmodem|ymodem';
BEGIN
  IF p_platform IS NULL OR p_command IS NULL THEN
    RETURN false;
  END IF;

  v_plat := lower(btrim(p_platform, ' '));
  IF v_plat NOT IN ('asa', 'ftd', 'ios', 'iosxe', 'nxos', 'onyx') THEN
    RETURN false;
  END IF;

  -- Reject newlines, ASCII/C1 control characters and Unicode line/paragraph separators before trimming.
  IF p_command ~ '[\x01-\x1f\x7f-\x9f\u2028\u2029]' THEN
    RETURN false;
  END IF;

  v_cmd := lower(regexp_replace(btrim(p_command, ' '), ' +', ' ', 'g'));
  IF v_cmd = '' THEN
    RETURN false;
  END IF;

  -- ';' chains commands; '>' / '>>' / '<' redirect output to or read from a file on IOS-XE and NX-OS
  -- (`show running-config > bootflash:x` writes to the device).
  IF v_cmd ~ '[;<>]' THEN
    RETURN false;
  END IF;

  IF v_plat = 'asa' THEN
    IF NOT (starts_with(v_cmd, 'show ') OR starts_with(v_cmd, 'dir ') OR v_cmd = 'more system:running-config') THEN
      RETURN false;
    END IF;
  ELSE
    IF NOT (starts_with(v_cmd, 'show ') OR starts_with(v_cmd, 'dir ')) THEN
      RETURN false;
    END IF;
  END IF;

  IF v_cmd ~ '\y(conf|configure|write|copy|delete|erase|reload|debug|clear)\y' THEN
    RETURN false;
  END IF;

  -- NX-OS `| email` sends output off the device; the others write files.
  IF v_cmd ~ '\|\s*(redirect|tee|append|save|email)\y' THEN
    RETURN false;
  END IF;

  -- QA-H-1 / QA-H-2 (migration 0018): output destinations and abbreviated pipe keywords.
  -- The one read-only file-system path (ASA unmasked backup, exact match; other platforms were
  -- refused by the prefix check above).
  IF v_cmd = 'more system:running-config' THEN
    RETURN true;
  END IF;
  -- Any URL sends output off the device.
  IF v_cmd ~ '[a-z][a-z0-9+.-]*://' THEN
    RETURN false;
  END IF;
  -- A path on a device file system (`disk0:/x`, `flash:x`, `file flash:`) writes a file.
  IF v_cmd ~ ('\yfile[[:space:]]+(' || v_fs || ')[0-9]*:') THEN
    RETURN false;
  END IF;
  IF v_cmd ~ ('(^|[[:space:]|=])(' || v_fs || ')[0-9]*:[^[:space:]]') THEN
    RETURN false;
  END IF;
  -- After the first '|', the word must be an allowed filter, in full or as an abbreviation that
  -- cannot also mean a refused modifier. Later '|' (regex alternation or NX-OS chaining) may not
  -- start a word the CLI could read as a refused modifier.
  v_segs := string_to_array(v_cmd, '|');
  FOR i IN 2 .. COALESCE(array_length(v_segs, 1), 0) LOOP
    v_word := split_part(btrim(v_segs[i], ' '), ' ', 1);
    IF v_word = '' THEN
      RETURN false;
    END IF;
    IF i = 2 THEN
      IF NOT (v_word = ANY (v_allowed)) THEN
        IF NOT EXISTS (SELECT 1 FROM unnest(v_allowed) AS k WHERE starts_with(k, v_word)) THEN
          RETURN false;
        END IF;
        IF EXISTS (SELECT 1 FROM unnest(v_refused) AS k WHERE starts_with(k, v_word)) THEN
          RETURN false;
        END IF;
      END IF;
    ELSIF EXISTS (SELECT 1 FROM unnest(v_refused) AS k WHERE starts_with(k, v_word)) THEN
      RETURN false;
    END IF;
  END LOOP;

  RETURN true;
END;
$$;
"""


def upgrade() -> None:
    op.execute(NEW_FUNCTION)


def downgrade() -> None:
    op.execute(OLD_FUNCTION)
