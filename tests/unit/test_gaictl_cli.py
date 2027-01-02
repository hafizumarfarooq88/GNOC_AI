"""Offline CLI and validation unit tests for portal gaictl commands."""
from __future__ import annotations

import os
import pathlib
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
GAICTL = ROOT / "bin" / "gaictl"
LIB_SH = ROOT / "deploy" / "lib.sh"


def test_gaictl_help_lists_portal_services_and_user_ldap_commands() -> None:
    res = subprocess.run(["bash", str(GAICTL), "--help"], capture_output=True, text=True, check=True)
    for cmd in ("user-add", "user-list", "user-disable", "user-reset", "ldap-test", "ssh-keys", "ssh-key-forget"):
        assert cmd in res.stdout

    gaictl_text = GAICTL.read_text(encoding="utf-8")
    for svc in ("caddy", "keycloak", "temporal", "temporal-ui", "opa"):
        assert svc in gaictl_text
    for probe in (
        "/admin/",
        "//admin/",
        "/%61dmin/",
        "/realms/%6Daster/",
        "/realms/gai/../master/",
        "gai-doctor-probe",
        "temporal:7233",
        "opa:8181",
        "final-approver",
    ):
        assert probe in gaictl_text


@pytest.mark.parametrize(
    ("username", "ok"),
    [
        ("alice.eng", True),
        ("bob_1-admin", True),
        ("", False),
        ("Alice", False),
        ("-leading", False),
        ("../escape", False),
        ("user space", False),
    ],
)
def test_validate_gai_username_helper(username: str, ok: bool) -> None:
    res = subprocess.run(
        ["bash", "-c", 'source "$1" && validate_gai_username "$2"', "_", str(LIB_SH), username],
        capture_output=True,
        text=True,
    )
    assert (res.returncode == 0) is ok


@pytest.mark.parametrize(
    ("role", "ok"),
    [
        ("gai-engineer", True),
        ("gai-senior", True),
        ("gai-principal", True),
        ("gai-hod", True),
        ("gai-change-manager", True),
        ("gai-auditor", True),
        ("gai-admin", True),
        ("final-approver", False),
        ("superadmin", False),
        ("", False),
    ],
)
def test_validate_gai_role_helper(role: str, ok: bool) -> None:
    res = subprocess.run(
        ["bash", "-c", 'source "$1" && validate_gai_role "$2"', "_", str(LIB_SH), role],
        capture_output=True,
        text=True,
    )
    assert (res.returncode == 0) is ok


def _lib(script: str, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", "-c", f'source "$1" && shift && {script}', "_", str(LIB_SH), *args],
        capture_output=True,
        text=True,
    )


def test_gen_policy_password_meets_realm_policy_without_tr_errors() -> None:
    # QA WP-10 T1: the special-character set '@#%_-+=' was a reversed tr range, so every
    # password fell back to a fixed "@#" and printed a tr error into user-add's output.
    res = _lib('for i in $(seq 1 50); do p="$(gen_policy_password)"; echo "$p"; done')
    assert res.returncode == 0
    assert res.stderr == ""
    passwords = res.stdout.split()
    assert len(passwords) == 50
    assert len(set(passwords)) == 50
    assert len({p[6:8] for p in passwords}) > 1, "special characters must be random, not a fixed fallback"
    for p in passwords:
        assert len(p) == 20
        assert _lib('meets_kc_password_policy "$1"', p).returncode == 0, p
        assert not set(p) & set("IlOo01"), f"look-alike characters are hard to type: {p}"


@pytest.mark.parametrize(
    ("password", "ok"),
    [
        ("Ab1@efghijkl", True),
        ("Abcdefghij1234567890Abcdefghij1234567890", False),  # gen_secret style: no special
        ("ab1@efghijkl", False),
        ("AB1@EFGHIJKL", False),
        ("Abc@efghijkl", False),
        ("Ab1@efg", False),
        ("", False),
    ],
)
def test_meets_kc_password_policy(password: str, ok: bool) -> None:
    assert (_lib('meets_kc_password_policy "$1"', password).returncode == 0) is ok


def test_gai_admin_password_is_generated_to_the_realm_policy() -> None:
    # QA WP-10 T1: GAI_ADMIN_PASSWORD came from gen_secret (letters and digits only); Keycloak
    # refused it (invalidPasswordMinSpecialCharsMessage) and a fresh install stopped.
    res = _lib('gen_named_secret GAI_ADMIN_PASSWORD')
    assert res.returncode == 0
    assert _lib('meets_kc_password_policy "$1"', res.stdout).returncode == 0
    other = _lib('gen_named_secret NETBOX_SECRET_KEY').stdout
    assert len(other) == 64 and other.isalnum()


@pytest.mark.parametrize(
    ("before", "after", "changed"),
    [
        ("NETBOX_URL=http://10.0.0.253:8000\n", "NETBOX_URL=http://127.0.0.1:8000\n", True),
        ("  NETBOX_URL=http://192.0.2.10:8000/\n", "  NETBOX_URL=http://127.0.0.1:8000\n", True),
        ("NETBOX_URL=http://127.0.0.1:8000\n", "NETBOX_URL=http://127.0.0.1:8000\n", False),
        ("NETBOX_URL=http://localhost:8000\n", "NETBOX_URL=http://localhost:8000\n", False),
        ("NETBOX_URL=https://netbox.example.net\n", "NETBOX_URL=https://netbox.example.net\n", False),
        ("NETBOX_URL=http://192.0.2.10:9000\n", "NETBOX_URL=http://192.0.2.10:9000\n", False),
        ("GAI_CRED_X_USERNAME=api\n", "GAI_CRED_X_USERNAME=api\n", False),
    ],
)
def test_migrate_netbox_url_to_loopback(
    tmp_path: pathlib.Path, before: str, after: str, changed: bool
) -> None:
    # QA WP-10 T1: NetBox moved to 127.0.0.1, but an existing jobs.env kept http://<vm-ip>:8000
    # and the NetBox sync job would fail after the upgrade.
    env = tmp_path / "jobs.env"
    env.write_text("# jobs\n" + before + "GAI_CRED_NETBOX_USERNAME=api\n", encoding="utf-8")
    res = _lib('migrate_netbox_url_to_loopback "$1" 8000', str(env))
    assert res.returncode == 0
    assert env.read_text(encoding="utf-8") == "# jobs\n" + after + "GAI_CRED_NETBOX_USERNAME=api\n"
    assert bool(res.stdout.strip()) is changed


def test_compose_bootstrap_ignores_stale_stack_env_and_upgrade_runs_setup_openbao(
    tmp_path: pathlib.Path,
) -> None:
    stale_env = tmp_path / "stack.env"
    stale_env.write_text("POSTGRES_SUPERUSER_PASSWORD=old\n", encoding="utf-8")
    res = _lib(
        'GAI_RUN="$1"; GAI_STACK_ENV="$2"; GAI_BOOTSTRAP_OPENBAO=1 compose --profile tools config --quiet',
        str(tmp_path),
        str(stale_env),
    )
    assert res.returncode == 0, res.stderr

    inst_text = (ROOT / "install.sh").read_text(encoding="utf-8")
    upgrade_section = inst_text.split("  upgrade)", 1)[1].split("  backup)", 1)[0]
    assert "setup_openbao" in upgrade_section
    assert upgrade_section.index("setup_openbao") < upgrade_section.index("setup_databases")


def test_backup_uses_single_shared_implementation_and_warns_without_recipient_c9(tmp_path: pathlib.Path) -> None:
    """C9: gaictl backup, install.sh --backup, and --upgrade share one implementation; no recipient refuses backup, warns upgrade, warns doctor."""
    inst_text = (ROOT / "install.sh").read_text(encoding="utf-8")
    assert "stat -c %U" not in inst_text
    assert "stat -c '%U'" not in inst_text
    assert 'die "User $user cannot read $GAI_ROOT' in inst_text
    assert "GAI_JOBS_USER" in inst_text
    assert "alpine:3.22" not in inst_text
    assert "gai_backup_run" in inst_text

    gaictl_text = (ROOT / "bin" / "gaictl").read_text(encoding="utf-8")
    assert "gai_backup_run" in gaictl_text
    assert "gai_restore_run" in gaictl_text
    assert "backup)" in gaictl_text
    assert "restore)" in gaictl_text

    # Running backup without GAI_BACKUP_AGE_RECIPIENT must exit non-zero cleanly without deleting or touching storage.
    cfg = tmp_path / "gai.env"
    cfg.write_text("GAI_DOMAIN=gai.internal\nGAI_BACKUP_DIR=" + str(tmp_path / "backups") + "\n", encoding="utf-8")
    res = subprocess.run(
        [
            "bash",
            "-c",
            f'source "{ROOT}/deploy/lib.sh"; GAI_ETC="{tmp_path}"; GAI_RUN="{tmp_path}/run"; GAI_JOBS="{tmp_path}/jobs"; '
            f'load_config "{cfg}"; gai_backup_run',
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode != 0
    assert "GAI_BACKUP_AGE_RECIPIENT" in (res.stderr + res.stdout)

    # Upgrade mode with no recipient prints WARN and continues rather than aborting upgrade.
    res_upg = subprocess.run(
        [
            "bash",
            "-c",
            f'source "{ROOT}/deploy/lib.sh"; GAI_ETC="{tmp_path}"; GAI_RUN="{tmp_path}/run"; GAI_JOBS="{tmp_path}/jobs"; '
            f'load_config "{cfg}"; pre_upgrade_backup',
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_upg.returncode == 0, res_upg.stderr
    assert "GAI_BACKUP_AGE_RECIPIENT" in (res_upg.stderr + res_upg.stdout)


def test_pgbackrest_archive_push_script_c1_behavior(tmp_path: pathlib.Path) -> None:
    """C1: archive-push exits 0 ONLY with disabled marker; missing both fails non-zero; conf present calls pgbackrest."""
    script = ROOT / "deploy" / "postgres" / "pgbackrest-archive-push.sh"
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    calls_file = tmp_path / "pgbr.calls"
    fake_pgbr = fake_bin / "pgbackrest"
    fake_pgbr.write_text(
        f'#!/usr/bin/env bash\nprintf "%s\\n" "$*" >> "{calls_file}"\nexit 0\n',
        encoding="utf-8",
    )
    fake_pgbr.chmod(0o755)

    cfg_dir = tmp_path / "pgbr-run"
    cfg_dir.mkdir()
    base_env = {**os.environ, "PATH": f"{fake_bin}:{os.environ['PATH']}", "GAI_PGBR_RUN_DIR": str(cfg_dir)}

    # 1. Neither conf nor disabled marker -> non-zero so Postgres retains WAL and alerts fire.
    res_missing = subprocess.run(["bash", str(script), "pg_wal/000000010000000000000001"], env=base_env, capture_output=True, text=True, check=False)
    assert res_missing.returncode != 0

    # 2. Disabled marker present -> exit 0 without calling pgbackrest.
    (cfg_dir / "disabled").write_text("backups disabled\n", encoding="utf-8")
    res_disabled = subprocess.run(["bash", str(script), "pg_wal/000000010000000000000001"], env=base_env, capture_output=True, text=True, check=False)
    assert res_disabled.returncode == 0
    assert not calls_file.exists()

    # 3. pgbackrest.conf present (takes precedence over stale disabled or without disabled) -> invokes pgbackrest archive-push.
    (cfg_dir / "disabled").unlink()
    (cfg_dir / "pgbackrest.conf").write_text("[gai]\n", encoding="utf-8")
    res_ok = subprocess.run(["bash", str(script), "pg_wal/000000010000000000000001"], env=base_env, capture_output=True, text=True, check=False)
    assert res_ok.returncode == 0
    assert "archive-push pg_wal/000000010000000000000001" in calls_file.read_text(encoding="utf-8")


def test_pgbackrest_conf_renders_time_based_retention_c5_and_disabled_marker_c1(tmp_path: pathlib.Path) -> None:
    """C1 & C5: render_pgbackrest_conf emits disabled marker when unset, or time-based retention conf when enabled."""
    res_off = subprocess.run(
        [
            "bash",
            "-c",
            f'source "{ROOT}/deploy/lib.sh"; GAI_ETC="{tmp_path}/etc"; GAI_RUN="{tmp_path}/run"; '
            'GAI_BACKUP_AGE_RECIPIENT=""; GAI_BACKUP_RETENTION_DAYS=14; render_pgbackrest_conf',
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert res_off.returncode == 0
    assert (tmp_path / "run" / "pgbackrest" / "disabled").is_file()
    assert not (tmp_path / "run" / "pgbackrest" / "pgbackrest.conf").exists()

    pass_file = tmp_path / "etc" / "pgbackrest-cipher.pass"
    pass_file.parent.mkdir(parents=True, exist_ok=True)
    pass_file.write_text("synthetic-wal-passphrase-for-test\n", encoding="utf-8")
    subprocess.run(
        [
            "bash",
            "-c",
            f'source "{ROOT}/deploy/lib.sh"; GAI_ETC="{tmp_path}/etc"; GAI_RUN="{tmp_path}/run"; '
            'GAI_BACKUP_AGE_RECIPIENT="age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"; '
            'GAI_BACKUP_RETENTION_DAYS=14; render_pgbackrest_conf',
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    conf_text = (tmp_path / "run" / "pgbackrest" / "pgbackrest.conf").read_text(encoding="utf-8")
    assert not (tmp_path / "run" / "pgbackrest" / "disabled").exists()
    assert "repo1-cipher-type=aes-256-cbc" in conf_text
    assert "repo1-retention-full-type=time" in conf_text
    assert "repo1-retention-full=14" in conf_text


def test_restore_docs_use_find_delete_instead_of_rm_rf_glob() -> None:
    for rel in ("docs/operations.md", "docs/how-to/08-operate-the-portal.md"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert "rm -rf /data/*" not in text, f"{rel} still uses rm -rf /data/*"
        assert "find /data -mindepth 1 -delete" in text
        for line in text.splitlines():
            if "find /data -mindepth 1 -delete" in line and "tar xzf " in line:
                archive = line.split("tar xzf ", 1)[1].split()[0]
                assert f"tar tzf {archive} >/dev/null && find /data" in line, (
                    f"{rel}: restore must check {archive} before emptying the volume")


def test_caddy_only_restore_does_not_touch_openbao() -> None:
    text = (ROOT / "docs/how-to/08-operate-the-portal.md").read_text(encoding="utf-8")
    section = text.split("### F2.", 1)[1].split("\n### ", 1)[0]
    assert "gai_openbao-data" not in section, "F2 restores only Caddy; OpenBao needs the full procedure"


def test_gaictl_ssh_keys_and_forget_roundtrip(tmp_path: pathlib.Path) -> None:
    """gaictl ssh-keys lists SHA256 fingerprints and ssh-key-forget removes host / [host]:port entries."""
    import paramiko

    etc_dir = tmp_path / "etc"
    etc_dir.mkdir()
    kh = tmp_path / "ssh" / "known_hosts"
    kh.parent.mkdir(mode=0o770)
    (etc_dir / "gai.env").write_text(
        f"GAI_DOMAIN=gai.internal\nGAI_SSH_KNOWN_HOSTS={kh}\n",
        encoding="utf-8",
    )

    gaictl_src = GAICTL.read_text(encoding="utf-8")
    assert "cmd_ssh_keys" in gaictl_src
    assert "cmd_ssh_key_forget" in gaictl_src

    header_and_fns = gaictl_src.split("\n[[ $# -ge 1 ]]", 1)[0]
    fn_only = "\n".join(
        line
        for line in header_and_fns.splitlines()
        if not line.startswith(". ") and not line.startswith("#!/") and not line.startswith("set -")
    )

    def _call_fn(call_expr: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                "bash",
                "-c",
                f'set -Eeuo pipefail; source "{LIB_SH}"; GAI_ETC="{etc_dir}"; GAI_JOBS="{tmp_path}"; {fn_only}\n{call_expr}',
            ],
            capture_output=True,
            text=True,
            check=False,
        )

    res_missing = _call_fn("cmd_ssh_keys")
    assert res_missing.returncode == 0, res_missing.stderr
    assert "No SSH host keys" in res_missing.stdout

    k1 = paramiko.ECDSAKey.generate()
    k2 = paramiko.ECDSAKey.generate()
    kh.write_text(
        f"192.0.2.10 {k1.get_name()} {k1.get_base64()}\n"
        f"[192.0.2.11]:2222 {k2.get_name()} {k2.get_base64()}\n",
        encoding="utf-8",
    )
    os.chmod(kh, 0o600)

    res_list = _call_fn("cmd_ssh_keys")
    assert res_list.returncode == 0, res_list.stderr
    assert "192.0.2.10" in res_list.stdout
    assert "[192.0.2.11]:2222" in res_list.stdout
    assert k1.fingerprint in res_list.stdout
    assert k2.fingerprint in res_list.stdout

    res_forget_port = _call_fn("cmd_ssh_key_forget 192.0.2.11 2222")
    assert res_forget_port.returncode == 0, res_forget_port.stderr
    assert not pathlib.Path(f"{kh}.old").exists()
    assert (kh.stat().st_mode & 0o777) == 0o660
    assert "192.0.2.11" not in kh.read_text(encoding="utf-8")
    assert "192.0.2.10" in kh.read_text(encoding="utf-8")

    res_forget_22 = _call_fn("cmd_ssh_key_forget 192.0.2.10")
    assert res_forget_22.returncode == 0, res_forget_22.stderr
    assert "192.0.2.10" not in kh.read_text(encoding="utf-8")

    res_bad_port = _call_fn("cmd_ssh_key_forget 192.0.2.10 notaport")
    assert res_bad_port.returncode != 0

    # QA F2: a host that ssh-keygen would read as an option is refused.
    for bad_host in ("-f/etc/passwd", "-R", "'bad host'"):
        res_bad_host = _call_fn(f"cmd_ssh_key_forget {bad_host}")
        assert res_bad_host.returncode != 0
        assert "Invalid host" in (res_bad_host.stdout + res_bad_host.stderr)

    for sub in ("ssh-keys)", "ssh-key-forget)"):
        line = next(ln for ln in gaictl_src.splitlines() if sub in ln)
        assert "require_root" in line




_FAKE_KC = r"""
load_config() { :; }
validate_gai_username() { :; }
kc_token_or_die() { echo tok; }
kc_user_id() { echo uid-1; }
kc_fix_mfa_optional_flow() { :; }
kc_ensure_login_texts() { :; }
kc_password_check() { echo ok; }
gen_policy_password() { echo 'Temp-Pass-123!'; }
is_final_approver_role() { [[ "$1" == gai-senior ]]; }
warn() { :; }
die() { echo "DIE $*"; exit 1; }
GAI_PORTAL_MFA=optional
kc_api() {
  echo "$2 $3 ${4:-}" >> "$CALLS"
  case "$2 $3" in
    "GET /admin/realms/gai/users/uid-1") echo '{"enabled": true}' ;;
    "GET /admin/realms/gai/attack-detection/brute-force/users/uid-1") echo '{"disabled": false}' ;;
    "GET /admin/realms/gai/users/uid-1/credentials") echo '[{"id":"pw","type":"password"},{"id":"otp-1","type":"otp"}]' ;;
    "GET /admin/realms/gai/users/uid-1/groups") echo '[{"name":"gai-senior"}]' ;;
    *) echo '{}' ;;
  esac
}
"""


@pytest.mark.parametrize("password_only", [False, True])
def test_user_reset_password_only_keeps_the_authenticator(tmp_path: pathlib.Path, password_only: bool) -> None:
    """--password-only resets the password but keeps a working authenticator (no new QR scan)."""
    import re as _re

    text = GAICTL.read_text(encoding="utf-8")
    func = _re.search(r"^cmd_user_reset\(\) \{.*?^\}\n", text, _re.S | _re.M)
    assert func
    calls = tmp_path / "calls.log"
    args = "gai-umar --password-only" if password_only else "gai-umar"
    script = _FAKE_KC + func.group(0) + f"\ncmd_user_reset {args}\n"
    res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=False,
                         env={**os.environ, "CALLS": str(calls)})
    assert res.returncode == 0, res.stdout + res.stderr
    log = calls.read_text()
    deleted_otp = "DELETE /admin/realms/gai/users/uid-1/credentials/otp-1" in log
    assert deleted_otp is (not password_only)
    assert ("CONFIGURE_TOTP" in log) is (not password_only)
    assert "reset-password" in log
