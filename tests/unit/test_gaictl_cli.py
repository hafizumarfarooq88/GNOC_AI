"""Offline CLI and validation unit tests for portal gaictl commands."""
from __future__ import annotations

import pathlib
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
GAICTL = ROOT / "bin" / "gaictl"
LIB_SH = ROOT / "deploy" / "lib.sh"


def test_gaictl_help_lists_portal_services_and_user_ldap_commands() -> None:
    res = subprocess.run(["bash", str(GAICTL), "--help"], capture_output=True, text=True, check=True)
    for cmd in ("user-add", "user-list", "user-disable", "user-reset", "ldap-test"):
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


def test_install_does_not_autofallback_job_user_and_backs_up_caddy_data() -> None:
    inst_text = (ROOT / "install.sh").read_text(encoding="utf-8")
    assert "stat -c %U" not in inst_text
    assert "stat -c '%U'" not in inst_text
    assert 'die "User $user cannot read $GAI_ROOT' in inst_text
    assert "GAI_JOBS_USER" in inst_text

    do_backup_section = inst_text.split("do_backup()", 1)[1].split("# ---------------------------------------------------------------- main", 1)[0]
    assert "caddy-data.tgz" in do_backup_section
    assert "gai_caddy-data:/data:ro" in do_backup_section
    assert "docker volume inspect gai_caddy-data" in do_backup_section


@pytest.mark.parametrize("has_caddy", [True, False])
def test_do_backup_caddy_volume_guard_runtime(tmp_path: pathlib.Path, has_caddy: bool) -> None:
    log_file = tmp_path / "docker.calls"
    res = subprocess.run(
        [
            "bash",
            "-c",
            r"""
            set -Eeuo pipefail
            GAI_ROOT="$1"; GAI_LIB="$2"; GAI_ETC="$3"; HAS_CADDY="$4"; CALL_LOG="$5"
            log() { printf 'LOG:%s\n' "$*"; }
            ok() { printf 'OK:%s\n' "$*"; }
            docker() {
              printf '%s\n' "$*" >> "$CALL_LOG"
              if [[ "$1 $2 $3" == "volume inspect gai_caddy-data" ]]; then
                [[ "$HAS_CADDY" == "1" ]]
                return $?
              fi
              return 0
            }
            eval "$(sed -n '/^do_backup()/,/^# ----/p' "$GAI_ROOT/install.sh" | head -n -1)"
            do_backup
            """,
            "_",
            str(ROOT),
            str(tmp_path),
            str(tmp_path / "etc"),
            "1" if has_caddy else "0",
            str(log_file),
        ],
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, res.stderr
    calls = log_file.read_text(encoding="utf-8")
    assert "volume inspect gai_caddy-data" in calls
    assert "openbao-data.tgz" in calls
    if has_caddy:
        assert "caddy-data.tgz" in calls
        assert "skipping caddy-data" not in res.stdout
    else:
        assert "caddy-data.tgz" not in calls
        assert "Caddy not installed yet, skipping caddy-data" in res.stdout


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

