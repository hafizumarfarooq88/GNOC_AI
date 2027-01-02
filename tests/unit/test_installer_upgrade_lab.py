"""Lab upgrade failures of 2026-12-01 (installer bugs found on the lab VM, fixed by Claude).

1. After a reboot, Docker restarted containers before GAI re-rendered /run/gai and created empty
   directories where single files are bind-mounted; the upgrade then stopped with "Is a directory".
2. `compose pull --ignore-buildable` tried to pull gai-worker:local for gai-recorder, which reuses the
   worker image without a build section, so the upgrade stopped with "pull access denied".
"""
from __future__ import annotations

import pathlib
import re
import subprocess

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]


def _compose() -> dict:
    return yaml.safe_load((ROOT / "deploy" / "compose" / "docker-compose.yml").read_text(encoding="utf-8"))


def test_every_locally_built_image_is_built_or_never_pulled() -> None:
    services = _compose()["services"]
    for name, svc in services.items():
        image = str(svc.get("image", ""))
        if image.endswith(":local"):
            assert "build" in svc or svc.get("pull_policy") == "never", (
                f"{name} uses {image}, which is on no registry: give it a build section or "
                "pull_policy: never, or `compose pull` fails the upgrade"
            )


def test_every_single_file_mount_from_run_gai_is_cleared_when_docker_made_it_a_directory() -> None:
    compose_text = (ROOT / "deploy" / "compose" / "docker-compose.yml").read_text(encoding="utf-8")
    mounted = set(re.findall(r"- /run/gai/([A-Za-z0-9._-]+\.[A-Za-z0-9]+):", compose_text))
    lib = (ROOT / "deploy" / "lib.sh").read_text(encoding="utf-8")
    listed = re.search(r"GAI_RUN_MOUNTED_FILES=\(([^)]*)\)", lib)
    assert listed is not None
    assert mounted <= set(listed.group(1).split()), mounted - set(listed.group(1).split())


def test_clear_docker_made_dirs_removes_only_empty_directories(tmp_path: pathlib.Path) -> None:
    run = tmp_path / "run"
    run.mkdir()
    (run / "tls-mode.caddy").mkdir()  # what Docker leaves behind
    (run / "portal-config.json").mkdir()
    (run / "portal-config.json" / "keep").write_text("x", encoding="utf-8")  # not empty: never removed
    (run / "alertmanager.yml").write_text("route: {}\n", encoding="utf-8")  # a real file stays
    res = subprocess.run(
        ["bash", "-c", f'source "{ROOT}/deploy/lib.sh"; clear_docker_made_dirs "{run}"'],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    assert not (run / "tls-mode.caddy").exists()
    assert (run / "portal-config.json" / "keep").is_file()
    assert (run / "alertmanager.yml").read_text(encoding="utf-8") == "route: {}\n"
    assert "tls-mode.caddy" in res.stderr


def _run_ensure_client(tmp_path: pathlib.Path, existing: str) -> tuple[subprocess.CompletedProcess[str], str]:
    calls = tmp_path / "calls.log"
    script = f'''
source "{ROOT}/deploy/lib.sh"
kc_api() {{
  echo "$2 $3" >> "{calls}"
  if [[ "$2" == GET ]]; then echo '{existing}'; else printf '%s' "$4" > "{tmp_path}/posted.json"; fi
}}
kc_ensure_client tok gai-grafana
'''
    res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=False)
    return res, calls.read_text(encoding="utf-8") if calls.exists() else ""


def test_upgrade_creates_a_keycloak_client_missing_from_an_older_realm(tmp_path: pathlib.Path) -> None:
    """3. A realm made before WP-10 T5 has no gai-grafana client; the upgrade stopped looking it up."""
    import json

    res, calls = _run_ensure_client(tmp_path, "[]")
    assert res.returncode == 0, res.stderr
    assert "POST /admin/realms/gai/clients" in calls
    posted = json.loads((tmp_path / "posted.json").read_text(encoding="utf-8"))
    assert posted["clientId"] == "gai-grafana"
    assert "secret" not in posted  # never the realm file's placeholder; the sync sets the real one


def test_upgrade_leaves_an_existing_keycloak_client_alone(tmp_path: pathlib.Path) -> None:
    res, calls = _run_ensure_client(tmp_path, '[{"clientId": "gai-grafana", "id": "x"}]')
    assert res.returncode == 0, res.stderr
    assert "POST" not in calls


def test_every_realm_client_the_installer_looks_up_is_created_when_missing() -> None:
    install = (ROOT / "install.sh").read_text(encoding="utf-8")
    looked_up = set(re.findall(r"/admin/realms/gai/clients\?clientId=([a-z-]+)", install))
    ensured = re.search(r"for want_client in ([a-z -]+); do", install)
    assert ensured is not None
    assert looked_up <= set(ensured.group(1).split()), looked_up - set(ensured.group(1).split())


def test_loki_readiness_is_checked_from_outside_its_shell_less_image() -> None:
    """4. grafana/loki has no shell, wget or curl: its wget health check could never pass, and the
    upgrade stopped with "loki not healthy after 60s" although Loki was fine (ready after ~90 s)."""
    loki = _compose()["services"]["loki"]
    test = loki.get("healthcheck", {}).get("test", [])
    assert loki.get("healthcheck", {}).get("disable") is True or "wget" not in " ".join(map(str, test))
    install = (ROOT / "install.sh").read_text(encoding="utf-8")
    assert "wait_healthy loki" not in install
    wait = re.search(r"wait_http_ready loki (\S+) http://loki:3100/ready (\d+)", install)
    assert wait is not None
    assert wait.group(1) != "prometheus"  # its busybox wget cannot resolve service names
    assert int(wait.group(2)) >= 180
    # The probe runs after the probing service is itself healthy.
    assert install.index(f"wait_healthy {wait.group(1)}") < install.index("wait_http_ready loki")


def test_wait_http_ready_retries_until_ready_then_returns(tmp_path: pathlib.Path) -> None:
    counter = tmp_path / "n"
    script = f'''
source "{ROOT}/deploy/lib.sh"
sleep() {{ :; }}
compose() {{ n=$(cat "{counter}" 2>/dev/null || echo 0); n=$((n+1)); echo $n > "{counter}"; (( n >= 3 )); }}
wait_http_ready loki grafana http://loki:3100/ready 10
'''
    res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=False)
    assert res.returncode == 0, res.stderr
    assert counter.read_text(encoding="utf-8").strip() == "3"


def test_doctor_checks_loki_in_ways_that_can_pass() -> None:
    """5. gaictl doctor wanted Loki "healthy" (impossible without a health check) and asked /ready from
    the tools container, which is on the core network only and cannot resolve loki."""
    gaictl = (ROOT / "bin" / "gaictl").read_text(encoding="utf-8")
    loop = re.search(r'for svc in ([a-z -]+); do\n\s+check "\$svc healthy"', gaictl)
    assert loop is not None and "loki" not in loop.group(1).split()
    body = re.search(r"loki_ready_ok\(\) \{(.*?)\n  \}", gaictl, re.S)
    assert body is not None and "run --rm -T tools" not in body.group(1)
    nets = {n: set(s.get("networks", [])) for n, s in _compose()["services"].items()}
    probe = re.search(r"compose exec -T (\S+) wget", body.group(1))
    assert probe is not None and nets[probe.group(1)] & nets["loki"], "probe must share a network with loki"


def test_user_reset_clears_a_brute_force_lock_and_reports_account_state() -> None:
    """6. After 5 wrong tries Keycloak locks the account for up to 15 minutes and still says
    "invalid username or password"; user-reset gave a new password that could not be used."""
    gaictl = (ROOT / "bin" / "gaictl").read_text(encoding="utf-8")
    body = re.search(r"cmd_user_reset\(\) \{(.*?)\n\}", gaictl, re.S)
    assert body is not None
    reset = body.group(1)
    assert 'DELETE "/admin/realms/gai/attack-detection/brute-force/users/${uid}"' in reset
    assert reset.index("attack-detection") < reset.index("reset-password")
    assert "federationLink" in reset and '"enabled": true' in reset


def test_user_reset_proves_keycloak_accepts_the_new_password() -> None:
    """7. Sign-in still said "invalid username or password" after a reset; the reset now checks
    the one-time password with Keycloak before printing it, and clears the failure it counted."""
    gaictl = (ROOT / "bin" / "gaictl").read_text(encoding="utf-8")
    reset = re.search(r"cmd_user_reset\(\) \{(.*?)\n\}", gaictl, re.S)
    assert reset is not None
    body = reset.group(1)
    check = body.index("kc_password_check")
    assert body.index("reset-password") < check
    assert "attack-detection" in body[check:], "the check's own failure must be cleared"
    assert '"wrong"' in body and "die " in body[check:]
    lib = (ROOT / "deploy" / "lib.sh").read_text(encoding="utf-8")
    fn = re.search(r"kc_password_check\(\) \{(.*?)\n\}", lib, re.S)
    assert fn is not None
    assert "password@-" in fn.group(1), "the password goes on stdin, never on the command line"
    assert "not fully set up" in fn.group(1)


def test_optional_second_factor_is_not_a_nested_subflow() -> None:
    """8. With OTP/WebAuthn nested in a subflow under gai-mfa-optional, Keycloak 26 refused every
    user with no second factor ("Invalid username or password"), gai-admin after a reset too.
    Reproduced on keycloak:26.8.2; CI missed it because its test user already has TOTP."""
    import json

    realm = json.loads((ROOT / "deploy" / "keycloak" / "gai-realm.json").read_text(encoding="utf-8"))
    flows = {f["alias"]: f for f in realm["authenticationFlows"]}
    execs = flows["gai-mfa-optional"]["authenticationExecutions"]
    assert not any(e.get("authenticatorFlow") for e in execs)
    assert [e.get("authenticator") for e in execs] == [
        "conditional-user-configured", "auth-otp-form", "webauthn-authenticator"]
    assert [e["requirement"] for e in execs[1:]] == ["ALTERNATIVE", "ALTERNATIVE"]


def test_upgrade_and_user_reset_repair_the_mfa_step_of_an_older_realm() -> None:
    """Keycloak imports the realm file only once, so existing realms are repaired in place."""
    install = (ROOT / "install.sh").read_text(encoding="utf-8")
    gaictl = (ROOT / "bin" / "gaictl").read_text(encoding="utf-8")
    lib = (ROOT / "deploy" / "lib.sh").read_text(encoding="utf-8")
    assert 'kc_fix_mfa_optional_flow "$token"' in install
    reset = re.search(r"cmd_user_reset\(\) \{(.*?)\n\}", gaictl, re.S)
    assert reset is not None and 'kc_fix_mfa_optional_flow "$token"' in reset.group(1)
    fn = re.search(r"kc_fix_mfa_optional_flow\(\) \{(.*?)\n\}", lib, re.S)
    assert fn is not None
    body = fn.group(1)
    assert '[[ -n "$sub_id" ]] || return 0' in body, "must be a no-op on a repaired or new realm"
    assert body.index("/execution\"") < body.index("DELETE"), "add the factors before removing the subflow"



def test_every_single_file_mount_from_etc_gai_jobs_exists_before_its_service_starts() -> None:
    """A bind-mounted file that does not exist yet makes Docker create a folder in its place.

    The worker mounts /etc/gai-jobs/devices.toml, so install.sh must create that file before the
    first `compose up -d ... worker`, not later in setup_automation.
    """
    install = (ROOT / "install.sh").read_text(encoding="utf-8")
    first_worker_start = install.index("compose up -d api worker")
    first_devices_copy = install.index('ensure_devices_toml "$GAI_JOBS_ETC/devices.toml"')
    assert first_devices_copy < first_worker_start, (
        "install.sh starts the worker before it creates $GAI_JOBS_ETC/devices.toml"
    )
    worker = _compose()["services"]["worker"]
    assert any("devices.toml:/etc/gai-jobs/devices.toml" in str(v) for v in worker.get("volumes", []))



def test_sign_in_code_page_is_labelled_on_new_and_existing_realms() -> None:
    """2027-01-02: the code page looked like the password page reloading; label its box plainly."""
    import json

    realm = json.loads((ROOT / "deploy" / "keycloak" / "gai-realm.json").read_text(encoding="utf-8"))
    texts = realm["localizationTexts"]["en"]
    otp = texts["loginOtpOneTime"]
    assert "6-digit code" in otp and "authenticator app" in otp and "not your password" in otp
    # No step count: users without a second factor see one page, step-up shows more than two.
    assert not any("of 2" in v for v in texts.values())
    install = (ROOT / "install.sh").read_text(encoding="utf-8")
    gaictl = (ROOT / "bin" / "gaictl").read_text(encoding="utf-8")
    assert 'kc_ensure_login_texts "$token"' in install
    reset = re.search(r"cmd_user_reset\(\) \{(.*?)\n\}", gaictl, re.S)
    assert reset is not None and 'kc_ensure_login_texts "$token"' in reset.group(1)


_LOGIN_TEXTS_HARNESS = r"""
set -Eeuo pipefail
source "$REPO/deploy/lib.sh" >/dev/null 2>&1 || true
set -Eeuo pipefail
GAI_ROOT="$TEST_ROOT"
kc_admin_url() { echo http://kc.test; }
kc_api() { echo "API $2 $3" >> "$LOG"; [[ "$2" == GET ]] && cat "$HAVE"; return 0; }
kc_ensure_login_texts secret-token-123
"""

_FAKE_CURL = r"""#!/bin/bash
body="$(cat)"
hdr=""
for a in "$@"; do [[ -r "$a" && "$a" == /dev/fd/* ]] && hdr="$(cat "$a")"; done
printf 'CURL argv=%s\nCURL body=%s\nCURL hdr=%s\n' "$*" "$body" "$hdr" >> "$LOG"
[[ -n "${CURL_FAIL:-}" ]] && exit 22
exit 0
"""


def _run_login_texts(tmp_path: pathlib.Path, realm: str | None, have: str = "{}", curl_fail: bool = False):
    import os

    root = tmp_path / "root"
    (root / "deploy" / "keycloak").mkdir(parents=True)
    if realm is not None:
        (root / "deploy" / "keycloak" / "gai-realm.json").write_text(realm, encoding="utf-8")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    curl = bindir / "curl"
    curl.write_text(_FAKE_CURL, encoding="utf-8")
    curl.chmod(0o755)
    (tmp_path / "have.json").write_text(have, encoding="utf-8")
    log = tmp_path / "log.txt"
    log.write_text("", encoding="utf-8")
    env = {
        **os.environ,
        "PATH": f"{bindir}:{os.environ['PATH']}",
        "REPO": str(ROOT),
        "TEST_ROOT": str(root),
        "LOG": str(log),
        "HAVE": str(tmp_path / "have.json"),
    }
    if curl_fail:
        env["CURL_FAIL"] = "1"
    proc = subprocess.run(
        ["bash", "-c", _LOGIN_TEXTS_HARNESS],
        env=env, capture_output=True, text=True, timeout=60, check=False,
    )
    return proc.returncode, log.read_text(encoding="utf-8")


def test_kc_ensure_login_texts_sets_removes_and_keeps_special_characters(tmp_path: pathlib.Path) -> None:
    import json

    value = 'Tab\there "quoted" back\\slash'
    realm = json.dumps({"localizationTexts": {"en": {"loginOtpOneTime": value}}})
    have = json.dumps({"loginAccountTitle": "Step 1 of 2: old wording", "loginOtpOneTime": "old"})
    rc, log = _run_login_texts(tmp_path, realm, have)
    assert rc == 0, log
    assert "API DELETE /admin/realms/gai/localization/en/loginAccountTitle" in log
    assert "DELETE /admin/realms/gai/localization/en/loginOtpOneTime" not in log
    assert "-X PUT" in log and "http://kc.test/admin/realms/gai/localization/en/loginOtpOneTime" in log
    assert f"CURL body={value}" in log, log
    argv_lines = [line for line in log.splitlines() if line.startswith("CURL argv=")]
    assert argv_lines and all("secret-token-123" not in line for line in argv_lines), "token in argv"


def test_kc_ensure_login_texts_fails_on_bad_realm_file_or_refused_put(tmp_path: pathlib.Path) -> None:
    import json

    rc, _ = _run_login_texts(tmp_path / "missing", None)
    assert rc != 0, "a missing realm file must not look like success"
    rc, _ = _run_login_texts(tmp_path / "corrupt", "{not json")
    assert rc != 0
    rc, _ = _run_login_texts(tmp_path / "bad-type", json.dumps({"localizationTexts": {"en": ["x"]}}))
    assert rc != 0
    realm = json.dumps({"localizationTexts": {"en": {"loginOtpOneTime": "x"}}})
    rc, _ = _run_login_texts(tmp_path / "refused", realm, curl_fail=True)
    assert rc != 0, "a refused PUT must be reported"


def test_kc_ensure_login_texts_is_a_no_op_without_texts(tmp_path: pathlib.Path) -> None:
    import json

    rc, log = _run_login_texts(tmp_path, json.dumps({"realm": "gai"}), "{}")
    assert rc == 0, log
    assert "CURL" not in log and "DELETE" not in log

