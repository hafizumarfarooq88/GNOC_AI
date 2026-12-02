# Security Fix Plan — Strict Device SSH Host Key Verification (WP-20 T7c Finding X1)

Branch: `fix/ssh-host-keys`
Source finding: `docs/qa/audits/WP-20-T07c.md` (Finding X1)
Schema changes: None.

## 1. Problem

Every device SSH login via Netmiko (`gai/drivers/ssh.py` `NetmikoTransport.connect` and
`gai/asa/session.py` `AsaSession.__enter__`) currently uses Netmiko's default `ssh_strict=False`,
which configures Paramiko `AutoAddPolicy` internally and accepts any SSH host key. A spoofed
management IP address could accept GAI's device credentials without failing verification.

## 2. Deliverables & Design

1. **`gai/sshkeys.py` (pre-login host-key verification + TOFU/strict):**
   - Environment configuration:
     - `GAI_SSH_HOST_KEY_MODE` (default `"tofu"`; only `"tofu"` or `"strict"` accepted; any other
       value raises `SshHostKeyConfigError`, a `ValueError` subclass).
     - `GAI_SSH_KNOWN_HOSTS` (default `/var/lib/gai-jobs/ssh/known_hosts`).
   - `verify_host_key(host, port=22, *, known_hosts=None, mode=None, timeout=15.0) -> str`:
     - Runs **before** any login/authentication.
     - Formats OpenSSH `known_hosts` lookup name: `"host"` when `port == 22`, `"[host]:port"`
       otherwise.
     - Loads existing `paramiko.HostKeys` (supporting plain and hashed `|1|...` entries) if
       `known_hosts` exists, and prefers matching key types during KEX.
     - Opens `paramiko.Transport` to `(host, port)` without authenticating (using a socket with
       `timeout` when using real `paramiko.Transport`, and `paramiko.Transport((host, port))` when
       patched in tests), calls `start_client(timeout=timeout)`, checks
       `get_remote_server_key()` (raising `TimeoutError` if handshake timed out without a key),
       and always closes the transport.
     - Compares the server key against any entry matching the host in `known_hosts`:
       - **Present and equal:** returns the `SHA256:...` fingerprint.
       - **Present and different (including when any other key type is recorded for that host):**
         raises `HostKeyChangedError` naming host, port, the new `SHA256:...` fingerprint, and
         operator remediation (`gaictl ssh-key-forget`).
       - **Not present:**
         - `mode == "strict"`: raises `UnknownHostKeyError` naming host, port, the new
           `SHA256:...` fingerprint, `known_hosts`, and what to do.
         - `mode == "tofu"`: creates parent directory with `0700` if absent (preserving existing
           `2770` jobs group directory), opens `known_hosts` with `0600` (`os.open(..., 0o600)` +
           `os.fchmod`), acquires an exclusive `fcntl.flock(..., fcntl.LOCK_EX)`, re-reads
           `known_hosts` under the lock (so concurrent threads/processes never duplicate or
           overwrite), appends `"<name> <type> <base64>\n"`, logs a `WARNING` with the `SHA256:...`
           fingerprint, and returns.

2. **Netmiko enforcement (`gai/drivers/ssh.py`, `gai/asa/session.py`):**
   - Call `verify_host_key(...)` **before** `netmiko.ConnectHandler(**params)` in both
     `NetmikoTransport.connect()` and `AsaSession.__enter__()`.
   - Pass `ssh_strict=True`, `system_host_keys=False`, `alt_host_keys=True`, and
     `alt_key_file=str(known_hosts)` in `params` to `netmiko.ConnectHandler`.
   - `ReplaySession` and `ReplayDriver` (offline replay mode) perform no host-key work.
   - Preserve existing driver/session exception boundaries (`DriverConnectionError` /
     `DriverTimeoutError` in `NetmikoTransport`; `AsaError` in `AsaSession`), scrubbing any
     credentials and never calling `netmiko.ConnectHandler` when host-key verification fails.

3. **Repository guard (`tests/guards/test_ssh_host_keys.py`):**
   - Keep `tests/guards/test_sftp_host_keys.py` intact.
   - AST guard over `gai/` and `scripts/` ensuring every `netmiko.ConnectHandler` /
     `ConnectHandler` call site passes `ssh_strict=True`, `system_host_keys=False`,
     `alt_host_keys=True`, and `alt_key_file`, and calls `verify_host_key(...)` earlier in the
     same function, plus planted-problem self-tests.

4. **Deployment (`install.sh`, `deploy/lib.sh`, `deploy/compose/docker-compose.yml`, `gai.env.example`):**
   - `install.sh` creates `$GAI_JOBS/ssh` with mode `2770` and group `$GAI_JOBS_GROUP`
     idempotently in both `setup_services` and `setup_automation`.
   - `deploy/lib.sh` defaults `GAI_SSH_HOST_KEY_MODE` (`tofu`) and `GAI_SSH_KNOWN_HOSTS`
     (`/var/lib/gai-jobs/ssh/known_hosts`) and renders them into `/run/gai/stack.env` and the
     bootstrap env.
   - `deploy/compose/docker-compose.yml` mounts `${GAI_JOBS:-/var/lib/gai-jobs}/ssh:/var/lib/gai-jobs/ssh`
     read-write into `worker` and passes `GAI_SSH_KNOWN_HOSTS` and `GAI_SSH_HOST_KEY_MODE`
     (`gai-recorder` only tails `runs-spool` and never connects to devices).
   - `gai.env.example` documents both variables.

5. **CLI (`bin/gaictl`):**
   - Add `gaictl ssh-keys` (root-only): lists recorded hosts and `SHA256:...` fingerprints via
     `ssh-keygen -l -f` (or prints a plain message when empty/missing; no secrets).
   - Add `gaictl ssh-key-forget <host> [port]` (root-only): validates host and optional port
     (default `22`), formats `host` or `[host]:port`, removes the entry with `ssh-keygen -R`,
     cleans up `.old`, and keeps `0600` permissions.
   - Update `bin/gaictl` header help and `usage()` line range.

6. **Documentation (`docs/how-to/08-operate-the-portal.md`, `docs/how-to/01-deploy-gai-on-a-new-vm.md`):**
   - Add **Part R: Device SSH host keys** to `08-operate-the-portal.md`: plain explanation of
     `tofu` vs `strict`, listing and comparing recorded fingerprints against device consoles
     (`show crypto key mypubkey rsa` on ASA/IOS, `show ssh key` on NX-OS), switching to
     `strict` for production, explaining `HostKeyChangedError` and exact steps after a planned
     device replacement (`gaictl ssh-key-forget`), expected output, and failure handling.
   - Document `GAI_SSH_HOST_KEY_MODE` and `GAI_SSH_KNOWN_HOSTS` in `01-deploy-gai-on-a-new-vm.md`
     Part C1 (`gai.env` settings table).

7. **Tests (written first):**
   - `tests/guards/test_ssh_host_keys.py`: repo guard + planted-problem self-tests.
   - `tests/unit/test_sshkeys.py`: match, mismatch (same and different key type), unknown+strict,
     unknown+tofu records `0600` and matches on second call, non-22 `[host]:port` naming, hashed
     `|1|...` `known_hosts` entry, concurrent `tofu` writes from two threads produce a valid
     single-entry file, invalid `GAI_SSH_HOST_KEY_MODE` refused, `NetmikoTransport.connect` and
     `AsaSession.__enter__` never call `netmiko.ConnectHandler` when verification fails,
     `ReplaySession` does no host-key work, and driver/Netmiko param assertions.
   - Update existing unit tests that patch `netmiko.ConnectHandler` (`tests/unit/test_drivers_base.py`,
     `tests/unit/test_onyx_driver.py`, `tests/unit/test_record.py`) so offline fakes mock
     `verify_host_key` and verify strict Netmiko params.
   - Extend `tests/unit/test_gaictl_cli.py` and `tests/unit/test_portal_stack_config.py` for
     `gaictl ssh-keys`, `gaictl ssh-key-forget`, `install.sh`, `docker-compose.yml`, and
     `gai.env.example`.
