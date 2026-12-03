# 12 – Run the CI checks on your own machine (self-hosted runner)

Every pull request runs about 16 automated checks on GitHub Actions: unit tests, database tests, the
portal's browser tests, a full GAI stack in containers, a restore drill, a load test and security scans.
On a **private** repository GitHub charges these minutes against a monthly allowance; once it runs out,
checks stop and nothing can be merged safely.

A **self-hosted runner** is GitHub's small agent program installed on a machine you own. GitHub sends the
checks to it instead of its own machines, and those minutes are free. Pull requests, check results and
merging all stay on GitHub exactly as before.

This guide sets up one runner VM, switches CI to it with one repository setting, and shows how to switch
back.

> **Read this first: never attach a runner while the repository is public.**
> On a public repository anyone can open a pull request from their own copy (a fork) and change the
> workflow file, so their code would run on your VM, inside your network. Make the repository private
> **before** step 4. GitHub gives the same warning in its own documentation.

**Time needed:** about one hour, most of it waiting for downloads.

## What you need

| Item | Value | Why |
| --- | --- | --- |
| A new VM | Ubuntu 24.04 LTS server, 8 vCPU, 32 GB RAM, 200 GB disk | The heaviest check starts a full GAI stack (Postgres, Keycloak, NetBox, Temporal, the portal) |
| Network | Outbound HTTPS to the internet (github.com, Docker Hub, ghcr.io, mcr.microsoft.com, pypi.org, registry.npmjs.org). No inbound ports. | The runner connects out to GitHub; GitHub never connects in |
| Purpose | Dedicated to CI only | Jobs control Docker on this VM, which is the same as full admin rights. Do **not** use the lab VM that runs GAI, and keep no secrets or production data on it |
| GitHub access | Admin rights on the repository | To make it private, register the runner and set the variable |

**One runner per VM.** Some checks use fixed local ports (for example two jobs both use port 5432 for a
test database), so two runners on the same VM would clash. One runner runs the checks one after another: a
full run takes roughly 60–90 minutes instead of about 25. If that is too slow, build a second VM the same
way: GitHub spreads jobs across all idle runners with the same label.

## Step 1: Prepare the VM

Log in to the new VM with SSH as your normal admin user. Every command below is run on the VM.

**Update the system** (installs security fixes; takes a few minutes):

```bash
sudo apt-get update && sudo apt-get -y upgrade
```

Expected output ends with a summary such as `0 upgraded, 0 newly installed` on a second run. If it
fails with `Could not resolve host`, the VM has no internet access: fix DNS or the proxy first.

**Install the tools the checks call directly** (`git` to fetch code, `curl` and `jq` for scripts,
`shellcheck` for the installer check, `unzip` for the runner download):

```bash
sudo apt-get install -y git curl jq shellcheck unzip ca-certificates
```

Check: `shellcheck --version` prints a version line.

## Step 2: Install Docker Engine

The checks start many containers. Install Docker from Docker's own package source (the Ubuntu
`docker.io` package is older and lacks the `docker compose` plugin the checks need):

```bash
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] \
https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" \
  | sudo tee /etc/apt/sources.list.d/docker.list >/dev/null
sudo apt-get update
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
```

What these do: the first three lines download Docker's signing key so `apt` can check the packages are
genuine; `echo ... | sudo tee` adds Docker's package source; the last two lines install Docker Engine,
the build plugin and the Compose plugin.

Check:

```bash
sudo docker run --rm hello-world
docker compose version
```

Expected: `Hello from Docker!` and `Docker Compose version v2...`. If `hello-world` cannot be pulled,
the VM cannot reach Docker Hub: check the firewall or proxy.

## Step 3: Create the runner user

The runner runs as its own user, `gha`, which may use Docker but has no password and no general `sudo`:

```bash
sudo adduser --disabled-password --gecos "GitHub Actions runner" gha
sudo usermod -aG docker gha
```

`adduser` creates the user and its home folder `/home/gha`; `usermod -aG docker` lets it run
containers.

The checks install `shellcheck` with `sudo` only when it is missing. You installed it in step 1, so the
runner never needs `sudo` for that. Nothing else in CI uses `sudo`.

Check that the user can reach Docker:

```bash
sudo -iu gha docker ps
```

Expected: an empty table header (`CONTAINER ID   IMAGE ...`). If you see `permission denied ... docker.sock`,
run the `usermod` line again and repeat the check.

## Step 4: Make the repository private

On github.com open the repository, then **Settings → General**, scroll to **Danger Zone**, click
**Change visibility → Change to private**, and confirm.

Checks keep running on GitHub's machines until step 6, so this does not break anything yet. If GitHub's
minutes run out before you finish, checks wait; that is fine.

## Step 5: Register the runner

1. On github.com open the repository, then **Settings → Actions → Runners → New self-hosted runner**.
2. Choose **Linux** and **x64**. GitHub shows a short list of commands, including a **token** that is valid
   for one hour. Keep that page open; never paste the token into a file, a chat or the repository.
3. On the VM, switch to the runner user and make a folder:

   ```bash
   sudo -iu gha
   mkdir actions-runner && cd actions-runner
   ```

4. Copy the **Download** commands from the GitHub page and run them (they `curl` a `.tar.gz` file, check its
   SHA-256 and unpack it). Use the exact version GitHub shows.
5. Configure it. Use the URL and token from the GitHub page, and add the label and name shown here:

   ```bash
   ./config.sh --url https://github.com/OWNER/REPO --token PASTE_TOKEN_HERE \
     --labels gai-ci --name gai-ci-1 --work _work --unattended
   ```

   `--labels gai-ci` is the name CI will ask for in step 6; `--name` is just what you see in GitHub.
   Expected output ends with `Settings Saved.` If it says the token is invalid or expired, refresh the
   GitHub page to get a new token and run the command again.

6. Leave the `gha` shell (`exit`), then install the runner as a service so it starts with the VM:

   ```bash
   cd /home/gha/actions-runner
   sudo ./svc.sh install gha
   sudo ./svc.sh start
   sudo ./svc.sh status
   ```

   Expected: `active (running)`. In GitHub, **Settings → Actions → Runners** now lists `gai-ci-1` as
   **Idle**.

## Step 6: Switch CI to the runner

Every CI job reads its machine from one repository variable, `GAI_CI_RUNNER`. When the variable is not set,
jobs use GitHub's `ubuntu-24.04` machines.

1. On github.com: **Settings → Secrets and variables → Actions → Variables tab → New repository variable**.
2. Name: `GAI_CI_RUNNER`. Value: `gai-ci`. Click **Add variable**.

Test it: open any open pull request and push a commit, or run the checks by hand from your own computer:

```bash
gh workflow run ci.yml --ref main
gh run list --workflow ci.yml --limit 1
```

Open the run in the browser: each job's log starts with `Runner name: 'gai-ci-1'`. On the VM,
`docker ps` shows the test containers while jobs run.

## Switch back to GitHub's machines

Delete the `GAI_CI_RUNNER` variable (**Settings → Secrets and variables → Actions → Variables**). The next
run uses GitHub's machines again. Do this, for example, while the runner VM is down for maintenance;
otherwise jobs wait in the queue until a runner with the `gai-ci` label comes back.

## Keep it healthy

**Free disk space every week.** Test images and build caches pile up. As your admin user:

```bash
echo '0 3 * * 0 root docker system prune -af --filter "until=168h" >/dev/null 2>&1' \
  | sudo tee /etc/cron.d/gai-ci-prune
```

This removes Docker images, containers and build cache older than seven days every Sunday at 03:00.
Check free space any time with `df -h /`; keep at least 50 GB free.

**Updates.** The runner program updates itself. Keep Ubuntu and Docker patched with
`sudo apt-get update && sudo apt-get -y upgrade` once a month, when no checks are running.

**Remove the runner** (for example before deleting the VM): GitHub **Settings → Actions → Runners →
gai-ci-1 → Remove** shows a removal command with a token; on the VM run `sudo ./svc.sh stop`,
`sudo ./svc.sh uninstall`, then that command as `gha`.

## Troubleshooting

| What you see | What it means | What to do |
| --- | --- | --- |
| Jobs stay at **Waiting for a runner to pick up this job** | No idle runner with the `gai-ci` label | In GitHub check the runner is **Idle**, not **Offline**. On the VM: `sudo ./svc.sh status` in `/home/gha/actions-runner`; start it with `sudo ./svc.sh start`. Check the variable value is exactly `gai-ci` |
| Runner shows **Offline** | The service stopped or the VM lost internet | `sudo journalctl -u 'actions.runner.*' -n 50` shows why. Fix the network, then `sudo ./svc.sh start` |
| A job fails with `port is already allocated` or `address already in use` | Containers left over from a cancelled job | `docker ps -a`, then `docker rm -f NAME` for the old test containers (names start with `gai-ci`, `gai-e2e`, `gai-restore` or `gai-qa`). Re-run the job |
| `permission denied while trying to connect to the Docker daemon socket` | `gha` is not in the `docker` group, or the service started before you added it | `sudo usermod -aG docker gha`, then `sudo ./svc.sh stop && sudo ./svc.sh start` |
| `no space left on device` | Disk full of images and caches | `docker system prune -af`, then check `df -h /`. Grow the disk if it fills again within a week |
| A job fails only on the runner, not on GitHub | Something is missing from the VM | Read the failing step's log. Delete the `GAI_CI_RUNNER` variable to confirm the check passes on GitHub, then install the missing tool on the VM |
| Very slow runs | One runner runs the checks one after another | Expected (60–90 minutes for a full run). Add a second VM with the same steps and `--name gai-ci-2` |
