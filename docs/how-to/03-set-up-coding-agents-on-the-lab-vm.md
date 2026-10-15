# How to set up the coding agents on the lab VM

This sets up **Antigravity CLI** (the builder) and **Claude Code CLI** on the **lab VM**, together
with the tools they need to build and test GAI. Follow it top to bottom. Every command is explained.

| | |
| --- | --- |
| **Applies to** | Lab VM only. **Never** install coding agents on the office/production GAI VM. |
| **Time needed** | About 30 minutes |
| **You need** | SSH access with `sudo`, a GitHub account with access to GNOC_AI, a Claude account (Pro, Max, Team or Enterprise) and a Google account for Antigravity |
| **Last updated** | 2026-10-15 |

**What gets installed, and what doesn't**

| Tool | Why | Installed how |
| --- | --- | --- |
| git, curl, gnupg, ca-certificates | Download code and tools, verify signatures | apt |
| Python 3.12, venv, pip, build tools | GAI is Python; each clone gets its own virtual environment | apt (3.12 ships with Ubuntu 24.04) |
| shellcheck, jq, ripgrep | QA gate G5, JSON handling, fast code search for the agents | apt |
| tmux | Keeps an agent session running if your SSH connection drops | apt |
| GitHub CLI (`gh`) | Agents open pull requests; you review them | GitHub's apt repository |
| Claude Code (`claude`) | Native binary | Anthropic's installer |
| Antigravity CLI (`agy`) | Native binary | Google's installer |
| Docker | **Already installed** by `install.sh` | — |
| **Node.js / npm** | **Not needed.** Both CLIs are standalone binaries. | — |

pytest, ruff and mypy are installed inside the project's virtual environment (Part E), not system-wide,
so their versions match CI.

**Conventions:** `<something>` means "replace with your own value". Lines starting with `#` are comments.

---

## Part A: Install system packages

Run as your normal admin user (the one that installed GAI).

```bash
sudo apt-get update
sudo apt-get install -y git curl ca-certificates gnupg jq ripgrep shellcheck tmux unzip \
  python3 python3-venv python3-pip python3-dev build-essential
```

- **Purpose:** installs every system tool in the table above in one go.
- **Expected:** ends with your prompt back and no `E:` lines.
- **Check:** `python3 --version` prints `Python 3.12.x`; `shellcheck --version` prints a version.
- **If it fails** with `Could not get lock`: another update is running. Wait two minutes and retry.

### A2. GitHub CLI

```bash
sudo mkdir -p -m 755 /etc/apt/keyrings
curl -fsSL https://cli.github.com/packages/githubcli-archive-keyring.gpg \
  | sudo tee /etc/apt/keyrings/githubcli-archive-keyring.gpg > /dev/null
sudo chmod go+r /etc/apt/keyrings/githubcli-archive-keyring.gpg
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/githubcli-archive-keyring.gpg] https://cli.github.com/packages stable main" \
  | sudo tee /etc/apt/sources.list.d/github-cli.list > /dev/null
sudo apt-get update && sudo apt-get install -y gh
```

- **Purpose:** adds GitHub's signed package source and installs `gh`, the GitHub command line.
- **Line by line:** create a folder for trusted keys; download GitHub's signing key into it; make it
  readable; register GitHub's package source signed by that key; install.
- **Check:** `gh --version` prints a version.

---

## Part B: Create a separate user for the agents

```bash
sudo adduser gaidev
```

- **Purpose:** the agents run as their own user, **without** `sudo` and **without** Docker access.
  They can't touch the installed GAI stack in `/opt/gai`, its secrets in `/etc/gai`, or Docker,
  even by mistake. This is the main safety control on this VM.
- It asks for a password (twice) and optional details; press Enter to skip the details.
- **Do not** run `usermod -aG sudo gaidev` or `usermod -aG docker gaidev`. Membership of the
  `docker` group is equivalent to root.

Lock its password, so nobody can log in as `gaidev` directly (including over SSH):

```bash
sudo passwd -l gaidev
```

- **Purpose:** you never log in as `gaidev`; you switch to it from your own user (below), which
  still works after locking. **Expected:** `passwd: password changed.`

Switch to that user for everything that follows:

```bash
sudo -iu gaidev
```

- **Purpose:** opens a login shell as `gaidev`. The prompt changes to `gaidev@<vm-name>:~$`.
- Type `exit` to return to your own user.

> Without Docker access, the agents run `tools/qa/check.sh --quick`. The database gate (G7)
> runs in GitHub CI on every pull request instead, so nothing is skipped overall.

---

## Part C: Install the two CLIs (as `gaidev`)

### C1. Claude Code

```bash
curl -fsSL https://claude.ai/install.sh | bash
```

- **Purpose:** Anthropic's installer puts `claude` in `~/.local/bin` and keeps it updated.
- **Expected:** no progress bar while it downloads; then a success message.

### C2. Antigravity CLI

```bash
curl -fsSL https://antigravity.google/cli/install.sh | bash
```

- **Purpose:** Google's installer puts `agy` in `~/.local/bin`.

### C3. Put both on the PATH and check

```bash
source ~/.profile
claude --version
agy --version
```

- **Purpose:** Ubuntu adds `~/.local/bin` to your PATH at login; `source ~/.profile` does it now
  without logging out. Each `--version` should print a version number.
- **If** `command not found`: run `echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.bashrc`
  then `source ~/.bashrc`, and check again.
- `claude doctor` prints a health check of the Claude Code install if anything looks wrong.

---

## Part D: Sign in (as `gaidev`)

### D1. GitHub, with a token limited to GNOC_AI

On your laptop, in GitHub: **Settings → Developer settings → Personal access tokens →
Fine-grained tokens → Generate new token**:

- **Repository access:** *Only select repositories* → `GNOC_AI`.
- **Permissions:** Contents *Read and write*, Pull requests *Read and write*, Metadata *Read*.
  Nothing else.
- **Expiration:** 90 days.

Then on the VM:

```bash
gh auth login --hostname github.com --git-protocol https
gh auth setup-git
```

- **Purpose:** stores the token for `gh` and lets `git` use it. Choose **Paste an authentication
  token** and paste it (nothing shows while pasting).
- **Check:** `gh repo view hafizumarfarooq88/GNOC_AI` prints the repo's README.
- Because the token covers only GNOC_AI, the agents can't reach any of your other repositories.

**Protect `main`** (in GitHub, on your laptop): repo **Settings → Rules → Rulesets → New branch
ruleset**, target `main`, tick *Require a pull request before merging* and *Require status checks
to pass* (select the CI checks), and *Block force pushes*. This stops any agent pushing straight
to `main`. On a free GitHub plan, rulesets are not enforced on private repositories; then this rule
lives only in `AGENTS.md`, and you should check each PR's branch name before merging.

### D2. Claude Code

```bash
claude
```

- **Purpose:** first start signs you in. On an SSH session it prints a link: open it in your
  laptop's browser, sign in with your Claude account, and paste the code it shows back into the
  terminal. Then type `/exit`.

### D3. Antigravity

```bash
agy
```

- **Purpose:** first start signs you in. Over SSH it detects there is no browser and prints an
  authorization URL: open it on your laptop, sign in with Google, copy the code, paste it into
  the terminal. Then exit the CLI.
- **If you're asked to sign in again every time** (no desktop keyring on a server), use a Gemini
  API key instead: set `"modelProvider": "gemini"` in `~/.gemini/antigravity-cli/settings.json`
  and add `export GEMINI_API_KEY=<key>` to `~/.bashrc`. The setting is required; the variable
  alone does nothing.

### D4. Let Antigravity work on its own

Antigravity has four permission modes. Use **`always-proceed`**, so it writes files and runs
commands without stopping to ask, and you don't need to sit and watch it:

| Mode | What it does | Use here? |
| --- | --- | --- |
| `request-review` (default) | Asks before every file write, command or network call | No: too many prompts |
| `proceed-in-sandbox` | Runs commands in an isolated container with no access to the local network | No: it couldn't reach the lab FMC and ASA when recording fixtures (WP-01 T2) |
| **`always-proceed`** | Fully autonomous on this VM | **Yes**, because of the limits below |
| `strict` | Read-only unless you approve | No |

Start `agy`, type `/config`, set **Tool Permission** to `always-proceed`, and exit the menu.

**Why this is safe enough on the lab VM:** the limits are on the `gaidev` user, not on the agent's
good behaviour. It has no `sudo`, no Docker and no access to `/opt/gai` or `/etc/gai`, so it
can't touch the installed stack; its GitHub token reaches only GNOC_AI; the lab FMC and ASA
accounts it uses are read-only; and every change still goes through a pull request, CI and
Claude's audit before it merges. The worst it can do is damage its own working copy, which
`git` restores.

**Never** use `always-proceed` (or `--dangerously-skip-permissions`) on any machine that isn't
set up like this, and never on the office VM.

---

## Part E: Get the code and check the tools work (as `gaidev`)

**Two copies of the code, on purpose.** The VM now holds the GNOC_AI code in two places, both
cloned from the same GitHub repository:

| Copy | Owner | What it's for | Which code it holds | How it changes |
| --- | --- | --- | --- | --- |
| `/opt/gai` (guide 01) | root | The **running** GAI stack | Only `main`: reviewed, merged code | You run `cd /opt/gai && sudo git pull && sudo ./install.sh --upgrade` after merges |
| `~/dev/gnoc_ai` (this part) | gaidev | The agents' **workshop** | Work-in-progress branches | The agents edit, test and push branches |

Like a candidate config and the running config: work happens on the candidate, and only reviewed
changes reach the running copy. The agents never work in `/opt/gai`, because switching it to an
unfinished branch would change the code the running stack uses, and `gaidev` has no permission
there anyway. GitHub is what connects them: agents push branches, you merge the PR, then
`/opt/gai` pulls `main`.


```bash
mkdir -p ~/dev && cd ~/dev
git clone https://github.com/hafizumarfarooq88/GNOC_AI.git gnoc_ai
cd gnoc_ai
python3 -m venv .venv
. .venv/bin/activate
pip install --upgrade pip
pip install pytest ruff mypy -r fwexpert/requirements.txt -r deploy/tools/requirements.txt
tools/qa/check.sh --quick
```

- **Purpose:** a working copy for the agents in `~/dev/gnoc_ai`, separate from the installed
  `/opt/gai`; a Python virtual environment (`.venv`) holding the test tools; then the QA gate.
- `. .venv/bin/activate` turns the environment on for this shell: the prompt starts with `(.venv)`.
  Run it again each time you open a new shell in this folder.
- From WP-01 task T1 onwards, `pip install -e ".[dev]"` replaces the long `pip install` line.
- **Expected:** the last line is `RESULT: PASS`. G3, G4 and G7 may show `SKIP` at this stage.
- **If a gate fails:** run `tools/qa/check.sh --quick 2>&1 | tail -40` and send the output in chat.

---

## Part F: Daily use

```bash
sudo -iu gaidev          # from your admin user
tmux new -A -s agents    # start, or reattach to, a session that survives SSH drops
cd ~/dev/gnoc_ai && . .venv/bin/activate
git checkout main && git pull
agy                      # then paste the task's kickoff prompt from the work package
```

- **tmux:** if your connection drops, SSH back in, run `sudo -iu gaidev` then `tmux attach -t agents`.
  Detach on purpose with **Ctrl+B** then **D**.
- One task at a time, as described in `docs/workpackages/README.md`.

---

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `claude: command not found` or `agy: command not found` | `~/.local/bin` not on PATH | Part C3 |
| `gh: authentication required` / `git push` asks for a password | Token missing or expired | Part D1, new token |
| `Permission denied` on `/opt/gai`, `/etc/gai` or Docker | Working as intended: `gaidev` has no access | Do that step as your admin user, not via an agent |
| `check.sh` G5 fails, `shellcheck: not found` | Part A skipped | Run Part A as the admin user |
| Agent asks to run `sudo` or `docker` | Outside its job | Decline. Tell it to follow `AGENTS.md` |
