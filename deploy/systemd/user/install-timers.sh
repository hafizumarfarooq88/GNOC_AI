#!/usr/bin/env bash
# Install (or update) GAI's timers for the current user (lab VM, working from a checkout with its
# own .venv): the FCR inbox every minute and the NetBox sync every 30 minutes. Safe to run again.
# No sudo needed; to keep the timers running after you log out, run once:
#   sudo loginctl enable-linger "$USER"
# On a server installed with install.sh, the system timers do this instead (how-to 07).
#   deploy/systemd/user/install-timers.sh [--env ~/.config/gai/lab.env]
#   deploy/systemd/user/install-timers.sh --remove
set -Eeuo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
env_file="${HOME}/.config/gai/lab.env"
units_dir="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
timers=(gai-fcr-inbox gai-netbox-sync)
# The audit-log check needs root (the stack secrets), so it runs only as the system timer
# (sudo gaictl audit-verify). Older versions of this script installed it for the user too.
retired=(gai-audit-chain-verify)

case "${1:-}" in
  --env) env_file="$2" ;;
  --remove)
    for t in "${timers[@]}" "${retired[@]}"; do
      systemctl --user disable --now "$t.timer" 2>/dev/null || true
      rm -f "$units_dir/$t.service" "$units_dir/$t.timer"
    done
    systemctl --user daemon-reload
    echo "GAI timers removed."
    exit 0 ;;
  "") ;;
  *) echo "Unknown option: $1" >&2; exit 2 ;;
esac

[[ -r "$env_file" ]] || { echo "Cannot read $env_file (the credentials file)" >&2; exit 2; }
[[ -x "$repo/.venv/bin/python" ]] || { echo "No virtual environment at $repo/.venv" >&2; exit 2; }
mkdir -p "$units_dir"
for t in "${retired[@]}"; do
  systemctl --user disable --now "$t.timer" 2>/dev/null || true
  rm -f "$units_dir/$t.service" "$units_dir/$t.timer"
done
for t in "${timers[@]}"; do
  # The service is this user's own; the timer (when it runs) is the one the system install uses.
  sed -e "s|@GAI_REPO@|$repo|g" -e "s|@GAI_ENV@|$env_file|g" "$here/$t.service" > "$units_dir/$t.service"
  cp "$here/../$t.timer" "$units_dir/$t.timer"
done
systemctl --user daemon-reload
for t in "${timers[@]}"; do
  systemctl --user enable --now "$t.timer"
done
systemctl --user list-timers 'gai-*' --no-pager
if [[ "$(loginctl show-user "$USER" -p Linger --value 2>/dev/null)" != "yes" ]]; then
  echo
  echo "The timers stop when you log out. To keep them running, run once:"
  echo "  sudo loginctl enable-linger $USER"
fi
