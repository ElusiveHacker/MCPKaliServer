#!/usr/bin/env bash
# =============================================================================
# MCP Kali Server - installer (run on the machine that will RUN the MCP server,
# i.e. your control host / laptop - NOT necessarily the Kali box).
#
# Creates a virtualenv, installs the package and drops a config.yaml you edit.
# =============================================================================
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"

PYTHON="${PYTHON:-python3}"
VENV="${VENV:-.venv}"

echo "[*] MCP Kali Server installer"
echo "[*] Repo: $HERE"

# --- Python version check ----------------------------------------------------
if ! command -v "$PYTHON" >/dev/null 2>&1; then
  echo "[!] $PYTHON not found. Install Python 3.10+ and re-run." >&2
  exit 1
fi
PYV="$("$PYTHON" -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
echo "[*] Using $PYTHON ($PYV)"

# --- Virtualenv --------------------------------------------------------------
if [ ! -d "$VENV" ]; then
  echo "[*] Creating virtualenv in $VENV"
  "$PYTHON" -m venv "$VENV"
fi
# shellcheck disable=SC1091
source "$VENV/bin/activate"

echo "[*] Upgrading pip and installing the package"
pip install --upgrade pip >/dev/null
pip install -e .

# --- Config bootstrap --------------------------------------------------------
if [ ! -f config.yaml ]; then
  cp config.example.yaml config.yaml
  echo "[+] Created config.yaml from the example - EDIT IT before starting."
else
  echo "[=] config.yaml already exists; leaving it untouched."
fi

cat <<EOF

[✓] Installed.

Next steps:
  1. Edit config.yaml (SSH host/user, key or certificate, known_hosts, scope).
     Secrets can instead be provided via environment variables - see .env.example.
  2. Set up SSH auth to the Kali host:
       - key + certificate:  scripts/gen_ssh_cert.sh   (see README)
       - or just a key:       ssh-copy-id to the Kali box
  3. (Optional) Install the pentest tooling ON the Kali box:
       scp scripts/install_kali_tools.sh kali@<host>: && ssh kali@<host> 'sudo bash install_kali_tools.sh'
  4. Test:
       source $VENV/bin/activate
       mcp-kali-server --config config.yaml --transport stdio
     Then wire it into your MCP client (see README: "Connecting a client").

To activate the venv later:  source $VENV/bin/activate
EOF
