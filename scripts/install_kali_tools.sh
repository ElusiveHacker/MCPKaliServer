#!/usr/bin/env bash
# =============================================================================
# Install the pentest tooling the MCP Kali Server drives.
# RUN THIS ON THE KALI HOST (as root / with sudo).
#
#   sudo bash install_kali_tools.sh
#
# On Kali most of these ship in the repos; this script also installs the Go- and
# pip-based tools that may be missing, plus the cloud tooling (ScoutSuite, Pacu,
# cloud_enum). Safe to re-run.
# =============================================================================
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "[!] Please run as root (sudo bash $0)." >&2
  exit 1
fi

echo "[*] Updating apt and installing repo packages..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y --no-install-recommends \
  nmap dnsutils dnsrecon whois nikto whatweb ffuf feroxbuster gobuster \
  sqlmap hydra commix wpscan enum4linux-ng seclists sslscan testssl.sh \
  metasploit-framework theharvester python3-pip pipx golang-go git curl jq \
  || echo "[!] Some apt packages were unavailable; continuing."

# --- Go-based tools (ProjectDiscovery et al.) --------------------------------
export GOBIN=/usr/local/bin
echo "[*] Installing Go-based tools into $GOBIN ..."
GO_TOOLS=(
  "github.com/projectdiscovery/httpx/cmd/httpx@latest"
  "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
  "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
  "github.com/projectdiscovery/katana/cmd/katana@latest"
  "github.com/lc/gau/v2/cmd/gau@latest"
)
for t in "${GO_TOOLS[@]}"; do
  echo "    - $t"
  GOBIN="$GOBIN" go install "$t" 2>/dev/null || echo "      [!] failed: $t"
done

echo "[*] Updating nuclei templates..."
nuclei -update-templates >/dev/null 2>&1 || true

# --- pipx / pip cloud + web tooling ------------------------------------------
echo "[*] Installing cloud tooling (ScoutSuite, Pacu) and arjun via pipx..."
pipx ensurepath >/dev/null 2>&1 || true
PIPX_TOOLS=(scoutsuite pacu arjun)
for t in "${PIPX_TOOLS[@]}"; do
  echo "    - $t"
  pipx install "$t" 2>/dev/null || pip install --break-system-packages "$t" 2>/dev/null \
    || echo "      [!] failed: $t"
done
# ScoutSuite's CLI entry point is `scout`
command -v scout >/dev/null 2>&1 || ln -sf "$(command -v scoutsuite 2>/dev/null || true)" /usr/local/bin/scout 2>/dev/null || true

# --- cloud_enum (Rhino-style asset discovery) --------------------------------
if ! command -v cloud_enum >/dev/null 2>&1; then
  echo "[*] Installing cloud_enum..."
  git clone --depth 1 https://github.com/initstring/cloud_enum /opt/cloud_enum 2>/dev/null || true
  if [ -f /opt/cloud_enum/cloud_enum.py ]; then
    pip install --break-system-packages -r /opt/cloud_enum/requirements.txt 2>/dev/null || true
    cat > /usr/local/bin/cloud_enum <<'WRAP'
#!/usr/bin/env bash
exec python3 /opt/cloud_enum/cloud_enum.py "$@"
WRAP
    chmod +x /usr/local/bin/cloud_enum
  fi
fi

# --- awscli for cloud exploitation -------------------------------------------
command -v aws >/dev/null 2>&1 || apt-get install -y awscli 2>/dev/null || pip install --break-system-packages awscli 2>/dev/null || true

echo
echo "[✓] Done. Verify from the MCP server with the list_available_tools tool,"
echo "    or on the box:  for t in nmap nuclei httpx subfinder ffuf sqlmap scout pacu cloud_enum aws; do command -v \$t || echo \"MISSING \$t\"; done"
