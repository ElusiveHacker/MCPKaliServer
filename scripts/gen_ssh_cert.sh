#!/usr/bin/env bash
# =============================================================================
# Generate an SSH CA, a client key, and a signed OpenSSH *user certificate*
# for authenticating the MCP server to the Kali host with certificate auth.
#
# Usage:
#   scripts/gen_ssh_cert.sh [PRINCIPAL] [OUTDIR]
#     PRINCIPAL  remote username the cert is valid for (default: kali)
#     OUTDIR     output directory (default: ./ssh-certs)
#
# After running:
#   * Install the CA public key on the Kali host so it trusts certs it signed:
#       echo "@cert-authority *  $(cat OUTDIR/ssh_ca.pub)" | sudo tee -a /etc/ssh/ssh_known_hosts   # (host trust)
#     For USER cert auth, add to /etc/ssh/sshd_config on Kali:
#       TrustedUserCAKeys /etc/ssh/mcp_user_ca.pub
#     ...where /etc/ssh/mcp_user_ca.pub is OUTDIR/ssh_ca.pub, then: systemctl restart ssh
#   * Point the MCP config at the client key + certificate:
#       ssh.private_key: OUTDIR/id_ed25519
#       ssh.certificate: OUTDIR/id_ed25519-cert.pub
# =============================================================================
set -euo pipefail

PRINCIPAL="${1:-kali}"
OUTDIR="${2:-./ssh-certs}"
VALID="${VALID:-+52w}"   # certificate validity window

mkdir -p "$OUTDIR"
cd "$OUTDIR"

echo "[*] Generating SSH CA key (ssh_ca)"
[ -f ssh_ca ] || ssh-keygen -t ed25519 -f ssh_ca -N "" -C "mcp-kali-ssh-ca"

echo "[*] Generating client key (id_ed25519)"
[ -f id_ed25519 ] || ssh-keygen -t ed25519 -f id_ed25519 -N "" -C "mcp-kali-client"

echo "[*] Signing client key -> user certificate (principal: $PRINCIPAL, valid: $VALID)"
ssh-keygen -s ssh_ca -I "mcp-kali-client" -n "$PRINCIPAL" -V "$VALID" id_ed25519.pub

echo
echo "[✓] Created in $OUTDIR:"
echo "    ssh_ca              (CA private key - keep secret / offline)"
echo "    ssh_ca.pub          (CA public key - install on Kali as TrustedUserCAKeys)"
echo "    id_ed25519          (client private key -> ssh.private_key)"
echo "    id_ed25519-cert.pub (signed certificate  -> ssh.certificate)"
echo
echo "On the Kali host, enable user-certificate auth:"
echo "    sudo cp ssh_ca.pub /etc/ssh/mcp_user_ca.pub"
echo "    echo 'TrustedUserCAKeys /etc/ssh/mcp_user_ca.pub' | sudo tee -a /etc/ssh/sshd_config"
echo "    sudo systemctl restart ssh"
echo
echo "Verify the certificate:  ssh-keygen -Lf id_ed25519-cert.pub"
