#!/usr/bin/env bash
# =============================================================================
# Generate a private CA plus server and client certificates for running the
# MCP Kali Server over the streamable-http transport with mutual TLS (mTLS).
#
# Usage:
#   scripts/gen_mtls_certs.sh [SERVER_CN] [OUTDIR]
#     SERVER_CN  hostname/IP clients will connect to (default: localhost)
#     OUTDIR     output directory (default: ./certs)
#
# Wire the results into config.yaml (http section):
#     transport: streamable-http
#     http:
#       tls_cert: certs/server.crt
#       tls_key:  certs/server.key
#       tls_client_ca: certs/ca.crt     # presence => require client certs (mTLS)
#
# The MCP client then presents certs/client.crt + certs/client.key.
# =============================================================================
set -euo pipefail

SERVER_CN="${1:-localhost}"
OUTDIR="${2:-./certs}"
DAYS="${DAYS:-825}"

mkdir -p "$OUTDIR"
cd "$OUTDIR"

echo "[*] Creating CA"
openssl genrsa -out ca.key 4096 2>/dev/null
openssl req -x509 -new -nodes -key ca.key -sha256 -days "$DAYS" \
  -subj "/CN=MCP-Kali-Local-CA" -out ca.crt

gen_cert() {  # name  CN  extfile
  local name="$1" cn="$2" ext="$3"
  openssl genrsa -out "${name}.key" 2048 2>/dev/null
  openssl req -new -key "${name}.key" -subj "/CN=${cn}" -out "${name}.csr"
  openssl x509 -req -in "${name}.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out "${name}.crt" -days "$DAYS" -sha256 -extfile "$ext"
  rm -f "${name}.csr"
}

echo "[*] Creating server certificate (CN=$SERVER_CN)"
cat > server.ext <<EOF
subjectAltName = DNS:${SERVER_CN}, DNS:localhost, IP:127.0.0.1
extendedKeyUsage = serverAuth
EOF
gen_cert server "$SERVER_CN" server.ext

echo "[*] Creating client certificate (CN=mcp-client)"
cat > client.ext <<EOF
extendedKeyUsage = clientAuth
EOF
gen_cert client "mcp-client" client.ext

rm -f server.ext client.ext ca.srl
chmod 600 ./*.key

echo
echo "[✓] Created in $OUTDIR:"
echo "    ca.crt / ca.key          private CA"
echo "    server.crt / server.key  MCP server TLS identity  -> http.tls_cert / http.tls_key"
echo "    client.crt / client.key  MCP client identity      -> present from the client"
echo "    (set http.tls_client_ca: $OUTDIR/ca.crt to REQUIRE client certs = mTLS)"
echo
echo "Test with curl:"
echo "    curl --cacert $OUTDIR/ca.crt --cert $OUTDIR/client.crt --key $OUTDIR/client.key https://$SERVER_CN:8000/mcp"
