#!/bin/bash
# generate_certs.sh
# ─────────────────────────────────────────────────────────
# Generates self-signed CA + server + client TLS certificates
# for the MQTT broker (Mosquitto).
#
# Usage:  bash generate_certs.sh
# Output: certs/  directory with all .crt / .key files
# ─────────────────────────────────────────────────────────

set -e

CERTS_DIR="certs"
mkdir -p "$CERTS_DIR"
cd "$CERTS_DIR"

echo ""
echo "═══════════════════════════════════════"
echo "  Generating TLS Certificates for MQTT"
echo "═══════════════════════════════════════"

# ── 1. Certificate Authority (CA) ────────────────────────
echo "[1/4] Generating CA key and certificate..."
openssl genrsa -out ca.key 4096
openssl req -new -x509 -days 3650 -key ca.key -out ca.crt \
  -subj "/C=IN/ST=TamilNadu/L=Chennai/O=DigitalTwinMedical/CN=MedicalCA"

echo "      ✅  CA certificate: ca.crt"

# ── 2. MQTT Broker (Server) certificate ──────────────────
echo "[2/4] Generating broker server certificate..."
openssl genrsa -out server.key 2048
openssl req -new -key server.key -out server.csr \
  -subj "/C=IN/ST=TamilNadu/L=Chennai/O=DigitalTwinMedical/CN=localhost"
openssl x509 -req -days 365 -in server.csr -CA ca.crt -CAkey ca.key \
  -CAcreateserial -out server.crt

echo "      ✅  Server certificate: server.crt"

# ── 3. Client certificate (publisher / subscriber) ───────
echo "[3/4] Generating client certificate..."
openssl genrsa -out client.key 2048
openssl req -new -key client.key -out client.csr \
  -subj "/C=IN/ST=TamilNadu/L=Chennai/O=DigitalTwinMedical/CN=digital-twin-client"
openssl x509 -req -days 365 -in client.csr -CA ca.crt -CAkey ca.key \
  -CAcreateserial -out client.crt

echo "      ✅  Client certificate: client.crt"

# ── 4. Mosquitto config ───────────────────────────────────
echo "[4/4] Writing mosquitto_secure.conf..."

cd ..
cat > mosquitto_secure.conf << 'EOF'
# mosquitto_secure.conf
# Secure MQTT broker config for Digital Twin Medical System

# ── Listeners ────────────────────────────────────────────
listener 8883
protocol mqtt

# ── TLS ──────────────────────────────────────────────────
cafile   certs/ca.crt
certfile certs/server.crt
keyfile  certs/server.key

# Require client certificates (mTLS)
require_certificate true
use_identity_as_username true

tls_version tlsv1.2

# ── Auth (password file) ─────────────────────────────────
# Generate with: mosquitto_passwd -c certs/passwd digital-twin-gateway-01
# password_file certs/passwd

# ── ACL — topic-level access control ─────────────────────
acl_file certs/acl.conf

# ── Logging ──────────────────────────────────────────────
log_type all
log_dest file logs/mosquitto.log
EOF

cat > certs/acl.conf << 'EOF'
# MQTT ACL — topic access control
# Format: user <username>  /  topic <pattern>  /  readwrite|read|write

user digital-twin-gateway-01
topic write medical/patient/vitals
topic write medical/patient/prediction
topic write medical/alerts

user dashboard-subscriber-01
topic read medical/patient/vitals
topic read medical/patient/prediction
topic read medical/alerts
EOF

echo ""
echo "═══════════════════════════════════════"
echo "  Done!  Files generated:"
echo ""
echo "  certs/ca.crt          — CA certificate"
echo "  certs/server.crt/key  — Broker TLS cert"
echo "  certs/client.crt/key  — Client mTLS cert"
echo "  certs/acl.conf        — Topic ACL rules"
echo "  mosquitto_secure.conf — Broker config"
echo ""
echo "  Start broker:  mosquitto -c mosquitto_secure.conf"
echo "  Start app:     python dashboard.py"
echo "═══════════════════════════════════════"