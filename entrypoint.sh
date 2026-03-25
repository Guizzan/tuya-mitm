#!/bin/bash
set -e

# ── Resolve SERVER_IP ────────────────────────────────────────────────────
if [ -z "$SERVER_IP" ]; then
    echo "[INIT] SERVER_IP not set — auto-detecting..."
    SERVER_IP=$(hostname -I 2>/dev/null | awk '{print $1}')
    if [ -z "$SERVER_IP" ]; then
        echo "[INIT] ERROR: cannot determine server IP. Set SERVER_IP env var."
        exit 1
    fi
fi
echo "[INIT] SERVER_IP=$SERVER_IP"
export SERVER_IP

# ── Generate self-signed cert if not present ─────────────────────────────
mkdir -p /app/certs
if [ ! -f /app/certs/server.crt ] || [ ! -f /app/certs/server.key ]; then
    echo "[INIT] Generating self-signed TLS certificate for CN=a3.tuyaeu.com..."
    openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout /app/certs/server.key \
    -out    /app/certs/server.crt \
    -days   3650 \
    -subj   "/CN=a3.tuyaeu.com/O=Tuya/C=US" \
    -addext "subjectAltName=DNS:a3.tuyaeu.com,DNS:*.tuyaeu.com,IP:${SERVER_IP}" \
    2>/dev/null
    echo "[INIT] Certificate generated."
fi

# ── Create log dir ────────────────────────────────────────────────────────
mkdir -p /var/log/tuya-mitm

# ── Start mosquitto ───────────────────────────────────────────────────────
echo "[INIT] Starting mosquitto..."
mosquitto -c /app/mosquitto.conf > /var/log/tuya-mitm/mosquitto.log 2>&1 &
MOSQ_PID=$!
sleep 0.5

# ── Start psk_proxy ───────────────────────────────────────────────────────
echo "[INIT] Starting psk_proxy (TLS-PSK → MQTT bridge)..."
/usr/local/bin/psk_proxy > /var/log/tuya-mitm/psk_proxy.log 2>&1 &
PSK_PID=$!
sleep 0.3

# ── Start cloud.py ────────────────────────────────────────────────────────
echo "[INIT] Starting fake Tuya HTTPS cloud (port 443)..."
python3 /app/cloud.py > /var/log/tuya-mitm/cloud.log 2>&1 &
CLOUD_PID=$!
sleep 0.5

# ── Verify all started ────────────────────────────────────────────────────
echo ""
echo "[INIT] Checking services..."
for name_pid in "mosquitto:$MOSQ_PID" "psk_proxy:$PSK_PID" "cloud:$CLOUD_PID"; do
    name="${name_pid%%:*}"
    pid="${name_pid##*:}"
    if kill -0 "$pid" 2>/dev/null; then
        echo "[INIT]   $name  PID=$pid  ✓"
    else
        echo "[INIT]   $name  FAILED to start — check /var/log/tuya-mitm/${name}.log"
    fi
done

echo ""
echo "[INIT] Stack ready."
echo "[INIT]   HTTPS fake cloud : https://${SERVER_IP}:443"
echo "[INIT]   MQTT TLS-PSK     : ${SERVER_IP}:8886"
echo "[INIT]   DNS: *.tuyaeu.com must resolve to ${SERVER_IP} at your router"
echo ""

# ── Start ha_bridge in foreground (logs go to stdout) ────────────────────
echo "[INIT] Starting HA bridge (foreground, Ctrl+C to stop)..."
exec python3 -u /app/ha_bridge.py
