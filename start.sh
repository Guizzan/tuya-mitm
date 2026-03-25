#!/usr/bin/env bash
# Start the Tuya MITM stack.
# Must run as root (port 443 requires it).
# Usage: sudo bash start.sh

set -e
cd "$(dirname "$0")"
DIR="$(pwd)"

if [ "$EUID" -ne 0 ]; then
    echo "[!] Re-running with sudo..."
    exec sudo bash "$0" "$@"
fi

# ── Certificates ──────────────────────────────────────────────────────────────
if [ ! -f certs/server.crt ]; then
    echo "[*] Generating self-signed cert for *.tuyaeu.com ..."
    openssl req -x509 -newkey rsa:2048 \
    -keyout certs/server.key \
    -out    certs/server.crt \
    -days   3650 -nodes \
    -subj   '/CN=a3.tuyaeu.com' 2>/dev/null
    echo "[*] Cert written to certs/"
fi

# ── Kill any previous instances ────────────────────────────────────────────────
pkill -f "mosquitto -c $DIR/mosquitto.conf" 2>/dev/null || true
pkill -f "python3 $DIR/psk_proxy.py"        2>/dev/null || true
pkill -f "python3 $DIR/cloud.py"            2>/dev/null || true
sleep 0.5

# ── Mosquitto ─────────────────────────────────────────────────────────────────
echo "[*] Starting mosquitto (127.0.0.1:1883)..."
mosquitto -c "$DIR/mosquitto.conf" &
MOSQ_PID=$!
sleep 0.5

# ── PSK proxy ─────────────────────────────────────────────────────────────────
echo "[*] Starting PSK proxy (:8886 → 127.0.0.1:1883)..."
python3 "$DIR/psk_proxy.py" &
PSK_PID=$!

# ── HTTPS fake cloud ───────────────────────────────────────────────────────────
echo "[*] Starting HTTPS fake cloud (:443)..."
python3 "$DIR/cloud.py" &
CLOUD_PID=$!

echo ""
echo "======================================="
echo "  MITM stack running"
echo "  HTTPS fake cloud :  0.0.0.0:443"
echo "  PSK proxy        :  0.0.0.0:8886"
echo "  MQTT broker      :  127.0.0.1:1883"
echo "======================================="
echo ""
echo "Trigger the device (open/close door) and watch logs."
echo "Press Ctrl+C to stop all."
echo ""

trap "echo; echo '[*] Stopping...'; kill $MOSQ_PID $PSK_PID $CLOUD_PID 2>/dev/null; exit 0" INT TERM

# Stream output from all three processes
wait
