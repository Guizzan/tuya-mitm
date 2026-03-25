#!/usr/bin/env python3
"""
ha_bridge.py — decrypts Tuya MQTT payloads from the S-Link SL-EG01 contact sensor
and re-publishes clean Home Assistant MQTT discovery + state messages.

Subscribes (local mosquitto):  smart/device/out/{DEVICE_ID}
Publishes  (HA MQTT broker):   homeassistant/binary_sensor/door_main/state
                               homeassistant/binary_sensor/door_main/config

Usage:  python3 ha_bridge.py
Press Ctrl+C to stop.
"""

import os, socket, select, json, time
from Crypto.Cipher import AES

# ── config ────────────────────────────────────────────────────────────────
# Internal broker (inside Docker, receives Tuya device traffic via psk_proxy)
TUYA_MQTT_HOST = "127.0.0.1"
TUYA_MQTT_PORT = 1883

# External HA MQTT broker (Mosquitto add-on inside HAOS)
HA_MQTT_HOST = os.environ.get("HA_MQTT_HOST", "")
HA_MQTT_PORT = int(os.environ.get("HA_MQTT_PORT", "1883"))
HA_MQTT_USER = os.environ.get("HA_MQTT_USER", "")
HA_MQTT_PASS = os.environ.get("HA_MQTT_PASS", "")

DEVICE_ID = os.environ.get("DEVICE_ID", "")
LOCAL_KEY  = os.environ.get("LOCAL_KEY",  "").encode()

SUB_TOPIC   = f"smart/device/out/{DEVICE_ID}"
STATE_TOPIC = "homeassistant/binary_sensor/door_main/state"
DISC_TOPIC  = "homeassistant/binary_sensor/door_main/config"

# ── MQTT minimal implementation (no external lib needed) ──────────────────

def _mstr(s: str) -> bytes:
    b = s.encode()
    return len(b).to_bytes(2, 'big') + b

def mqtt_connect(sock, client_id: str, user: str = "", password: str = ""):
    cid = client_id.encode()
    flags = 0x02  # clean session
    extra = b''
    if user:
        flags |= 0x80
        extra += _mstr(user)
    if password:
        flags |= 0x40
        extra += _mstr(password)
    payload = (
        b'\x00\x04MQTT'
        + b'\x04'
        + bytes([flags])
        + (60).to_bytes(2, 'big')
        + len(cid).to_bytes(2, 'big') + cid
        + extra
    )
    pkt = b'\x10' + encode_remaining(len(payload)) + payload
    sock.sendall(pkt)

def mqtt_subscribe(sock, topic: str, packet_id: int = 1):
    topic_b = topic.encode()
    payload = (
        packet_id.to_bytes(2, 'big')
        + len(topic_b).to_bytes(2, 'big') + topic_b
        + b'\x00'
    )
    sock.sendall(b'\x82' + encode_remaining(len(payload)) + payload)

def mqtt_publish(sock, topic: str, payload: str, retain: bool = False):
    topic_b = topic.encode()
    body = len(topic_b).to_bytes(2, 'big') + topic_b + payload.encode()
    fixed = 0x31 if retain else 0x30
    sock.sendall(bytes([fixed]) + encode_remaining(len(body)) + body)

def mqtt_pingreq(sock):
    sock.sendall(b'\xc0\x00')

def encode_remaining(n: int) -> bytes:
    out = b''
    while True:
        b = n % 128
        n //= 128
        if n > 0:
            b |= 0x80
        out += bytes([b])
        if n == 0:
            break
    return out

def read_packet(sock) -> bytes | None:
    """Read one complete MQTT packet.
    Temporarily switches to blocking mode with a 10s timeout so that
    partial-segment TCP delivery on a non-blocking socket cannot corrupt
    MQTT framing (a BlockingIOError mid-read would drop bytes silently).
    """
    try:
        sock.settimeout(10)
        hdr = sock.recv(1)
        if not hdr: return None
        remaining = 0
        shift = 0
        while True:
            b = sock.recv(1)
            if not b: return None
            byte = b[0]
            remaining |= (byte & 0x7f) << shift
            shift += 7
            if not (byte & 0x80):
                break
        if remaining == 0:
            return hdr
        body = b''
        while len(body) < remaining:
            chunk = sock.recv(remaining - len(body))
            if not chunk: return None
            body += chunk
        return hdr + body
    except Exception:
        return None
    finally:
        sock.setblocking(False)   # restore non-blocking for select()

def parse_publish(pkt: bytes):
    """Extract (topic, payload) from a PUBLISH packet.
    pkt is the output of read_packet(): [fixed-header (1)] + [body]
    read_packet() already consumed the VLQ remaining-length bytes, so the
    body starts immediately after the header byte.
    body layout: [topic_len (2)] [topic] [packet_id (2, only QoS>0)] [payload]
    """
    if not pkt or (pkt[0] & 0xf0) != 0x30:
        return None, None
    # skip the 1-byte fixed header; VLQ is already stripped by read_packet()
    i = 1
    if i + 2 > len(pkt):
        return None, None
    topic_len = int.from_bytes(pkt[i:i+2], 'big'); i += 2
    if i + topic_len > len(pkt):
        return None, None
    try:
        topic = pkt[i:i+topic_len].decode('utf-8'); i += topic_len
    except UnicodeDecodeError:
        return None, None
    qos = (pkt[0] >> 1) & 0x03
    if qos > 0: i += 2   # skip packet ID
    payload = pkt[i:]
    return topic, payload

# ── Tuya payload decryption ───────────────────────────────────────────────

def decrypt_tuya(raw: bytes) -> dict | None:
    """Decrypt a raw Tuya v2.2 MQTT payload. Returns parsed JSON or None."""
    if len(raw) < 20:
        return None
    # Structure: "2.2" (3) + seq(4) + cmd(4) + flags(4) = 15 bytes header, then AES-ECB
    start = 3 + 12  # skip "2.2" + 12-byte header = 15 bytes
    if raw[:3] != b'2.2':
        start = 12
    chunk = raw[start:]
    aligned = chunk[:len(chunk) - (len(chunk) % 16)]
    if not aligned:
        return None
    try:
        dec = AES.new(LOCAL_KEY, AES.MODE_ECB).decrypt(aligned)
        # Strip PKCS7 padding
        pad = dec[-1]
        if 1 <= pad <= 16:
            dec = dec[:-pad]
        text = dec.decode('utf-8', errors='replace').rstrip('\x00')
        return json.loads(text)
    except Exception as e:
        print(f"[HA]   decrypt error: {e}")
        return None

# ── Connection helpers ───────────────────────────────────────────────────

def connect_tuya_broker():
    """Connect to local mosquitto inside Docker (no auth). Blocks until ready."""
    while True:
        try:
            s = socket.create_connection((TUYA_MQTT_HOST, TUYA_MQTT_PORT), timeout=10)
            mqtt_connect(s, "ha_bridge_tuya")
            pkt = read_packet(s)
            if pkt and pkt[0] == 0x20:
                mqtt_subscribe(s, SUB_TOPIC)
                print(f"[HA]   local broker ready, subscribed to {SUB_TOPIC}")
                return s
        except Exception as e:
            print(f"[HA]   local broker not ready: {e}  — retrying in 3s")
        time.sleep(3)

def connect_ha_broker():
    """Connect to HA MQTT broker with credentials. Returns None if not configured."""
    if not HA_MQTT_HOST:
        print("[HA]   HA_MQTT_HOST not set — HA publishing disabled")
        return None
    while True:
        try:
            s = socket.create_connection((HA_MQTT_HOST, HA_MQTT_PORT), timeout=10)
            mqtt_connect(s, "ha_bridge_pub", HA_MQTT_USER, HA_MQTT_PASS)
            pkt = read_packet(s)
            if pkt and pkt[0] == 0x20:
                rc = pkt[3] if len(pkt) > 3 else 0
                if rc != 0:
                    print(f"[HA]   HA MQTT auth failed (rc={rc}) — check HA_MQTT_USER/PASS")
                    s.close(); time.sleep(5); continue
                _publish_discovery(s)
                print(f"[HA]   connected to HA MQTT {HA_MQTT_HOST}:{HA_MQTT_PORT}")
                return s
        except Exception as e:
            print(f"[HA]   HA MQTT connect failed: {e}  — retrying in 5s")
        time.sleep(5)

def _publish_discovery(sock):
    config = {
        "name": "S-Link Door Sensor",
        "unique_id": f"{DEVICE_ID}_door",
        "state_topic": STATE_TOPIC,
        "payload_on": "ON",
        "payload_off": "OFF",
        "device_class": "door",
        "qos": 0,
        "device": {
            "identifiers": [DEVICE_ID],
            "name": "S-Link SL-EG01",
            "model": "SL-EG01",
            "manufacturer": "S-Link / Tuya"
        }
    }
    mqtt_publish(sock, DISC_TOPIC, json.dumps(config), retain=True)
    print(f"[HA]   discovery published → {DISC_TOPIC}")

# ── Main loop ─────────────────────────────────────────────────────────────

def main():
    last_state = None
    last_ping  = time.time()

    tuya_sock = connect_tuya_broker()
    ha_sock   = connect_ha_broker()
    tuya_sock.setblocking(False)

    while True:
        try:
            now = time.time()
            r, _, _ = select.select([tuya_sock], [], [], 30)

            if not r:
                if now - last_ping > 50:
                    mqtt_pingreq(tuya_sock)
                    last_ping = now
                continue

            packet = read_packet(tuya_sock)
            if packet is None:
                print("[HA]   local broker connection lost — reconnecting...")
                tuya_sock.close()
                tuya_sock = connect_tuya_broker()
                tuya_sock.setblocking(False)
                continue

            ptype = packet[0] & 0xf0
            if ptype == 0xd0:   # PINGRESP
                last_ping = now
                continue
            if ptype != 0x30:   # not PUBLISH
                continue

            topic, payload_bytes = parse_publish(packet)
            if not topic or not payload_bytes:
                continue

            obj = decrypt_tuya(payload_bytes)
            if not obj:
                print(f"[HA]   could not decrypt payload from {topic}")
                continue

            # Handle both {"data": {"dps": {...}}} and direct {"dps": {...}}
            if isinstance(obj.get('data'), dict):
                dps = obj['data'].get('dps', {})
            elif 'dps' in obj:
                dps = obj['dps']
            else:
                dps = {}

            if not dps:
                print(f"[HA]   no dps in payload: {obj}")
                continue

            state = None
            if '1' in dps:
                v = dps['1']
                # Protocol sends True/False (bool) or "open"/"closed" (string)
                state = "ON" if v in (True, "open") else "OFF"
                print(f"[HA]   DPS 1 = {v!r}  →  {state}")
                last_state = state

            if '101' in dps:
                print(f"[HA]   DPS 101 heartbeat  last_state={last_state!r}")
                if last_state is not None:
                    state = last_state

            if state and ha_sock:
                try:
                    mqtt_publish(ha_sock, STATE_TOPIC, state, retain=True)
                except Exception:
                    print("[HA]   HA MQTT write failed — reconnecting...")
                    try: ha_sock.close()
                    except: pass
                    ha_sock = connect_ha_broker()

        except KeyboardInterrupt:
            break
        except Exception as e:
            print(f"[HA]   error: {e} — reconnecting in 3s...")
            try: tuya_sock.close()
            except: pass
            time.sleep(3)
            tuya_sock = connect_tuya_broker()
            tuya_sock.setblocking(False)

if __name__ == "__main__":
    main()
