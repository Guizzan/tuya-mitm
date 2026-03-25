# tuya-mitm

A man-in-the-middle server that intercepts Tuya smart device traffic and bridges it to Home Assistant via MQTT — without any cloud dependency.

> **Tested device:** S-Link SL-EG01 door/window sensor (Tuya OEM, pre-2019 firmware).  
> The core components (`psk_proxy`, `cloud.py`) may work for other pre-2019 Tuya devices, but `ha_bridge.py` is hardcoded for this specific sensor's DPS mapping and will need adaptation for other device types.

## How it works

Tuya devices connect to `*.tuyaeu.com` (or `*.tuyaus.com` etc.) over TLS to receive commands and send sensor data. This project replaces the Tuya cloud with a local fake one running on your own machine.

```
[Tuya sensor]
      │
      │ TLS to *.tuyaeu.com (redirected via router DNS)
      ▼
[nginx SNI passthrough] ──► *.tuyaeu.com ──► tuya-mitm container
      │                                            │
      └──► everything else ──► your normal         ├── fake HTTPS cloud (cloud.py)
           HTTPS services                          ├── MQTT TLS-PSK broker (psk_proxy + mosquitto)
                                                   └── HA bridge (ha_bridge.py)
                                                         │
                                                         ▼
                                                  [Home Assistant MQTT]
```

### Components

| File | Purpose |
|------|---------|
| `cloud.py` | Fake Tuya HTTPS server — responds to device registration and config requests |
| `psk_proxy.c` | Bridges TLS-PSK (Tuya's custom MQTT auth) to a plain MQTT broker |
| `mosquitto.conf` | Internal Mosquitto broker config — receives decrypted device messages |
| `ha_bridge.py` | Reads device state from local broker, publishes to Home Assistant via MQTT discovery |
| `entrypoint.sh` | Starts all services inside the container |
| `Dockerfile` | Builds the container image |

### Data flow

1. Router DNS override sends `*.tuyaeu.com` → your machine
2. nginx SNI passthrough forwards Tuya connections to the container on port 4443
3. Device performs HTTPS registration → `cloud.py` responds with fake credentials
4. Device connects via MQTT TLS-PSK on port 8886 → `psk_proxy` decrypts and forwards to internal Mosquitto
5. `ha_bridge.py` reads DPS (Data Point Set) values from Mosquitto and publishes them to Home Assistant
6. HA auto-discovers the sensor via MQTT discovery and creates the entity

## Prerequisites

- Docker (Docker Desktop on macOS, or native on Linux)
- nginx with `ngx_stream_ssl_preread_module` (all mainline builds include this)
- A router that supports DNS overrides (custom DNS / local DNS records)
- Home Assistant with Mosquitto MQTT add-on

## Quick start

### 1. Clone and configure

```bash
git clone <repo>
cd tuya-mitm
cp .env.example .env
```

Edit `.env` with your values:

```env
SERVER_IP=192.168.x.x        # your machine's LAN IP
DEVICE_ID=<your-device-id>   # from Tuya app or reverse engineering
LOCAL_KEY=<your-local-key>   # from Tuya app or tuya-cloudcutter

HA_MQTT_HOST=192.168.x.x     # Home Assistant IP
HA_MQTT_PORT=1883
HA_MQTT_USER=<mqtt-user>
HA_MQTT_PASS=<mqtt-password>
```

### 2. Configure nginx SNI passthrough

Add a `stream {}` block to your nginx config (outside `http {}`):

```nginx
stream {
    map $ssl_preread_server_name $upstream {
        ~^(.+\.)?tuyaeu\.com$  127.0.0.1:4443;   # tuya-mitm
        default                 127.0.0.1:4444;   # your existing HTTPS services
    }

    server {
        listen      443;
        ssl_preread on;
        proxy_pass  $upstream;
        proxy_connect_timeout 10s;
        proxy_timeout         3600s;
    }
}
```

Move any existing `listen 443 ssl` server blocks to `listen 4444 ssl`.

```bash
nginx -t && nginx -s reload
```

### 3. Build and start

```bash
docker compose build
docker compose up -d
docker logs -f tuya-mitm
```

Expected output:
```
[INIT]   mosquitto  PID=9  ✓
[INIT]   psk_proxy  PID=11  ✓
[INIT]   cloud  PID=13  ✓
[HA]   connected to HA MQTT 192.168.x.x:1883
```

### 4. Router DNS override

Add a local DNS entry pointing `*.tuyaeu.com` to your machine's LAN IP.  
On OpenWrt: `uci set dhcp.@dnsmasq[0].address=/tuyaeu.com/192.168.x.x`  
On most routers: look for "Local DNS", "Custom DNS", or "DNS Override" in the admin panel.

Power-cycle the device. It should connect within 30 seconds.

## Compatibility

This project was built and tested for one specific device:

| Device | Model | Brand |
|--------|-------|-------|
| Door/window sensor | SL-EG01 | S-Link (Tuya OEM) |

**What may work for other devices:**
- `psk_proxy.c` — the Identity 01 PSK derivation is used by all Tuya devices on pre-2019 firmware with the same HINT. If your device uses the same HINT (extractable from firmware or Wireshark), `psk_proxy` will work unchanged.

**What is device-specific and needs adaptation:**
- `ha_bridge.py` — DPS 1 / DPS 101 mapping, entity name (`door_main`), and `binary_sensor` type are hardcoded for the SL-EG01. Other devices have different DPS numbers and types.
- `cloud.py` — the `AUZ_KEY` (returned as `pskKey` in `/device.json`) was extracted from the SL-EG01 firmware dump. Each device has its own key.
- The PSK HINT — extracted from the SL-EG01 firmware. Other devices may use a different hint.

## Finding your device credentials

You need `DEVICE_ID` and `LOCAL_KEY` for your device. Options:

- **Tuya IoT Platform**: Create a developer account at [iot.tuya.com](https://iot.tuya.com), link your device, find credentials in the device details
- **tinytuya**: `pip install tinytuya && python -m tinytuya wizard`
- **tuya-cloudcutter**: For devices that can be flashed

## macOS-specific setup

Docker Desktop on macOS cannot use host networking. This project uses bridge networking with explicit port mappings instead — no changes needed, the `docker-compose.yml` already handles this.

If you run nginx on the same machine for other services, move your existing `listen 443 ssl` server blocks to `listen 4444 ssl` and add the `stream {}` SNI passthrough block from step 2 above. nginx will then forward Tuya traffic to the container on port 4443 while everything else continues on 4444.

## Ports

| Port | Protocol | Purpose |
|------|----------|---------|
| 443 | TCP | nginx SNI passthrough (external) |
| 4443 | TCP | Fake Tuya HTTPS cloud (internal, container) |
| 8886 | TCP | MQTT TLS-PSK (device connects here) |

## Home Assistant entity

Once connected, HA will auto-discover a `binary_sensor` entity via MQTT discovery.  
For a door sensor: `ON` = open, `OFF` = closed.

The discovery topic is `homeassistant/binary_sensor/<device_id>/config`.

## How the PSK key is derived

Tuya devices use **TLS-PSK** (pre-shared key TLS) with a custom identity-based key derivation — not a static key. The derivation is called "Identity 01":

```
HINT = "1dHRsc2NjbHltbGx3eWh5" + "0000000000000000"   # 38 bytes, fixed
key  = MD5( HINT[-16:] )             # MD5("0000000000000000")
iv   = MD5( identity[1:] )           # strip leading 0x01 byte from PSK identity
psk  = AES-128-CBC( key, iv, identity[1:33] )
```

The device sends its PSK identity during the TLS handshake. `psk_proxy` (compiled from `psk_proxy.c`) receives it, runs the derivation, and returns the correct PSK — completing the handshake without ever needing a pre-configured secret.

### Where the HINT comes from

The HINT string (`1dHRsc2NjbHltbGx3eWh5...`) is hardcoded in the device firmware. It was extracted by **dumping the firmware** of the SL-EG01 sensor and searching for the TLS-PSK hint string in the binary. The same hint appears in [tuya-convert](https://github.com/ct-Open-Source/tuya-convert)'s `psk-frontend.py` for pre-2019 Tuya firmware.

If your device uses a different hint, extract it from the firmware or capture the TLS handshake with Wireshark (the hint is sent in plaintext during the TLS ServerHello).


## Supported DPS values

This project currently handles:

| DPS | Values | Meaning |
|-----|--------|---------|
| 1 | `true`/`"open"` → ON, `false`/`"closed"` → OFF | Primary sensor state |
| 101 | any | Heartbeat — resends last known state |

To add more DPS values, edit the `dps` handling section in `ha_bridge.py`.

## Security notes

- The fake cloud uses a self-signed certificate — keep `certs/` out of version control
- `LOCAL_KEY` is a device secret — never commit `.env`
- The internal Mosquitto broker allows anonymous connections (intentional — it's localhost only)
- This setup is for **local network use only** — do not expose ports 4443 or 8886 to the internet

## Troubleshooting

**Device not connecting**
- `nslookup a3.tuyaeu.com` from a device on the same network should return your machine's IP
- `nc -zv <machine-ip> 8886` should succeed

**HA entity not updating**
- Check `docker logs tuya-mitm | grep "\[HA\]"` for connection errors
- Verify MQTT credentials in `.env` match the Mosquitto add-on config

**nginx conflicts**
- Only one `listen 443` may exist — it must be in `stream {}`, not `http {}`
