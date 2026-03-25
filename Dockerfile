# ── Single stage: build psk_proxy from source + runtime ───────────────────
FROM debian:bookworm-slim

RUN apt-get update -qq && \
    apt-get install -y --no-install-recommends \
    gcc libc-dev libssl-dev \
    mosquitto python3 python3-pip openssl libssl3 \
    && pip3 install pycryptodome --break-system-packages -q \
    && rm -rf /var/lib/apt/lists/*

# Compile psk_proxy from source (works on any architecture)
COPY psk_proxy.c /tmp/psk_proxy.c
RUN gcc -O2 -o /usr/local/bin/psk_proxy /tmp/psk_proxy.c -lssl -lcrypto \
    && rm /tmp/psk_proxy.c

# Copy application files
WORKDIR /app
COPY cloud.py ha_bridge.py mosquitto.conf ./

# Copy certs if they exist, otherwise entrypoint generates them
COPY certs/ ./certs/

# Copy entrypoint
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

# Ports: 443 (HTTPS fake cloud), 8886 (MQTT-TLS-PSK)
EXPOSE 443 8886

ENTRYPOINT ["/entrypoint.sh"]
