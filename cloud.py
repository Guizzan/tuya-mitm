#!/usr/bin/env python3
"""
Fake Tuya HTTPS cloud server.
Listens on :443, handles gw.json and device.json — the two endpoints
the device fetches on boot to get its MQTT server address and PSK key.

Run as root (or with cap_net_bind_service) to bind :443.
"""
import ssl
import json
import time
import os
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse

OUR_IP     = os.environ.get("SERVER_IP", "192.168.0.100")
MQTT_PORT  = int(os.environ.get("MQTT_PORT", "8886"))
DEVICE_ID  = os.environ.get("DEVICE_ID", "")
AUZ_KEY    = os.environ.get("AUZ_KEY",   "")
HTTPS_PORT = int(os.environ.get("HTTPS_PORT", "443"))

CERT = os.path.join(os.path.dirname(__file__), "certs", "server.crt")
KEY  = os.path.join(os.path.dirname(__file__), "certs", "server.key")


class TuyaHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        print(f"[HTTPS] {self.address_string()} {fmt % args}")

    def send_json(self, data):
        body = json.dumps(data).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlparse(self.path).path
        print(f"[HTTPS] GET {self.path}")

        if "gw.json" in path:
            # Tells the device where to connect for MQTT-TLS-PSK
            self.send_json({
                "result": "success",
                "t": int(time.time()),
                "pskUrl": f"https://{OUR_IP}/device.json",
                "mqttsUrl": f"{OUR_IP}:{MQTT_PORT}",
                "hmac": "0" * 32,
                "version": "2.2"
            })
        elif "device.json" in path:
            # Returns auz_key as pskKey (used as fallback / for identity 02)
            self.send_json({
                "result": "success",
                "t": int(time.time()),
                "pskKey": AUZ_KEY,
                "gwId": DEVICE_ID
            })
        else:
            # Catch-all for any other Tuya API call
            self.send_json({"result": "success", "t": int(time.time())})

    # Silence default logging of unimportant errors
    def log_error(self, fmt, *args):
        print(f"[HTTPS] ERROR {fmt % args}")


def main():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT, KEY)
    # Accept old TLS 1.0/1.1 in case the device uses it for HTTP
    ctx.minimum_version = ssl.TLSVersion.TLSv1
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3

    server = HTTPServer(("0.0.0.0", HTTPS_PORT), TuyaHandler)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    print(f"[HTTPS] Fake cloud listening on 0.0.0.0:{HTTPS_PORT}")
    print(f"[HTTPS]   gw.json  -> mqttsUrl={OUR_IP}:{MQTT_PORT}")
    print(f"[HTTPS]   device.json -> pskKey={AUZ_KEY[:8]}...")
    server.serve_forever()


if __name__ == "__main__":
    main()
