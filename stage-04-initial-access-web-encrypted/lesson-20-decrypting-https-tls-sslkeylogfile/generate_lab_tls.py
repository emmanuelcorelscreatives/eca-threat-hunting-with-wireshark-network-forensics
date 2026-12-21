#!/usr/bin/env python3
"""
Generate a 100% real local HTTPS/TLS 1.3 lab capture + SSLKEYLOGFILE
for Emmanuel Corels Academy - Threat Hunting & Network Forensics with Wireshark Mastery
Stage 4, Lesson 20: Decrypting HTTPS/TLS Traffic Legally with SSLKEYLOGFILE & Server Keys
"""
import http.client
import http.server
import json
import os
import ssl
import subprocess
import tempfile
import threading
import time

OUT_DIR = os.path.dirname(os.path.abspath(__file__))
PCAP_RAW = os.path.join(OUT_DIR, "lesson20_tls_raw.pcap")
PCAPNG = os.path.join(OUT_DIR, "lesson20_tls_decrypt.pcapng")
KEYLOG = os.path.join(OUT_DIR, "tls_keys.log")
PORT = 9443


class LabPortalHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "ECAcademy-Portal/2.4"
    sys_version = ""

    def log_message(self, fmt, *args):
        pass

    def _send_json(self, code, obj):
        body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            self._send_json(200, {"status": "ok", "service": "ecacademy-portal"})
        elif self.path.startswith("/api/beacon"):
            self._send_json(200, {"command": "collect_inventory", "interval_sec": 60})
        else:
            self._send_json(404, {"error": "not_found"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(length) if length > 0 else b""
        if self.path == "/api/login":
            self._send_json(200, {"session": "eca-sess-7741", "role": "soc_tier2"})
        else:
            self._send_json(404, {"error": "not_found"})


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    for p in (PCAP_RAW, PCAPNG, KEYLOG):
        if os.path.exists(p):
            os.remove(p)

    with tempfile.TemporaryDirectory() as tmp:
        cert_path = os.path.join(tmp, "portal.crt")
        key_path = os.path.join(tmp, "portal.key")
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", key_path, "-out", cert_path,
            "-days", "365", "-nodes",
            "-subj", "/CN=portal.ecacademy-lab.test/O=Emmanuel Corels Academy Lab/C=US",
            "-addext", "subjectAltName=DNS:portal.ecacademy-lab.test,IP:127.0.0.1",
        ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        server = http.server.ThreadingHTTPServer(("127.0.0.1", PORT), LabPortalHandler)
        srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        srv_ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        srv_ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
        server.socket = srv_ctx.wrap_socket(server.socket, server_side=True)

        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()

        # Capture real loopback TLS 1.3 packets with tcpdump
        tcpdump = subprocess.Popen(
            ["sudo", "tcpdump", "-i", "lo", "-s", "0", "-U", "-Z", "box", "-w", PCAP_RAW, f"tcp port {PORT}"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        time.sleep(0.8)

        cli_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        cli_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        cli_ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        cli_ctx.check_hostname = False
        cli_ctx.verify_mode = ssl.CERT_NONE
        cli_ctx.keylog_filename = KEYLOG

        def req(method, path, body=None, headers=None):
            conn = http.client.HTTPSConnection("127.0.0.1", PORT, context=cli_ctx, timeout=10)
            hdrs = {"Host": "portal.ecacademy-lab.test", "User-Agent": "ECAcademy-ForensicLab/1.0"}
            if headers:
                hdrs.update(headers)
            conn.request(method, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read().decode("utf-8")
            conn.close()
            print(f"{method} {path} -> {resp.status} {data}")
            time.sleep(0.35)

        req("GET", "/health")
        req(
            "POST",
            "/api/login",
            body=json.dumps({"user": "analyst_demo", "token": "LAB-DEMO-TOKEN-9042"}, separators=(",", ":")),
            headers={"Content-Type": "application/json"},
        )
        req(
            "GET",
            "/api/beacon?host=ws-04&check=policy",
            headers={"X-C2-Task": "lab-exfil-check"},
        )

        time.sleep(0.8)
        subprocess.run(["sudo", "pkill", "-INT", "-f", PCAP_RAW], check=False)
        tcpdump.wait(timeout=5)
        server.shutdown()
        server.server_close()

        # Convert raw pcap to native pcapng format
        subprocess.run(["editcap", "-F", "pcapng", PCAP_RAW, PCAPNG], check=True)
        os.remove(PCAP_RAW)

    print("WROTE:", PCAPNG, os.path.getsize(PCAPNG), "bytes")
    print("WROTE:", KEYLOG, os.path.getsize(KEYLOG), "bytes")


if __name__ == "__main__":
    main()
