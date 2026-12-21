#!/usr/bin/env python3
"""Generate a real local TLS 1.2 + TLS 1.3 metadata hunting PCAPNG for Lesson 21."""
import os, ssl, socket, subprocess, threading, time

D = os.path.dirname(os.path.abspath(__file__))
CERT_DIR = f"{D}/certs"
os.makedirs(CERT_DIR, exist_ok=True)
PCAP = f"{D}/lesson21_tls_metadata_hunt.pcapng"

def run(cmd):
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

# 1. Corporate Root CA (ECAcademy Enterprise Root CA)
ca_key = f"{CERT_DIR}/ca.key"
ca_crt = f"{CERT_DIR}/ca.crt"
run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
     "-keyout", ca_key, "-out", ca_crt, "-days", "3650",
     "-subj", "/C=US/O=Emmanuel Corels Academy/CN=ECAcademy Enterprise Root CA"])

def make_ca_signed_cert(name, cn, days):
    key = f"{CERT_DIR}/{name}.key"
    csr = f"{CERT_DIR}/{name}.csr"
    crt = f"{CERT_DIR}/{name}.crt"
    ext = f"{CERT_DIR}/{name}.ext"
    with open(ext, "w") as f:
        f.write(f"subjectAltName=DNS:{cn}\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n")
    run(["openssl", "req", "-newkey", "rsa:2048", "-nodes",
         "-keyout", key, "-out", csr,
         "-subj", f"/C=US/O=Emmanuel Corels Academy/CN={cn}"])
    run(["openssl", "x509", "-req", "-in", csr, "-CA", ca_crt, "-CAkey", ca_key,
         "-CAcreateserial", "-out", crt, "-days", str(days), "-extfile", ext])
    return crt, key

def make_self_signed_cert(name, org, cn, days):
    key = f"{CERT_DIR}/{name}.key"
    crt = f"{CERT_DIR}/{name}.crt"
    run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", key, "-out", crt, "-days", str(days),
         "-subj", f"/C=XX/O={org}/CN={cn}"])
    return crt, key

portal_crt, portal_key   = make_ca_signed_cert("portal", "portal.ecacademy-lab.test", 365)
c2_a_crt,   c2_a_key     = make_self_signed_cert("c2_mismatch", "Default Company Ltd", "localhost.localdomain", 3)
c2_b_crt,   c2_b_key     = make_self_signed_cert("c2_nosni", "SnakeOil", "xj94k2-node.invalid", 1)
upd_crt,    upd_key      = make_ca_signed_cert("updates", "updates.ecacademy-lab.test", 365)

def start_tls_server(port, crt, key, tls_ver, resp_body, ready_ev):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = tls_ver
    ctx.maximum_version = tls_ver
    ctx.load_cert_chain(certfile=crt, keyfile=key)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(5)
    ready_ev.set()
    try:
        conn, _ = srv.accept()
        with ctx.wrap_socket(conn, server_side=True) as tls_conn:
            _ = tls_conn.recv(4096)
            resp = (f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    f"Content-Length: {len(resp_body)}\r\nConnection: close\r\n\r\n{resp_body}")
            tls_conn.sendall(resp.encode())
            time.sleep(0.15)
    finally:
        srv.close()

def run_tls_client(port, sni, tls_ver, path, host_hdr):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = tls_ver
    ctx.maximum_version = tls_ver
    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname=sni) as tls_sock:
            req = f"GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: ECAcademy-Lab/1.0\r\nConnection: close\r\n\r\n"
            tls_sock.sendall(req.encode())
            _ = tls_sock.recv(4096)
            time.sleep(0.1)

# Start tcpdump on loopback capturing ports 9441-9444
if os.path.exists(PCAP):
    os.remove(PCAP)
tcpdump = subprocess.Popen(
    ["sudo", "tcpdump", "-i", "lo", "-s", "0", "-w", PCAP,
     "tcp port 9441 or tcp port 9442 or tcp port 9443 or tcp port 9444"],
    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
)
time.sleep(1.0)

scenarios = [
    # Stream 0: Legitimate Corporate Portal (TLS 1.2, port 9441)
    (9441, portal_crt, portal_key, ssl.TLSVersion.TLSv1_2, "portal.ecacademy-lab.test", "/api/v1/health", "portal.ecacademy-lab.test", '{"status":"ok","service":"portal"}'),
    # Stream 1: Rogue Self-Signed C2 with SNI/Cert mismatch & 3-day cert (TLS 1.2, port 9442)
    (9442, c2_a_crt,   c2_a_key,   ssl.TLSVersion.TLSv1_2, "cdn-telemetry-sync.test", "/sync/v2/checkin", "cdn-telemetry-sync.test", '{"task":"sleep","jitter":15}'),
    # Stream 2: Direct-to-IP Missing-SNI C2 Beacon & 1-day SnakeOil cert (TLS 1.2, port 9443)
    (9443, c2_b_crt,   c2_b_key,   ssl.TLSVersion.TLSv1_2, None, "/beacon/poll", "127.0.0.1:9443", '{"cmd":"noop","id":"b94"}'),
    # Stream 3: Modern TLS 1.3 Update Service (TLS 1.3, port 9444)
    (9444, upd_crt,    upd_key,    ssl.TLSVersion.TLSv1_3, "updates.ecacademy-lab.test", "/releases/latest", "updates.ecacademy-lab.test", '{"version":"4.2.1","signed":true}'),
]

for port, crt, key, ver, sni, path, host_hdr, body in scenarios:
    ev = threading.Event()
    t = threading.Thread(target=start_tls_server, args=(port, crt, key, ver, body, ev), daemon=True)
    t.start()
    ev.wait(timeout=5)
    time.sleep(0.15)
    run_tls_client(port, sni, ver, path, host_hdr)
    t.join(timeout=5)
    time.sleep(0.35)

time.sleep(0.8)
tcpdump.terminate()
try:
    tcpdump.wait(timeout=5)
except subprocess.TimeoutExpired:
    tcpdump.kill()

subprocess.run(["sudo", "chmod", "644", PCAP], check=True)
print("CREATED", PCAP, os.path.getsize(PCAP), "bytes")
