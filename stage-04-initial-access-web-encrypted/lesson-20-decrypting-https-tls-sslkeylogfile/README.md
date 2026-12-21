# Stage 4 · Lesson 20: Decrypting HTTPS/TLS Traffic Legally with SSLKEYLOGFILE & Server Keys

**Course:** Threat Hunting & Network Forensics with Wireshark Mastery — Emmanuel Corels Academy  
**Instructor:** Emmanuel Corels

## What You Will Practice
1. **Prove TLS 1.3 Blindness Without Keys:** Verify that `tshark -Y 'http'` returns `0` frames on `lesson20_tls_decrypt.pcapng` (43 packets, 19 kB, 3 TLSv1.3 streams on port `9443`, cipher suite `0x1302` / `TLS_AES_256_GCM_SHA384`).
2. **Understand Perfect Forward Secrecy (PFS):** See why static RSA server private keys cannot decrypt modern TLS 1.3 ephemeral Diffie-Hellman sessions.
3. **Decrypt Live with `SSLKEYLOGFILE`:** Pass `tls_keys.log` (16 lines, NSS Key Log format) via `-o tls.keylog_file:tls_keys.log` to reveal all 6 HTTP request/response frames and reassemble plaintext TLS streams (`/health`, `/api/login`, and `/api/beacon` with custom header `X-C2-Task: lab-exfil-check`).
4. **Package Portable Evidence with `editcap`:** Embed TLS secrets inside a PCAPNG Decryption Secrets Block (`editcap --inject-secrets tls,tls_keys.log`) so `lesson20_tls_portable.pcapng` decrypts automatically with zero external key file.

## Included Files
- `lesson20_tls_decrypt.pcapng` — Real local TLS 1.3 loopback capture (43 packets, 3 streams on `127.0.0.1:9443`)
- `tls_keys.log` — Matching NSS Key Log file (16 lines, 5 ephemeral secrets per session)
- `commands.sh` — All verified Lab 1–3 `capinfos`, `tshark`, and `editcap` commands
- `generate_lab_tls.py` — Reproducible Python script that generates the real TLS 1.3 capture and keylog locally
- `ground_truth_outputs.txt` — Verified literal stdout for every demonstration command

## Legal & Ethical Authorization Notice
Only enable `SSLKEYLOGFILE` or decrypt TLS traffic on systems where you hold explicit written authorization (corporate-owned endpoints under policy, isolated malware sandboxes, or your own training lab). All certificates, tokens, and headers in this lab are 100% synthetic.
