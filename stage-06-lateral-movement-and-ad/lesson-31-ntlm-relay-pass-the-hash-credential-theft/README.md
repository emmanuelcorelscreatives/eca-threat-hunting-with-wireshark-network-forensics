# Stage 6 · Lesson 31: Spotting NTLM Relay, Pass-the-Hash & Credential Theft Artifacts on the Wire

**Course:** Threat Hunting & Network Forensics with Wireshark Mastery  
**Instructor:** Emmanuel Corels — Emmanuel Corels Academy  
**Dataset:** `lesson31_ntlm_pth.pcapng` (140 packets, 21 kB, 40.514s, 0 malformed packets under TShark 4.4.19)  
**Subnet:** `10.10.31.0/24` (Domain: `CORP` / `corp.local`)

---

## Incident Ground Truth Summary

1. **Benign Baseline (`t = 0.019s .. 3.527s`):**
   - `10.10.31.14` (`WKSTN-FIN04`, `CORP\d.patel`) authenticates cleanly to `10.10.31.20` (`FILESRV01`, `SharedDocs`) and `10.10.31.10` (`DC01`, `SYSVOL`).
   - Both servers enforce SMB2 Signing Required (`True`) and issue unique 8-byte Server Challenges (`a1b2c3d4e5f60718`, `2468ace013579bdf`).

2. **HTTP NTLM Credential-Harvesting Trap (`t = 11.019s .. 11.027s`, Frames 37–40):**
   - Victim `10.10.31.45` (`WKSTN-DEV09`) hits `10.10.31.99:80` and receives `HTTP 401 Unauthorized` with `WWW-Authenticate: NTLM`.
   - Frame 39 carries Responder's iconic fixed 8-byte Server Challenge `1122334455667788`, harvesting `CORP\m.santos`'s NTLMv2 hash.

3. **Live SMB-to-SMB NTLM Relay (`t = 21.042s .. 21.090s`, Frames 53–71):**
   - Target `10.10.31.30` (`APPSRV02`) advertises `smb2.sec_mode.sign_enabled = True`, `sign_required = False` (Frame 53).
   - **Deterministic Relay Proof #1 (Server Challenge):** Frame 57 (`10.10.31.30 -> 10.10.31.99`, stream 4) and Frame 58 (`10.10.31.99 -> 10.10.31.45`, stream 3) carry the **exact same 8-byte Server Challenge `9f4e2a7c810bd355`** just **11.0 ms** apart.
   - **Deterministic Relay Proof #2 (NTResponse):** Frame 59 (`10.10.31.45 -> 10.10.31.99`) and Frame 60 (`10.10.31.99 -> 10.10.31.30`) carry the **exact same NTLMv2 NTResponse** (`f053904a9b2709ae...`) for `CORP\m.santos` just **9.0 ms** apart.
   - Post-relay, `10.10.31.99` mounts `\\10.10.31.30\ADMIN$` and extracts `Temp\SAM.save` (Frame 68) and `Temp\SYSTEM.save` (Frame 70).

4. **Pass-the-Hash Multi-Host Admin Spray (`t = 37.019s .. 40.477s`, Frames 80–137):**
   - **0 Kerberos (TCP/UDP 88)** frames in the entire capture.
   - `10.10.31.99` sprays `CORP\svc_backup_adm` from anomalous hardcoded workstation `DESKTOP-PTH01` across **4 servers in 3.45s**:
     - `10.10.31.31` (`ADMIN$`, `Temp\sql_creds.tmp`, Unsigned)
     - `10.10.31.32` (`ADMIN$`, `Temp\backup_keys.xml`, Unsigned)
     - `10.10.31.33` (`C$`, `inetpub\wwwroot\web.config`, Unsigned)
     - `10.10.31.34` (`ADMIN$`, `Temp\ntds_dump.dit` & `Temp\SYSTEM.hiv`, **Signed** — proving SMB signing blocks NTLM Relay, NOT Pass-the-Hash!).

---

## Included Files

- `lesson31_ntlm_pth.pcapng` — Ground-truth enterprise NTLM Relay & Pass-the-Hash PCAPNG
- `commands.sh` — All verified TShark and Python commands demonstrated in Labs 1–3
- `ntlm_pth_hunter.py` — Automated Python forensic hunter (relay correlation, Responder detection, PtH fan-out, signing audit, dump artifacts)
- `generate_lesson31_pcap.py` — Pure-Python reproducible PCAP generator (zero external dependencies)

## Quick Start

```bash
bash commands.sh
python3 ntlm_pth_hunter.py lesson31_ntlm_pth.pcapng
```
