# Stage 6 · Lesson 32: Kerberos Forensics: Detecting Kerberoasting, AS-REP Roasting & Ticket Anomalies

**Course:** Threat Hunting & Network Forensics with Wireshark Mastery  
**Instructor:** Emmanuel Corels · Emmanuel Corels Academy (`www.emmanuelcorels.com`)  
**Evidence Capture:** `lesson32_kerberos_forensics.pcapng` (112 packets, 28 Kerberos v5 frames, 0 malformed)  
**Corporate Lab Subnet:** `10.10.32.0/24` · Domain Controller / KDC: `10.10.32.10` · Realm: `CORP.LOCAL`

---

## Lab Files Included

| File | Purpose |
| --- | --- |
| `lesson32_kerberos_forensics.pcapng` | Ground-truth RFC 4120 Kerberos v5 enterprise incident capture (TCP port 88, 0 malformed frames) |
| `commands.sh` | Exact TShark display filters and commands demonstrated across Labs 1, 2, and 3 |
| `kerberos_hunter.py` | Automated Python + TShark detector for AS-REP Roasting, Kerberoasting RC4 bursts, and Golden Ticket anomalies |
| `generate_lesson32_pcap.py` | Pure Python standard-library generator to reproduce `lesson32_kerberos_forensics.pcapng` from scratch |

---

## Ground-Truth Investigation Summary

1. **Healthy AES-256 Baseline:**
   - `10.10.32.14` (`a.okafor`, Frames 4–13) and `10.10.32.22` (`m.chen`, Frames 20–29) authenticate with `PA-ENC-TIMESTAMP` (`padata_type == 2`), negotiate AES-256 (`etype == 18`), and hold normal 10-hour tickets (`Dec 20, 2026`).
2. **Lab 1 — AS-REP Roasting (`10.10.32.88`):**
   - Unauthenticated `AS-REQ` (`msg_type == 10`) without `PA-ENC-TIMESTAMP` (`padata_type == 2` absent) requesting RC4-HMAC (`ENCTYPE == 23`).
   - `j.morgan` (Frame 37): protected -> `KRB-ERROR` (`msg_type == 30`, `error_code == 25` `KRB5KDC_ERR_PREAUTH_REQUIRED`).
   - `svc_legacy_erp` (Frame 45) and `svc_scan_bot` (Frame 53): misconfigured `DONT_REQ_PREAUTH` -> KDC returns `AS-REP` (`msg_type == 11`) with RC4-HMAC (`etype == 23`).
3. **Lab 2a — Kerberoasting RC4 Downgrade Burst (`10.10.32.88`, `svc_scan_bot`):**
   - 6 high-value SPNs swept in **1.85 seconds** (Frames 61, 69, 77, 85, 93, 101), all downgraded to `etype == 23`:
     - `MSSQLSvc/sql01.corp.local:1433`
     - `MSSQLSvc/sql02.corp.local:1433`
     - `HTTP/erp-app01.corp.local`
     - `TERMSRV/backup01.corp.local`
     - `ldap/dc01.corp.local`
     - `cifs/vault01.corp.local`
4. **Lab 2b — Forged TGT / Golden Ticket Anomaly (`10.10.32.88`, `Administrator`):**
   - Frame 108 (`TGS-REQ`) & Frame 109 (`TGS-REP`): `Administrator` requesting `cifs/dc01.corp.local` with RC4-encrypted TGT (`etype == 23,23`), 10-year `till` timestamp (`Dec 20, 2036`), and **0** preceding `AS-REQ`/`AS-REP` frames for `Administrator`.
5. **Lab 3 — Automated Detection (`kerberos_hunter.py`):**
   - Run `python3 kerberos_hunter.py lesson32_kerberos_forensics.pcapng` to generate the `100/100 [CRITICAL]` report and 4-step AD hardening playbook.

---

## Production Active Directory Kerberos Hardening Checklist

1. Enforce AES-only Kerberos (`msDS-SupportedEncryptionTypes = 0x18`) and disable legacy RC4-HMAC (`etype 23`) via GPO.
2. Audit Active Directory and remove `DONT_REQ_PREAUTH` from every account (`svc_legacy_erp`, `svc_scan_bot`).
3. Migrate SPN service accounts to Group Managed Service Accounts (`gMSA`) with 120-character auto-rotated keys.
4. On Golden Ticket confirmation, isolate `10.10.32.88` immediately and execute a **double `krbtgt` password reset** (10+ hours apart).
