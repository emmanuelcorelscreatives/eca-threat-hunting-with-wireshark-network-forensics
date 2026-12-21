# Stage 6, Lesson 30: Hunting SMB Enumeration, Admin Shares (ADMIN$, C$, IPC$) & PsExec Execution

**Course:** Threat Hunting & Network Forensics with Wireshark Mastery
**Instructor:** Emmanuel Corels — Emmanuel Corels Academy (www.emmanuelcorels.com)

## Incident Overview
- **Subnet:** `10.10.30.0/24`
- **Target File/App Server:** `10.10.30.25` (`SRV-APP01`)
- **Benign Finance Workstation:** `10.10.30.15` (`WKSTN-FIN15`) — accesses `\\10.10.30.25\SharedDocs\Q4_Budget_Summary.xlsx`
- **Compromised Pivot Workstation:** `10.10.30.42` (`WKSTN-OPS42`) — enumerates `IPC$` (`srvsvc`, `samr`, `lsarpc`), probes `C$\Windows\System32\config\SAM`, uploads `PSEXESVC.exe` (261 bytes) to `ADMIN$`, registers and starts it via DCE-RPC `svcctl` (`CreateServiceW` opnum 12, `StartServiceW` opnum 19), executes interactive `NT AUTHORITY\SYSTEM` commands over `PSEXESVC-WKSTN-OPS42-stdin/stdout/stderr`, and deletes `PSEXESVC.exe` via SMB2 `SetInfo` (`FileDispositionInformation`).

## Included Files
- `lesson30_smb_psexec.pcapng` — 102-packet enterprise SMB2 + DCE-RPC + SVCCTL incident capture (0 malformed frames)
- `commands.sh` — Exact `capinfos`, `tshark`, and Python commands demonstrated in Labs 1–3
- `smb_psexec_hunter.py` — Automated Python SMB2 & PsExec lateral-movement hunter (Risk Score: 365 CRITICAL alert)
- `generate_lesson30_pcap.py` — Pure Python standard-library generator to reproduce `lesson30_smb_psexec.pcapng`

## Quick Start
```bash
chmod +x commands.sh smb_psexec_hunter.py
./commands.sh
python3 smb_psexec_hunter.py lesson30_smb_psexec.pcapng
```
