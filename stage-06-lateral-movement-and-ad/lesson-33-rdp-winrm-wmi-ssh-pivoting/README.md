# Stage 6 · Lesson 33: Investigating RDP, WinRM, WMI & SSH Pivoting Across Internal Segments

**Course:** Threat Hunting & Network Forensics with Wireshark Mastery  
**Instructor:** Emmanuel Corels (Emmanuel Corels Academy)

## Lab Topology (3 Internal VLANs)
- **Workstation VLAN (10.20.10.0/24):**
  - `10.20.10.12` (`ADMIN-PAW-12`) — Authorized Privileged Access Workstation (PAW)
  - `10.20.10.45` (`WKSTN-FIN-45`) — Compromised Finance Workstation
- **DMZ / Jump Segment (10.20.50.0/24):**
  - `10.20.50.10` (`JUMP-OPS-01`) — Bastion / Jump Host
  - `10.20.50.25` (`APP-ERP-01`) — Enterprise Application Server
- **Restricted Server / Vault Segment (10.20.90.0/24):**
  - `10.20.90.10` (`DC-01`) — Domain Controller / Internal DNS
  - `10.20.90.15` (`BKP-SRV-01`) — Backup Server
  - `10.20.90.40` (`DB-PROD-01`) — Linux Production Database Host

## Included Files
- `lesson33_lateral_pivoting.pcapng` — Ground-truth 200-frame multi-segment pivoting capture (0 malformed frames)
- `commands.sh` — Exact `tshark` and Python commands demonstrated in Labs 1, 2, and 3
- `pivot_hunter.py` — Automated Python multi-protocol lateral pivot grapher & scorer
- `generate_lesson33_pcap.py` — Pure-Python PCAPNG generator for reproducing the lab dataset

## Verified Pivot Chain
1. **Baseline (Authorized PAW):** Frame 6 — `10.20.10.12 -> 10.20.50.10:3389` (`Cookie: mstshash=ops.admin`)
2. **Hop 1 (Unauthorized RDP):** Frame 38 — `10.20.10.45 -> 10.20.50.10:3389` (`Cookie: mstshash=svc_bkp`)
3. **Hop 2 (WinRM SOAP):** Frames 75, 79, 83 — `10.20.50.10 -> 10.20.50.25:5985` (`POST /wsman`, `Microsoft WinRM Client`, hidden PowerShell `-enc`)
4. **Hop 3 (WMI / DCOM):** Frames 95–119 — `10.20.50.25 -> 10.20.90.15` (TCP `135` EPM/IRemoteSCMActivator -> dynamic RPC TCP `49672` IWbemLevel1Login/IWbemServices)
5. **Hop 4 (SSH Pivot Tunnel):** Frames 129–139+ — `10.20.50.10 -> 10.20.90.40:22` (`OpenSSH_9.6p1` -> `OpenSSH_8.9p1 Ubuntu`, 42 SSH frames, 20,721 bytes, 72 TCP frames / 22 kB asymmetric return burst)
