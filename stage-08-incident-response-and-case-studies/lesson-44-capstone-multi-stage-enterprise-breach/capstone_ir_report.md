# Executive Incident Response Report -- ECA-IR-2026-044

## 1. Evidence Chain of Custody
- **Capture File:** `lesson44_capstone_enterprise_breach.pcapng` (16760 bytes, 130 packets)
- **PCAP SHA-256:** `d59bddab81ac0283017af3be5b47501874c60675729ba85a6fa1d6b169eadecd`
- **Patient Zero:** `10.60.15.44 (EXEC-WKS-44)`
- **Impacted Crown-Jewel Server:** `10.60.30.50 (FIN-SRV-50.acme.local)`

## 2. Carved Forensic Artifacts
- `exec_q4_bundle.tar.gz` -- **681 bytes** -- SHA-256: `aca23c2be531a44fb2e3122dba329be84ed997b6e1beb2aae2434b3dd38d3f88`
- `q4_invoice_loader.ps1` -- **312 bytes** -- SHA-256: `733619e961bbc2d28725c8abb93bb0d7ce3cfbbbc1dfce6411895343209efaf8`

## 3. Chronological Attack Timeline
| Frame | Time (s) | Stage | MITRE | Detail |
|---:|---:|---|---|---|
| 13 | 7.50 | Initial Access / C2 | T1071.004 | DNS query docs-invoice-portal.example |
| 18 | 8.53 | Initial Access (Dropper) | T1105 | GET docs-invoice-portal.example/dl/q4_invoice_loader.ps1 |
| 25 | 19.50 | Initial Access / C2 | T1071.004 | DNS query telemetry-sync.edge-cdn.example |
| 30 | 20.53 | Command & Control (Beacon) | T1071.001 | GET telemetry-sync.edge-cdn.example:8080/api/v1/checkin?id=EXEC-WKS-44&seq=1 |
| 40 | 35.53 | Command & Control (Beacon) | T1071.001 | GET telemetry-sync.edge-cdn.example:8080/api/v1/checkin?id=EXEC-WKS-44&seq=2 |
| 50 | 50.53 | Command & Control (Beacon) | T1071.001 | GET telemetry-sync.edge-cdn.example:8080/api/v1/checkin?id=EXEC-WKS-44&seq=3 |
| 57 | 57.50 | Internal Recon | T1018 | DNS query dc01.acme.local |
| 59 | 59.00 | Internal Recon | T1018 | DNS query fin-srv-50.acme.local |
| 61 | 60.50 | Internal Recon | T1018 | DNS query hr-srv-51.acme.local |
| 63 | 62.00 | Internal Recon | T1018 | DNS query db-srv-52.acme.local |
| 78 | 68.51 | Internal Port Sweep (RST-ACK) | T1046 | Closed port probe rejected by 10.60.30.51:445 |
| 80 | 70.01 | Internal Port Sweep (RST-ACK) | T1046 | Closed port probe rejected by 10.60.30.52:445 |
| 82 | 71.51 | Internal Port Sweep (RST-ACK) | T1046 | Closed port probe rejected by 10.60.30.52:3389 |
| 90 | 77.95 | Lateral Movement (SMB2 Share) | T1021.002 | SMB2 Tree Connect \\\\10.60.30.50\\ADMIN$ |
| 94 | 78.37 | Remote Service Staging | T1569.002 | SMB2 Create win_audit_svc.exe |
| 102 | 79.70 | Lateral Movement (SMB2 Share) | T1021.002 | SMB2 Tree Connect \\\\10.60.30.50\\Exec_Reports |
| 106 | 80.17 | Data Collection | T1039 | SMB2 Create Q4_Board_Financials.csv |
| 110 | 80.64 | Data Collection | T1039 | SMB2 Create M_and_A_Targets_2027.txt |
| 124 | 99.53 | Exfiltration Over Web | T1041 | POST telemetry-sync.edge-cdn.example:8080/v2/backup/exec_q4_bundle.tar.gz |

## 4. Immediate Containment Playbook
1. Isolate patient zero workstation 10.60.15.44 (EXEC-WKS-44) via EDR immediately.
2. Block external dropper 203.0.113.140 and C2/exfil server 198.51.100.210 at perimeter firewall and DNS.
3. Reset compromised privileged credentials and inspect FIN-SRV-50 (10.60.30.50) ADMIN$ for win_audit_svc.exe.
4. Preserve PCAP and carved artifacts under SHA-256 chain of custody for legal and executive breach notification.
