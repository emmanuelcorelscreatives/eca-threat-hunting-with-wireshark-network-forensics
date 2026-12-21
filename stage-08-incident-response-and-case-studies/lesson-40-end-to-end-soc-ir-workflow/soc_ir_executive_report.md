# SOC Incident Response Report — ECA-IR-2026-040

## 1. Executive Summary
- **Severity:** HIGH (Confirmed Internal Data Collection & External Exfiltration)
- **Compromised Endpoint:** `FIN-WKSTN-04` (`10.80.10.42`)
- **External C2 Infrastructure:** `cdn-updates-sync.com` (`198.51.100.88`)
- **Impact:** Synthetic finance ledger (`/finance/q4_ledger.csv`) collected from `10.80.10.15:8080` and exfiltrated via HTTP POST to `198.51.100.88:8080/api/v1/upload`.
- **Timeline Span:** `2026-12-21 09:14:12 UTC` to `2026-12-21 09:17:15 UTC` (7 key events).

## 2. Chain of Custody (SHA-256)
- Raw Capture (`lesson40_soc_ir_incident.pcapng`): `9323b5c05ee552c4841a97fb2dbe6966cf41363d19118b5f8640731cdd639914`
- Sliced Evidence (`ir_evidence_10_80_10_42.pcapng`): `01361d6325c7b61c782a7e4b4d3282f3c24eb6cedce1e85de243b184ff1d2be3`

## 3. Chronological MITRE ATT&CK Timeline (UTC)
| Frame | Timestamp (UTC) | Tactic | Technique | Action |
|---:|---|---|---|---|
| 2 | 2026-12-21 09:14:12 | Initial Access | T1189 | DNS lookup cdn-updates-sync.com -> 198.51.100.88 |
| 6 | 2026-12-21 09:14:13 | Initial Access | T1105 | HTTP GET http://cdn-updates-sync.com/updates/invoice_viewer.ps1 (stager download) |
| 16 | 2026-12-21 09:14:48 | Collection | T1005 | HTTP GET http://10.80.10.15:8080/finance/q4_ledger.csv (internal finance ledger) |
| 26 | 2026-12-21 09:15:30 | Command & Control | T1071.001 | HTTP POST http://198.51.100.88:8080/api/v1/telemetry (periodic C2 beacon) |
| 36 | 2026-12-21 09:16:00 | Command & Control | T1071.001 | HTTP POST http://198.51.100.88:8080/api/v1/telemetry (periodic C2 beacon) |
| 46 | 2026-12-21 09:16:30 | Command & Control | T1071.001 | HTTP POST http://198.51.100.88:8080/api/v1/telemetry (periodic C2 beacon) |
| 56 | 2026-12-21 09:17:15 | Exfiltration | T1041 | HTTP POST http://198.51.100.88:8080/api/v1/upload (staged data exfiltration) |

## 4. Carved HTTP Artifacts
| Filename | Size (Bytes) | SHA-256 |
|---|---:|---|
| `invoice_viewer.ps1` | 324 | `795ef9bf1f04b21d9e1a51a090ce3287c01b62d2a3847f83a61d91285d9bd02c` |
| `q4_ledger.csv` | 398 | `716160e0a71e74f43eff6a25b4b3044a4826bfa49fdf91881f5478530eff6919` |
| `telemetry` | 95 | `d518702afccd3d33d0c095d891240b5144bf5294b1443b69831a23bf53bc1f00` |
| `telemetry(1)` | 27 | `179ba3d61b14c6046e28720775073d029031e1b31f24a90d7bba0d600e5f43dd` |
| `telemetry(2)` | 95 | `c1589f604ee6d2b98a5f98a1c51a660083da1b0f8807e771dc1078622ca2e66f` |
| `telemetry(3)` | 27 | `25de977e09d7102ff68e8cbb77febfe5268b4dffa982c61653d89498fcbab1c6` |
| `telemetry(4)` | 95 | `4178b3f4ccf8c1d21078836f433750651c3652345511220336ae415326a40c8b` |
| `telemetry(5)` | 27 | `29605bbcd5681ab7ace931815d829f11c1b97803e81cc0b9a43d0c3c5b4893db` |
| `upload` | 398 | `716160e0a71e74f43eff6a25b4b3044a4826bfa49fdf91881f5478530eff6919` |
| `upload(1)` | 57 | `a4f20506da2feffbf1cce71b2bf69cfca5b75105e419c0106fb09c20c70d5f09` |

## 5. Immediate Containment & Remediation
1. Isolate `FIN-WKSTN-04` (`10.80.10.42`) at the EDR and switch port level.
2. Block `198.51.100.88` and sinkhole `cdn-updates-sync.com` at perimeter firewall and DNS.
3. Rotate credentials used on `FIN-WKSTN-04` and audit access logs on `10.80.10.15:8080`.
4. Preserve `lesson40_soc_ir_incident.pcapng` and `ir_evidence_10_80_10_42.pcapng` with verified SHA-256 hashes.
