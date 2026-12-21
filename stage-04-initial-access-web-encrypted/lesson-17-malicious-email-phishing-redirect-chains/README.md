# Stage 4 · Lesson 17: Investigating Malicious Email Delivery & Phishing Redirect Chains in PCAPs

**Course:** Threat Hunting & Network Forensics with Wireshark Mastery  
**Instructor:** Emmanuel Corels (Emmanuel Corels Academy)  
**Lab PCAP:** `lesson17_phishing_chain.pcap` (124 packets, 75.615 seconds, 100% synthetic RFC 1918 / RFC 5737 capture)

## Incident Overview
This lab reconstructs a complete 75-second enterprise phishing compromise from initial spoofed SMTP delivery through a 3-hop HTTP 302 redirect chain, credential and MFA harvesting, and a silent decoy redirect back to the legitimate internal portal.

| Phase | Protocol / Stream | Key Forensic Evidence |
|---|---|---|
| **Stage 1 · Spoofed Email Delivery** | SMTP / IMF (TCP Stream 2) | `198.51.100.44` -> `192.168.70.25:25`; `EHLO mail.invoice-verify-mail.test`; `MAIL FROM: billing@invoice-verify-mail.test` vs forged `From: "Payroll Support" payroll@ecacademy-lab.local`; `Reply-To: collect@drop-box-mail.test`; `X-Mailer: KingPhisher/1.15`; tracking link `http://click-track.promo-relay.test/r?id=88421&u=schen` |
| **Stage 2 · DNS & 3-Hop 302 Chain** | DNS + HTTP (Streams 3–5) | Rapid 1.1s DNS burst: `click-track.promo-relay.test` (`203.0.113.21`) -> `302 Found` -> `cdn-edge-redirect.test` (`203.0.113.32`) -> `302 Found` -> `sso-ecacademy-login.test` (`203.0.113.77`) -> `200 OK` spoofed SSO login form |
| **Stage 3 · Credential Harvest & Decoy** | HTTP POST + Decoy (Streams 6–7) | Frame 96 (67.540s): `POST /auth/capture` with `email=sarah.chen@ecacademy-lab.local`, `pass=AutumnPayroll2026!`, `mfa_code=492817`; attacker responds `302 Found` -> `http://portal.ecacademy-lab.local/home` (`192.168.70.50`), leaking phishing `Referer` on internal portal logs |

## Files Included
- `lesson17_phishing_chain.pcap` — Synthetic RFC 1918 / RFC 5737 capture
- `commands.sh` — All `capinfos` and `tshark` forensic commands demonstrated in Lesson 17
- `ground_truth_outputs.txt` — Verified stdout for every command
- `generate_lab_pcap.py` — Reproducible Scapy packet generator

## Immediate SOC Containment Checklist
1. Force password reset for `sarah.chen@ecacademy-lab.local` and revoke all active SSO sessions / MFA tokens.
2. Block attacker mail relay `198.51.100.44` and phishing infrastructure `203.0.113.21`, `203.0.113.32`, `203.0.113.77`.
3. Block domains `invoice-verify-mail.test`, `drop-box-mail.test`, `click-track.promo-relay.test`, `cdn-edge-redirect.test`, and `sso-ecacademy-login.test`.
4. Hunt internal web proxy and corporate portal logs for `Referer` headers containing `sso-ecacademy-login.test` to identify any additional compromised users.
