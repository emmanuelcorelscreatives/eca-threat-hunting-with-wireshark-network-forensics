# Stage 4 · Lesson 18: Analyzing Drive-By Downloads, Staged Payloads & Suspicious HTTP Objects

**Course:** Threat Hunting & Network Forensics with Wireshark Mastery — Emmanuel Corels Academy  
**Instructor:** Emmanuel Corels

## Lab Overview
Investigate a 100% synthetic RFC 1918 / RFC 5737 three-stage drive-by compromise against victim workstation `192.168.80.104`:
1. **Stage 1 (`daily-tech-brief.test` · `203.0.113.40`):** Compromised news article `/articles/cloud-trends.html` injecting an invisible 0×0 `<iframe>` and `<script>` tag.
2. **Stage 2 (`cdn-assets-sync.test` · `203.0.113.55`):** JavaScript loader `/js/loader.js` triggering a User-Agent pivot from Chrome 131 to `WindowsPowerShell/5.1.19041.4046` (with empty `Referer`) to fetch `/updates/stage2_dropper.ps1`.
3. **Stage 3 (`media-cache-node.test` · `203.0.113.88`):** Disguised binary `/img/banner_logo.png` advertising `Content-Type: image/png` (2,048 bytes) while actually carrying Windows `MZ` (`4d 5a`) and `PE` (`50 45 00 00`) headers, contrasted against genuine PNG `site_icon.png` (`89 50 4e 47`, 76 bytes).

## Files Included
- `lesson18_driveby_payloads.pcap` — 70-packet synthetic forensic capture (100% safe, non-executable lab artifacts).
- `commands.sh` — Exact runnable forensic commands demonstrated in Labs 1–3.
- `ground_truth_outputs.txt` — Verified literal stdout for every lab command, including SHA-256 hashes.
- `generate_lab_pcap.py` — Reproducible Scapy generator for the synthetic capture.
