#!/usr/bin/env bash
# Stage 7, Lesson 38 — Exact Commands (Emmanuel Corels | Emmanuel Corels Academy)
set -euo pipefail

# 1. Verify packet counts and 0 malformed frames across all 3 captures
for f in captures/*.pcapng; do
  printf "%-32s pkts=%3d malformed=%d\n" "$f" "$(tshark -r "$f" 2>/dev/null | wc -l)" "$(tshark -r "$f" -Y '_ws.malformed' 2>/dev/null | wc -l)"
done

# 2. Inspect structured IOC watchlist
cat ioc_watchlist.json

# 3. Lab 1: Streaming tshark subprocess hunter (finance_vlan_02.pcapng)
python3 tshark_stream_hunter.py captures/finance_vlan_02.pcapng ioc_watchlist.json

# 4. Lab 2: Layered pyshark deep inspector (dmz_web_03.pcapng)
python3 pyshark_deep_inspect.py captures/dmz_web_03.pcapng ioc_watchlist.json

# 5. Lab 3: Multi-PCAP batch IOC scanner + SIEM JSON report
python3 batch_ioc_scanner.py captures ioc_watchlist.json soc_triage_report.json
