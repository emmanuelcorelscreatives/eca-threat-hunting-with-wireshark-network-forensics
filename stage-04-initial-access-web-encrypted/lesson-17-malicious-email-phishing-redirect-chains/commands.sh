#!/usr/bin/env bash
# Stage 4 · Lesson 17: Investigating Malicious Email Delivery & Phishing Redirect Chains in PCAPs
# Emmanuel Corels Academy — Threat Hunting & Network Forensics with Wireshark Mastery
set +H
PCAP="lesson17_phishing_chain.pcap"

# 1. Capture scope and duration
capinfos -c -u -e -y "$PCAP"

# 2. Protocol Hierarchy Statistics (spot SMTP/IMF and HTTP urlencoded-form)
tshark -r "$PCAP" -q -z io,phs

# 3. Lab 1 — SMTP envelope commands & server responses (TCP Stream 2)
tshark -r "$PCAP" -Y 'smtp.req.command || smtp.response.code' -T fields \
  -e frame.number -e frame.time_relative -e tcp.stream -e ip.src -e ip.dst \
  -e smtp.req.command -e smtp.req.parameter -e smtp.response.code

# 4. Lab 1 — Spoofed IMF display headers (From vs Reply-To vs Subject)
tshark -r "$PCAP" -Y 'imf' -T fields \
  -e frame.number -e tcp.stream -e imf.from -e imf.to -e imf.reply_to -e imf.subject

# 5. Lab 1 — Full SMTP TCP Stream 2 transcript (X-Mailer: KingPhisher/1.15 & tracking URL)
tshark -r "$PCAP" -q -z follow,tcp,ascii,2

# 6. Lab 2 — DNS A-record resolution timeline
tshark -r "$PCAP" -Y 'dns.flags.response == 1' -T fields \
  -e frame.number -e frame.time_relative -e dns.qry.name -e dns.a

# 7. Lab 2 — Full HTTP request & 3-hop 302 redirect chain
tshark -r "$PCAP" -Y 'http.request || http.response.code == 302 || http.response.code == 200' -T fields \
  -e frame.number -e frame.time_relative -e tcp.stream -e ip.src -e ip.dst \
  -e http.request.method -e http.host -e http.request.uri -e http.response.code -e http.location

# 8. Lab 2 — Unbroken browser Referer lineage (including decoy portal landing)
tshark -r "$PCAP" -Y 'http.referer' -T fields \
  -e frame.number -e tcp.stream -e http.host -e http.request.uri -e http.referer

# 9. Lab 3 — Extract URL-decoded credentials & MFA code from HTTP POST
tshark -r "$PCAP" -Y 'http.request.method == "POST"' -T fields \
  -e frame.number -e frame.time_relative -e tcp.stream -e ip.src -e ip.dst \
  -e http.host -e http.request.uri -e urlencoded-form.key -e urlencoded-form.value

# 10. Lab 3 — Follow credential harvest TCP Stream 6
tshark -r "$PCAP" -q -z follow,tcp,ascii,6

# 11. Lab 3 — Verify decoy redirect landing on legitimate portal (TCP Stream 7)
tshark -r "$PCAP" -q -z follow,tcp,ascii,7
