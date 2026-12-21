#!/usr/bin/env bash
# Stage 6 · Lesson 31: Spotting NTLM Relay, Pass-the-Hash & Credential Theft Artifacts on the Wire
# Emmanuel Corels Academy — Verified Ground-Truth Commands

set -euo pipefail
PCAP="lesson31_ntlm_pth.pcapng"

# 1. Capture overview & malformed packet sanity check
capinfos -c -u -d "$PCAP"
echo -n "Malformed packets: "
tshark -r "$PCAP" -Y '_ws.malformed' | wc -l

# 2. Full NTLMSSP timeline across SMB2 (445) & HTTP (80)
tshark -r "$PCAP" -Y 'ntlmssp' -T fields -E header=y \
  -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e tcp.dstport \
  -e ntlmssp.messagetype -e ntlmssp.ntlmserverchallenge \
  -e ntlmssp.auth.username -e ntlmssp.auth.hostname

# 3. Deterministic NTLM Relay & Responder check (Type 2 Server Challenges)
tshark -r "$PCAP" -Y 'ntlmssp.messagetype == 2' -T fields -E header=y \
  -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e tcp.stream \
  -e ntlmssp.ntlmserverchallenge

# 4. Verify identical relayed NTLMv2 NTResponse (Type 3 Authenticate)
tshark -r "$PCAP" -Y 'ntlmssp.messagetype == 3' -T fields -E header=y \
  -e frame.number -e ip.src -e ip.dst -e ntlmssp.auth.domain \
  -e ntlmssp.auth.username -e ntlmssp.auth.hostname -e ntlmssp.auth.ntresponse

# 5. SMB2 Signing Posture Audit (sign_enabled vs sign_required)
tshark -r "$PCAP" -Y 'smb2.cmd == 0 && smb2.flags.response == 1' -T fields -E header=y \
  -e frame.number -e ip.src -e ip.dst -e smb2.sec_mode.sign_enabled -e smb2.sec_mode.sign_required

# 6. HTTP NTLM Credential-Harvesting Trap (port 80)
tshark -r "$PCAP" -Y 'http && (http.www_authenticate || http.authorization)' -T fields -E header=y \
  -e frame.number -e ip.src -e ip.dst -e http.response.code \
  -e ntlmssp.messagetype -e ntlmssp.ntlmserverchallenge -e ntlmssp.auth.username

# 7. Kerberos port 88 absence check & Pass-the-Hash multi-host fan-out
echo -n "Kerberos port 88 frames: "
tshark -r "$PCAP" -Y 'tcp.port == 88 || udp.port == 88' | wc -l
tshark -r "$PCAP" -Y 'ntlmssp.messagetype == 3 && ip.src == 10.10.31.99' -T fields -E header=y \
  -e frame.number -e frame.time_relative -e ip.src -e ip.dst \
  -e ntlmssp.auth.domain -e ntlmssp.auth.username -e ntlmssp.auth.hostname

# 8. Post-auth admin share tree connects & credential dump artifacts
tshark -r "$PCAP" -Y 'smb2.tree && smb2.filename' -T fields -E header=y \
  -e frame.number -e ip.src -e ip.dst -e smb2.tree -e smb2.filename

# 9. Automated Python NTLM Relay & Pass-the-Hash Hunter
python3 ntlm_pth_hunter.py "$PCAP"
