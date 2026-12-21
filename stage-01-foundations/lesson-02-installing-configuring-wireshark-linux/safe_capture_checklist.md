# Safe Capture Checklist · Before Every Investigation

From Lesson 2 of *Threat Hunting & Network Forensics with Wireshark* by Emmanuel Corels (Emmanuel Corels Academy).

1. **Run the Wireshark GUI as a normal user**, never with `sudo` or as root. Dissectors parse untrusted packets.
2. **Confirm dumpcap capabilities and wireshark group membership.**
   - `getcap /usr/bin/dumpcap` should show `cap_net_admin,cap_net_raw=eip`
   - `id` should list the `wireshark` group
3. **Capture only on authorized interfaces**, and pick the interface that carries the evidence you need (`tshark -D`, `ip -br link`).
4. **Save captures as pcapng** so interface names, nanosecond timestamps and metadata are preserved (`tshark -i lo -c 8 -w capture.pcapng`).
5. **Disable network name resolution for hostile PCAPs**: Preferences → Name Resolution → uncheck *Resolve network IP addresses*, so no DNS lookups for indicators of compromise leave your workstation.

Least privilege · Authorized capture · No external lookups on suspicious evidence
