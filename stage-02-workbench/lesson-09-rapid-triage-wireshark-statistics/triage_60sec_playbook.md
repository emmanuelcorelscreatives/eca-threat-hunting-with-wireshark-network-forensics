# The 60-Second 4-Panel Wireshark Rapid Triage Playbook

**Instructor:** Emmanuel Corels — Emmanuel Corels Academy  
**Mental Model:** *Air Traffic Control Radar Tower* — Scan the entire airspace at 30,000 feet before zooming into a single aircraft.

---

## Step 1: Protocol Hierarchy (`Statistics -> Protocol Hierarchy` | `tshark -q -z io,phs`)
- **Question answered:** *What protocols exist in this capture, and do any of them NOT belong here?*
- **Red flags:**
  - Legacy or cleartext protocols on modern networks (`telnet`, `ftp`, `tftp`, `http` on non-standard ports).
  - Unusually large byte counts inside `icmp` (normal pings are ~64–98 bytes; 800+ bytes suggests ICMP tunneling).
  - Massive raw `data` under `tcp` (bulk unparsed binary transfer or custom C2/exfiltration protocol).

## Step 2: Conversations (`Statistics -> Conversations` | `tshark -q -z conv,tcp`)
- **Question answered:** *Who is talking to whom, how much data moved, and in which direction?*
- **Two mandatory sorts:**
  1. **Sort by Bytes (descending):** Surfaces data exfiltration and staging immediately. Check **Bytes A->B vs. Bytes B->A** for stark outbound asymmetry (e.g., `94 kB` outbound vs. `1.9 kB` inbound).
  2. **Sort by Packets (descending):** Surfaces scanners, brute-forcers, and high-frequency beacons that hide at the bottom of a byte-sorted list.
- **Instant Pivot:** Right-click any suspicious row -> **Apply as Filter -> Selected -> A <-> B** to isolate the exact stream in the main packet list.

## Step 3: Endpoints (`Statistics -> Endpoints` | `tshark -q -z endpoints,ip`)
- **Question answered:** *Which single host is the busiest talker, scanner, or external peer?*
- **Red flags:**
  - **High Packets / Low Bytes ratio** (e.g., `10.20.5.77`: 72 packets, 3,888 bytes = ~54 bytes/pkt) -> SYN scanner or port sweep.
  - **Low Packets / High Bytes ratio** (e.g., `198.51.100.44`: 16 packets, 13,472 bytes = ~842 bytes/pkt) -> ICMP tunnel or bulk payload transfer.
  - **Extreme Tx Bytes >> Rx Bytes** on an internal workstation (e.g., `10.20.5.33`: 101,614 Tx bytes vs. 8,909 Rx bytes) -> active data exfiltration.

## Step 4: I/O Graphs (`Statistics -> I/O Graphs` | `tshark -q -z io,stat,5`)
- **Question answered:** *When did the burst, scan, or exfiltration actually happen?*
- **Red flags:**
  - Sudden **Packet Spike with Low Bytes** (e.g., `5–10s`: 62 frames, 4.2 kB) -> automated scan burst.
  - Sudden **Byte Spike** (e.g., `15–25s`: 96 kB in 10 seconds) -> bulk exfiltration window.
  - Clicking any spike in Wireshark's **I/O Graphs** jumps the Packet List directly to that exact timestamp!

---

— **Emmanuel Corels** | Emmanuel Corels Academy
