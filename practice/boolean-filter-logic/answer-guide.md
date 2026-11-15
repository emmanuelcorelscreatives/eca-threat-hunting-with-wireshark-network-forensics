# Checked key — measured synthetic filter views

**Read only after predicting.** The manifest and `expected-results.json` contain *authored* ordinals and predictions. For this deterministic PCAP, design ordinals align with decoded `frame.number` 1–20, but they are different kinds of evidence. Each numbered row follows the corresponding full literal expression in the worksheet and `linux-command-NN.stdout.txt`/`windows-command-NN.stdout.txt`. These checks concern only this invented coursework capture, not the unavailable historical incident.

| Filter/check | Measured `frame.number` selections on both platforms |
| --- | --- |
| 01 Source A, `ip.src` | 1, 3, 4, 6, 7, 9, 10, 12, 18, 19 (10) |
| 02 Destination A, `ip.dst` | 2, 5, 8, 11, 13, 17, 20 (7) |
| 03 Either endpoint A, `ip.addr` | 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 17, 18, 19, 20 (17) |
| 04 One-way A→B address branch | 1, 3, 7, 9, 10, 12, 18, 19 (8) |
| 05 Grouped A↔B address branches | 1, 2, 3, 7, 8, 9, 10, 11, 12, 13, 17, 18, 19, 20 (14) |
| 06 Grouped pair, TCP, either port 443, no time | 1, 2, 3, 12, 13, 17, 18, 19, 20 (9) |
| 07 Grouped pair, TCP/443, inclusive-start/exclusive-end window | 2, 3, 12, 13, 17 (5) |
| 08 One endpoint A, TCP/443, same window | 2, 3, 4, 5, 6, 12, 13, 17 (8) |
| 09 Grouped pair, TCP **destination** port 443, same window | 3, 12 (2) |
| 10 Grouped pair, UDP, either port 443 | 10, 11 (2) |
| 11 Missing outer pair parentheses, shared restrictions on reverse branch only | 1, 2, 3, 7, 9, 10, 12, 13, 17, 18, 19 (11) |
| 12 Grouped pair, TCP/8443, same window | ∅ (0) |
| 13 Grouped pair, TCP/8443, no time | ∅ (0) |
| 14 Grouped pair and TCP, no port or time | 1, 2, 3, 7, 8, 9, 12, 13, 17, 18, 19, 20 (12) |

## What changed the view?

Frame **2** is B→A at noon; frame **3** is A→B at 12:00:00.020 UTC. Source A hides frame 2 even though it remains in the PCAP. Destination A shows frame 2 but hides frame 3. `ip.addr == 192.0.2.10` shows either direction and can include other peer C in frames **4–6**. Frames **14–16** are B↔C, not A. The one-way A→B branch includes frame **10**, which is UDP: an address condition alone is not a TCP condition. The A↔B address group includes both directions but also TCP/80 frames **7–9** and UDP frames **10–11**. The independent `ip-conversations.stdout.txt` A↔B row counts **14 frames/732 frame bytes**, not a port/time-filter result.

Put `&& (tcp) && (tcp.port == 443) && frame.time >= "2026-01-01 12:00:00" && frame.time < "2026-01-01 12:05:00"` **after the entire grouped two-direction address choice**. The measured result is row 07's five frames. Replacing just the address group with `(ip.addr == 192.0.2.10)` yields row 08's eight: **4–6** are A↔C. Replacing `tcp.port` with `tcp.dstport` yields row 09's **3,12**; reverse frames **2,13,17** have TCP ports **443→54000**, so destination-only port 443 hides them. `tcp.port` checks either TCP port position; port 443 does not identify TLS or application behavior. For UDP, replace *both* the protocol and port fields: row 10 measures **10,11**, and `linux-command-15.stdout.txt`/the corrected Windows export show **53000→443** and **443→53000**. A native copied detail for frame 10 shows UDP `Length: 8`, with no UDP payload; its checksum status is **Unverified**, not a validation pass.

Time is a half-open UTC interval in the recorded tests. `all-frames.stdout.txt` reports frame **1** at `1767268799.900000000` (11:59:59.900 UTC), frame **2** at `1767268800.000000000` (included noon), frame **17** at `1767269099.999000000` (12:04:59.999 UTC, included), and frame **18** at `1767269100.000000000` (excluded 12:05). Frames **18–20** fail the end boundary. The first captured packet precedes the filter start and the last follows its end; this proves neither full real-world collection coverage nor clock accuracy. The PCAP's precision is **microseconds**, despite nine-place printed timestamps. The validation system timezone was UTC, and a native Windows menu action selected **UTC Date and Time of Day**; neither a possibly stale hover label nor this test environment determines another installation's time setting. Check it before interpreting a UTC window.

Without the **outer** parentheses, `&&` binds more tightly than `||`: the forward A→B branch escapes *all* appended TCP, port, and time requirements. Row 11 has six extras relative to row 07: **1,7,9,10,18,19**. Frame **10** is UDP, **7,9** are TCP with destination port **80**, and **1,18,19** miss the interval. Restore the grouping before interpreting matches. The TCP/8443 negative control measures zero both with and without time (rows 12–13): removing time alone does not fix a wrong port in this fixture. Changing to TCP/443 without time gives row 06's nine, consistent with the **9-frame/486-frame-byte** A:54000↔B:443 TCP-conversation row. Removing port too gives row 14's twelve, including the TCP/80 frames. **Clear** shows the unfiltered display; it cannot recreate uncollected packets.

## Inspect packets, not just a green bar

Native Windows copied details for frames **2, 3, 10, and 17** are actual observations, with expanded screenshots; they await independent assessment beyond the independently passed filter views. Frame **2** is B→A, **443→54000**, UTC noon, `tcp.seq_raw=9000`, `tcp.ack_raw=1001`, `tcp.len=0`. Its **per-packet Flags** section reads `Flags: 0x012 (SYN, ACK)` and `Syn: Set`. Frame **3** is A→B, **54000→443**, 12:00:00.020 UTC, raw seq/ack **1001/9001**, `tcp.len=0`, with `Flags: 0x010 (ACK)` and `Syn: Not set`. Frame **17** is B→A, **443→54000**, 12:04:59.999 UTC, raw seq/ack **9001/1001**, `tcp.len=0`, with `Flags: 0x011 (FIN, ACK)`, `Syn: Not set`, and `Fin: Set`. The native TCP pane's `[Conversation completeness] SYN: Present` describes the *conversation*, not a SYN bit on every packet: it must not be used to label frame 3 or 17 as a SYN. The corrected exported `tcp.flags.str` independently distinguishes SYN/ACK, ACK, and FIN/ACK; use per-packet Flags or a per-packet `tcp.flags.syn` value for a SYN claim. Screenshots do not necessarily show every row contained in the copied expanded text.

`all-frames.stdout.txt` gives frame **1** raw seq/ack **1000/0** and frames **18–20** **1001/9002**, **1001/9002**, and **9002/1002**. The authored SYN and FIN each consume sequence space; an empty payload consumes none. A GUI may display *relative* sequence/acknowledgment values rather than these raw wire values. The authored initial SYN in frame 1 lies **outside** the selected window, so that view does not show the whole synthetic handshake.

TCP frames have `frame.len=frame.cap_len=54` and `tcp.len=0`; UDP frames have 42 frame bytes. The hierarchy's **1,056 frame bytes**, conversation byte totals, and **1,400-byte PCAP file** are not application payload or transferred-file bytes. The decoded DNS and HTTP fields and TCP payload fields are blank. No HTTP request, TLS content, file transfer, process behavior, or malicious activity can be inferred from port numbers or these empty-payload packets; checksum fields in the copied details say **Unverified**. For a separate authorized capture, check accepted syntax and actual packet fields, document observation point, time setting, packet references and clock/coverage limits, and widen an empty view before considering absent or uncollected traffic. This synthetic kit does **not** resolve the lecture's historical question.
