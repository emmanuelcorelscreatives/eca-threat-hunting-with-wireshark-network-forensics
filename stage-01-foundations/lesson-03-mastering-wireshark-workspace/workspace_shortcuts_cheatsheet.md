# Wireshark Workspace Shortcuts Cheat Sheet (Lesson 3)

## The three panes
| Pane | What it shows | Detective analogy |
| --- | --- | --- |
| Packet List (top) | One row per packet | Security camera event log |
| Packet Details (middle) | Decoded protocol layers of the selected packet | Structured crime scene report |
| Packet Bytes (bottom) | Raw bytes in hexadecimal and text | Sealed raw fingerprints |

- Down / Up: move through the Packet List, or through fields in Packet Details.
- Right / Left: expand / collapse a layer or field in Packet Details.
- Clicking a field in Packet Details highlights the matching bytes in Packet Bytes.
- Ctrl+F: open the packet find bar. Ctrl+G: Go to packet number.

## Time Display Format (View > Time Display Format)
| Format | Use it for |
| --- | --- |
| Seconds Since Beginning of Capture (default) | Timing inside one file |
| Seconds Since Previous Displayed Packet (delta) | Beaconing, latency, bursts |
| Date and Time of Day | Local-time correlation |
| UTC Date and Time of Day | Correlation with firewall, EDR and SIEM logs |

You can also jump between formats with keyboard shortcuts (Ctrl+Alt plus a number). Their exact numbering differs between Wireshark versions, so check the View > Time Display Format submenu, which shows the shortcut assigned on your system.

## Evidence annotation
- Ctrl+M: mark / unmark the selected packet (the row turns black with light text).
- Ctrl+Alt+C: add or edit a packet comment (saved inside the capture file; a comment icon appears beside the packet number).

## Columns
- Click a column header to sort by that column; click the No. header to restore capture order.
- Right-click a field in Packet Details > Apply as Column (for example Time delta from previous displayed frame, or HTTP Host).

## tshark time formats
- tshark -t ud : UTC date and time of day
- tshark -t dd : delta since previous displayed packet
