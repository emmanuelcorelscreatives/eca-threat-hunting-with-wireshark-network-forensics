# Lesson 3 Practice Lab: Mastering the Wireshark Workspace

File: lesson03_workspace_timeline.pcap (synthetic). Use only captures you are authorised to analyse.

1. Run capinfos on the lab capture. How many packets does it contain, and what is its duration?
2. Open the capture in Wireshark as an unprivileged user. Identify the Packet List, Packet Details and Packet Bytes panes.
3. Select the first DNS query and expand each layer in Packet Details. Click the queried name: which bytes are highlighted in Packet Bytes?
4. Use View > Time Display Format to switch to UTC Date and Time of Day. What is the UTC time of packet 1?
5. Switch to Seconds Since Previous Displayed Packet. Find the HTTP requests spaced about 30 seconds apart. Which host do they go to, and which URI do they request? (Hint: display filter  http.request )
6. Find the port-probe burst: where do many packets arrive only fractions of a second apart?
7. Mark the first beacon request with Ctrl+M, then add the comment "possible C2 beacon, thirty second interval" with Ctrl+Alt+C.
8. Add two columns: Time delta from previous displayed frame, and HTTP Host.
9. In the terminal, reproduce the UTC and delta views with tshark -t ud and tshark -t dd.
10. Switch the Time column back to UTC and click the No. header so the list is in capture order.

## Suggested answers
- 3: The bytes of the DNS query name are highlighted in both the hex and text columns.
- 5: The repeated requests go to cdn-sync.example.net and request /api/v1/status, about 30 seconds apart, which is consistent with C2 beaconing.
- 6: The burst of failed TCP connection attempts from the port probe.
