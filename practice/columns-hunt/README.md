# Add Columns That Answer the Hunt Question

Open a working copy of `column-hunt-synthetic.pcap` on Ubuntu. Build the columns in the worksheet, inspect a packet where each field applies, then check a row where it does not. Start with setup.md and compare answer-guide.md after your own checks. The addresses and names belong to this practice file, not an incident.

The 15-frame practice.pcap preserves the earlier baseline. Use the richer 20-frame column-hunt-synthetic.pcap for the complete exercise, including visible TLS ClientHello SNI and repeated DNS answer fields. Both are synthetic. rich-fields.tsv and base-fields.tsv contain actual TShark4.4.0 extractions. All work is offline; no traffic is sent. Screenshots document an isolated native Linux Wireshark4.4.0 demonstration, not a learner's completed work or Windows/macOS testing.
