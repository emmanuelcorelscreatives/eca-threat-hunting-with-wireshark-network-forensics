# Read SMB sessions and visible operations

On Ubuntu, open `practice.pcap` in Wireshark and map TCP port 17452 to NBSS. Pair setup, share, and file-operation requests with their responses, then compare the shortened `window-ended.pcapng` separately. The full capture contains controlled SMB2 client/server operations recorded on IPv4 loopback. Neither file establishes a real incident, operator identity, or permission.

Start with setup.md, then worksheet.md and worksheet.csv. Use answer-guide.md only after attempting the exercise. The complete package includes the actual full capture, a deliberately shortened variant, collection receipts, executable collector, exact fixture checker and actual CLI observations. No GUI walkthrough was executed for this package; the Wireshark navigation below is learner instruction, not screenshot evidence. The capture's wall clock is the collector host's recorded clock, not an independently verified event date.

All address fields are 127.0.0.1. Distinguish client and server using TCP ports: client 43770, server 17452. The share is TRAINING, a nonadministrative share. No external endpoint, production credentials, or mounts are involved. The unencrypted lab makes fields visible; it does not demonstrate recovering SMB3 encrypted content. This small Impacket server is a teaching endpoint, not a model of Windows auditing or full Samba behavior.

Collection-time source: collector-at-collection.py is the exact script used for the original fixture. collect_lab.py is a later safety repair with unconditional cleanup. CreateAction5 is an observed Impacket server quirk, displayed as Unknown; its standard creation/overwrite meaning remains unresolved.
