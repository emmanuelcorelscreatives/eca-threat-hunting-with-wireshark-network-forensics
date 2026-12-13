# Unusual DNS names and TXT: independent offline Academy lab

Open **practice-v2.pcap** in Wireshark on Ubuntu. Compare question-name labels and distinct names over the same window, then match the TXT question to its recorded answer. The earlier A-only `practice.pcap` and the hypothetical `txt-example.csv` are separate resources. Both captures were built offline and contain practice data.

Use Wireshark/TShark and Python 3.10+ from the extracted kit directory on Ubuntu. The retained command and GUI evidence used Wireshark/TShark 4.4.0 on Ubuntu 24.04. Record your installed versions and keep any output separate from the supplied files.

Keep the supplied originals separate from working copies. This read-only checker consumes the original without modifying it:

```text
python3 verify-dns-evidence.py --capture practice-v2.pcap --domain edge.academy.test --start 2025-03-10T12:00:00Z --end 2025-03-10T12:00:32Z --tshark tshark
```

For an independent offline rebuild, select an unused output filename (existing files are refused):

```text
python3 offline-builder-v2.py --spec fixture-spec-v2.json --output student-rebuilt.pcap
```

The builder needs only Python's standard library. It does not invoke TShark or send packets. Open a separate copy using Wireshark File → Open. Enter `dns`; inspect decoded questions and matching answers. See the worksheet for the full task and the answer guide after attempting it. Supplied native GUI views are explicitly Linux supplementary evidence and do not claim Windows controls were executed.

Use your own authorized offline capture for the lecture's separate homework. Replace the checker capture/domain/window values with your documented scope; keep absent evidence blank. These synthetic endpoints do not identify any workstation, user or process.
