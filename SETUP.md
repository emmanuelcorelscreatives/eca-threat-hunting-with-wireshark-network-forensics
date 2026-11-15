# Setup and safety

[Course home](README.md) · [Lesson materials](LESSONS.md)

## Required tools

- **Wireshark desktop:** for opening supplied `.pcap`/`.pcapng` files and following GUI exercises. Install a supported official build for your operating system. Menus and fields can vary between versions; each lab records versions where its sample output was obtained.
- **TShark and capture utilities:** only when a lesson asks for command-line analysis. Include TShark during installation and make `tshark` available on your terminal's PATH. Some exercises additionally name `capinfos`, `editcap` or `mergecap`; verify the specific tool before running their commands.
- **Python 3:** only for the provided checkers and optional offline regeneration. Many builders use the standard library; read that lab's `requirements.txt` and setup before assuming all labs have no dependencies. Use an isolated virtual environment when a lab specifies packages. Do not install every dependency across the repository.
- **Spreadsheet application:** only for timeline/CSV/ODS worksheets that request one. Keep the supplied workbook as a template and save your own copy.

Open a terminal in the downloaded repository. For commands in a lab's setup, change into that lab's directory unless the guide explicitly says repository root. On Windows, `py -3` may replace `python3`; in PowerShell, use the installed `tshark.exe` path if it is not on PATH. Do not copy a historical Linux authoring path into a Windows command.

Check only the tools you need:

```sh
tshark --version
python3 --version
```

These commands report versions; they do not start a capture. Ordinary-user offline analysis does not need capture-group membership, a capture driver or elevated privileges. Live-capture driver/permission choices are separate and are not prerequisites for opening these files.

## Offline workflow

1. Open the [lesson index](LESSONS.md), then read that exercise's setup and data dictionary.
2. Preserve the supplied capture; analyze it or a deliberate working copy. Do not rename PCAP bytes to `.pcapng`, or assume a filename mentioned in a lecture is included.
3. In Wireshark, select **File → Open**, choose the lab's actual capture, leave any separate opening read filter empty unless instructed otherwise, and turn off external network-name resolution. Clear the display filter when counting the complete file.
4. Record file identity, collection/example status, time zone, filter and frame references before explaining results. Use display filters in the display-filter bar; do not substitute a capture filter or start an interface.
5. Complete the worksheet before consulting the answer guide. Keep unknown context unknown; expected fixture values are not findings for a different capture.
6. Rebuild only if the lesson asks or you want the optional exercise. Use its actual flags and a fresh scratch output directory; some historical builders overwrite their target. Never direct a builder at a supplied original. Packet generation writes offline files unless that guide explicitly describes an authorized optional live lab.

For the first DNS exercise, from repository root:

```sh
tshark -n -r practice/dns-baseline/captures/synthetic-dns-baseline.pcap -Y dns -T fields -e frame.number -e dns.id -e dns.flags.response -e dns.qry.name -e dns.a
```

Expected: six rows, with queries in frames 1, 3 and 5 and their replies in 2, 4 and 6. The synthetic names end in `.test`. No lookup or live traffic is needed.

## Safety and troubleshooting

- **File not found:** extract the whole download and check your current directory and the lesson's filename. ZIP contents and GitHub web previews are not working directories.
- **Tool not found:** check installation/PATH or use the actual installed executable path. A Python builder does not install Wireshark.
- **Field or menu differs:** record the installed version and consult the lab's version notes; do not invent an expected result or force another capture to match the answer key.
- **No packets after filtering:** clear the filter and confirm the selected capture before changing any data. Absence from one view is not proof an event never happened.
- **Sensitive payloads:** supplied authentication examples are fictional training data. Never try them against a service, publish private notes, or execute exported files. Keep actual incident data outside this public repository.
- **Optional live work:** stop if explicit source/interface/time/storage authorization and isolation are unavailable. Offline completion does not authorize a scan, login attempt, host change or new collection.
