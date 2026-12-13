# Decode a documented DNS TXT value

On Ubuntu, open a working copy of `practice.pcap` and identify the exact DNS TXT response field. Use the documented Base64 format to compare `T0s=` with the harmless reference `OK`. Keep the separate `TEFC`/`LAB` explanation distinct from the supplied packet value. The fixture was built offline; a successful representation check does not establish encryption, tunneling, or exposure.

Start with [setup.md](setup.md), read [case-brief.md](case-brief.md), complete [worksheet.md](worksheet.md), then compare [answer-guide.md](answer-guide.md). The tiny downloadable `practice.pcap`, reference `marker.json`, safe offline builder, independent raw checker, actual command outputs and native GUI evidence are included. Use only an unchanged copy of this author fixture or another explicitly authorized file. No network access, credentials, or packet transmission is needed.

`execution.json` records actual successful local build/check/TShark commands, byte-identical scratch rebuild, existing-file refusal and four rejected corrupt inputs. These observations were on the author’s Linux host. They do not assert that Windows commands were executed. Native images show genuine Linux Wireshark 4.4.0 behavior; Windows 11 Wireshark 4.4 learners use the same named menus and fields, with platform-specific layout differences.
