# Threat Hunting with Wireshark: Network Forensics

Emmanuel Corels Academy · EMMANUEL CORELS

A practical workspace for the course's **24 stages and 145 lessons**: offline packet labs, concept worksheets, case records, evidence templates and answer guides.

## Start here

1. Download the complete repository with GitHub's **Code → Download ZIP** and extract it, or clone it with Git. Open the extracted folder before running commands; a GitHub file preview is not a local download.
2. Follow [setup and safety](SETUP.md). Wireshark opens supplied captures offline; no live collection or administrator/root session is needed for the core exercises.
3. Use the [lesson-by-lesson index](LESSONS.md) to find your current lesson, rather than guessing a folder from its number. Some supplementary worksheets use versioned collection folders.
4. Read the lab's setup, complete the worksheet from your own observations, then compare with its separate answer guide. Record the capture filename, hash, frame numbers, filter and tool version.

## First packet exercise

Open [the DNS baseline guide](practice/dns-baseline/README.md), then load `practice/dns-baseline/captures/synthetic-dns-baseline.pcap` using **File → Open**. Apply the display filter `dns`. This synthetic fixture has six frames: query/reply pairs **1/2, 3/4 and 5/6**. Explain what the packets show before reading the answer section; a DNS answer does not prove a later connection or a compromise.

## Find your materials

- [All lessons in curriculum order](LESSONS.md) — links to the actual supplied exercises.
- [Full curriculum and learning objectives](curriculum.json).
- [Packet foundations](practice/packet-foundations/README.md) — network story, evidence limits, TCP, UDP/ICMP and HTTP practice.
- [Stage 8 Lesson 5: repeatable triage pack](materials/stage-8/lesson-5/repeatable-triage-pack/README.md), then [Lesson 6: verify automation against packets](practice/project-2/verify-automation/README.md).
- Concept worksheet collections: [1](materials/concept-worksheets-v1/index.md), [2](materials/concept-worksheets-v2/index.md), [3](materials/concept-worksheets-v3/index.md), [4](materials/concept-worksheets-v4/index.md). These are complementary collections, not upgrade/install steps.
- [Capstone intake](practice/capstone-intake/setup.md) and [unfamiliar-incident capstone](practice/unfamiliar-incident/README.md).

## Evidence boundaries

Most packet labs are explicitly synthetic, deterministic offline exercises. A few include a genuine controlled laboratory capture; their local guides distinguish that collection from authored scenario context, example host records and hypothetical outcomes. Keep those distinctions when writing your answers. A supplied example, screenshot or answer key is not proof that you performed an operation, that a video case was recovered, or that a real system was compromised.

Capture hashes, packet/stream identifiers, tool results and relevant collection limits are retained for reproducible analysis. Some historical command records have private authoring paths or administrative metadata omitted; they describe past tests, not commands to copy blindly. Use each lab's current setup and supplied relative filenames. Do not treat old document/specification hashes as current download checksums. Existing captures are unchanged except the [DNS triage fixture](practice/dns-triage-three-patterns/setup.md), whose Ethernet client/reply direction was corrected without changing DNS events, timestamps or frame references; its guide and current rebuild receipt identify that correction.

Some native screenshots have only local authoring-path text visibly omitted. Their packet views and controls are unchanged; this is a privacy edit to the supplied image, not a new application run. Where an image hash is recorded, the original hash and the student-copy edit are distinguished.

Never upload private captures, credentials or real investigation records here. Do not execute exported objects, scan targets, try fictional credentials against a service, or enable live capture merely to complete an offline worksheet. Optional live assignments require separate explicit authorization and an isolated lab. See [setup and safety](SETUP.md).
