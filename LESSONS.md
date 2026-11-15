# Lesson materials

Emmanuel Corels Academy · Threat Hunting with Wireshark: Network Forensics

[Start here](README.md) · [Setup and safety](SETUP.md) · [Full curriculum](curriculum.json)

Use this index in course order. Each link opens the material for that lesson; read its setup, complete its worksheet, then compare with the answer guide. Concept exercises require no capture. Packet labs identify their own supplied files and expected results. Supplemental synthetic data does not replace an unavailable video case or establish a real incident.

Stage 1 Lesson 1 retains its legacy `lesson-00` folder name; it is the introduction, not an extra lesson. Stage 1 Lesson 7 supplies a concept skills check, not a diagnostic capture. Capture-free routes deliberately keep packet fields unfilled.

## Stage 1: Course orientation

| Lesson | Title | Start |
|---|---|---|
| 1.1 | Course Introduction | [Concept exercise](materials/concept-worksheets-v1/stage-01/lesson-00/README.md) |
| 1.2 | What You Will Be Able to Investigate | [Concept exercise](materials/concept-worksheets-v1/stage-01/lesson-02/README.md) |
| 1.3 | Threat Hunting, Monitoring and Incident Response | [Concept exercise](materials/concept-worksheets-v1/stage-01/lesson-03/README.md) |
| 1.4 | Read the Network Story Before Naming the Attack | [Practice material](practice/packet-foundations/lessons/network-story.md) |
| 1.5 | What a Packet Can and Cannot Prove | [Practice material](practice/packet-foundations/lessons/evidence-boundaries.md) |
| 1.6 | How the Practical Investigations Work | [Concept exercise](materials/concept-worksheets-v1/stage-01/lesson-06/README.md) |
| 1.7 | Your Starting Skills Check | [Concept exercise](materials/concept-worksheets-v3/stage-01/lesson-07/README.md) |

## Stage 2: Stage 2 — Build a Reliable and Isolated Analysis Lab

| Lesson | Title | Start |
|---|---|---|
| 2.1 | Choose the Minimum Practical Lab | [Practice material](practice/minimum-practical-lab/README.md) |
| 2.2 | Install and Verify the Analysis Tools | [Practice material](materials/stage-2/lesson-2/README.md) |
| 2.3 | Create Your Threat Hunting Profile | [Practice material](materials/stage-2/lesson-3/README.md) |
| 2.4 | Understand Where the Capture Comes From | [Concept exercise](materials/concept-worksheets-v1/stage-02/lesson-04/README.md) |
| 2.5 | Collect Controlled Traffic Safely | [Concept exercise](materials/concept-worksheets-v3/stage-02/lesson-05/README.md) |
| 2.6 | Troubleshoot the Lab Before You Hunt | [Practice material](materials/stage-2/lesson-6/lab-readiness/setup.md) |

## Stage 3: Stage 3 — Evidence Quality, Capture Limits and Preservation

| Lesson | Title | Start |
|---|---|---|
| 3.1 | Inspect the Capture Before the Payload | [Concept exercise](materials/concept-worksheets-v3/stage-03/lesson-01/README.md) |
| 3.2 | Preserve Originals and Work on Copies | [Practice material](practice/preserve-originals/README.md) |
| 3.3 | Check Truncation, Drops and Missing Directions | [Practice material](materials/stage-3/lesson-3/capture-gaps/README.md) |
| 3.4 | Make Time Comparable Across Sources | [Concept exercise](materials/concept-worksheets-v3/stage-03/lesson-04/README.md) |
| 3.5 | Handle Sensitive Packet Content | [Concept exercise](materials/concept-worksheets-v1/stage-03/lesson-05/README.md) |
| 3.6 | Write an Evidence Intake Note | [Concept exercise](materials/concept-worksheets-v1/stage-03/lesson-06/README.md) |

## Stage 4: Stage 4 — Turn a Suspicion into a Testable Hunt

| Lesson | Title | Start |
|---|---|---|
| 4.1 | Start with a Question Worth Answering | [Concept exercise](materials/concept-worksheets-v1/stage-04/lesson-01/README.md) |
| 4.2 | Choose Hypothesis, Baseline or Intelligence Entry Points | [Concept exercise](materials/concept-worksheets-v1/stage-04/lesson-02/README.md) |
| 4.3 | Map Behaviour to ATT&CK Carefully | [Practice material](materials/stage-4/lesson-3/README.md) |
| 4.4 | Define the Pivots and Stop Conditions | [Concept exercise](materials/concept-worksheets-v3/stage-04/lesson-04/README.md) |
| 4.5 | Project 1: The Unexpected Outbound Connection | [Practice material](materials/stage-4/lesson-5/project-1-supplemental/README.md) |
| 4.6 | Debrief the Hunt and Set the Next Action | [Concept exercise](materials/concept-worksheets-v1/stage-04/lesson-06/README.md) |

## Stage 5: Stage 5 — Build Precise Filters and Useful Analyst Views

| Lesson | Title | Start |
|---|---|---|
| 5.1 | Capture Filters and Display Filters Solve Different Problems | [Concept exercise](materials/concept-worksheets-v1/stage-05/lesson-01/README.md) |
| 5.2 | Compose Filters with Clear Boolean Logic | [Practice material](practice/boolean-filter-logic/README.md) |
| 5.3 | Work with Fields, Strings and Repeated Values | [Practice material](practice/fields-strings-repeated-values/README.md) |
| 5.4 | Add Columns That Answer the Hunt Question | [Practice material](practice/columns-hunt/README.md) |
| 5.5 | Color, Comment and Bookmark the Evidence | [Practice material](materials/stage-5/lesson-5/README.md) |
| 5.6 | Test a Filter Against Positive and Negative Examples | [Practice material](practice/filter-positive-negative/README.md) |

## Stage 6: Stage 6 — Read TCP, UDP and Reassembled Conversations

| Lesson | Title | Start |
|---|---|---|
| 6.1 | Read TCP Setup, Transfer and Teardown | [Practice material](practice/packet-foundations/lessons/tcp-sequence.md) |
| 6.2 | Interpret Retransmissions and Expert Information | [Practice material](materials/stage-6/lesson-2/README.md) |
| 6.3 | Follow Streams Without Losing Context | [Practice material](practice/follow-stream-context/README.md) |
| 6.4 | Understand Reassembly and Decode As | [Practice material](materials/stage-6/lesson-4/README.md) |
| 6.5 | Investigate UDP and ICMP Conversations | [Practice material](practice/packet-foundations/lessons/udp-icmp.md) |
| 6.6 | Recognize Fragmentation and Offload Artifacts | [Practice material](materials/stage-6/lesson-6/README.md) |

## Stage 7: Stage 7 — Baseline Hosts, Services and Traffic Patterns

| Lesson | Title | Start |
|---|---|---|
| 7.1 | Establish the Environment and Asset Roles | [Practice material](materials/stage-7/lesson-1/README.md) |
| 7.2 | Use Protocol Hierarchy for First-Pass Triage | [Practice material](practice/protocol-hierarchy-firstpass/setup.md) |
| 7.3 | Pivot Through Endpoints and Conversations | [Practice material](materials/stage-7/lesson-3/README.md) |
| 7.4 | Build Time-Based Views with I/O Graphs | [Practice material](materials/stage-7/lesson-4/README.md) |
| 7.5 | Compare Like-for-Like Baselines | [Concept exercise](materials/concept-worksheets-v1/stage-07/lesson-05/README.md) |
| 7.6 | Prioritize Anomalies with a Decision Log | [Practice material](materials/stage-7/lesson-6/setup.md) |

## Stage 8: Stage 8 — Scale Packet Triage with TShark and Capture Utilities

| Lesson | Title | Start |
|---|---|---|
| 8.1 | Translate a GUI Filter into TShark | [Practice material](practice/translate-gui-filter-tshark/README.md) |
| 8.2 | Export Fields for a Timeline | [Practice material](practice/export-fields-timeline/README.md) |
| 8.3 | Summarize Endpoints and Conversations in Batches | [Practice material](materials/stage-8/lesson-3/README.md) |
| 8.4 | Split, Merge and Inspect Captures | [Practice material](practice/split-merge-inspect-captures/README.md) |
| 8.5 | Project 2: Build a Repeatable Triage Pack | [Practice material](materials/stage-8/lesson-5/repeatable-triage-pack/README.md) |
| 8.6 | Verify the Automation Against the Packets | [Practice material](practice/project-2/verify-automation/README.md) |

## Stage 9: Stage 9 — Investigate DNS Behaviour and Suspicious Resolution

| Lesson | Title | Start |
|---|---|---|
| 9.1 | Follow a Complete DNS Transaction | [Practice material](materials/stage-9/lesson-1/README.md) |
| 9.2 | Analyze Failures, Bursts and Repeated Lookups | [Practice material](practice/dns-failure-bursts/README.md) |
| 9.3 | Investigate Unusual Names and Record Types | [Practice material](practice/unusual-dns-names-record-types/setup.md) |
| 9.4 | Pivot from a Name to Subsequent Connections | [Practice material](materials/stage-9/lesson-4/README.md) |
| 9.5 | Handle Missing DNS and Encrypted Resolution | [Concept exercise](materials/concept-worksheets-v3/stage-09/lesson-05/README.md) |
| 9.6 | Triage a Suspicious DNS Case | [Practice material](practice/dns-triage-three-patterns/setup.md) |

## Stage 10: Stage 10 — Reconstruct Web Delivery and Initial Access Clues

| Lesson | Title | Start |
|---|---|---|
| 10.1 | Read HTTP Requests and Responses as a Sequence | [Request/response pairing task](materials/stage-10/lesson-2/setup.md) · [Foundations exercise](practice/packet-foundations/lessons/http-sequence.md) |
| 10.2 | Investigate Redirects and Download Chains | [Practice material](materials/stage-10/lesson-2/README.md) |
| 10.3 | Inspect Headers, Forms and Content Types | [Practice material](practice/http-header-form-practice/README.md) |
| 10.4 | Export Visible Objects for Safe Examination | [Practice material](materials/stage-10/lesson-4/README.md) |
| 10.5 | Project 3: The Suspicious Download | [Practice material](practice/suspicious-download/README.md) |
| 10.6 | Explain What HTTPS Hides | [Practice material](materials/stage-10/lesson-6/README.md) |

## Stage 11: Stage 11 — Recognize Scanning, Discovery and Network Anomalies

| Lesson | Title | Start |
|---|---|---|
| 11.1 | Investigate Port and Host Fan-Out | [Practice material](practice/port-host-fanout/README.md) |
| 11.2 | Analyze Failed and Partial Connections | [Practice material](materials/stage-11/lesson-2/README.md) |
| 11.3 | Examine ARP, DHCP and Local Discovery | [Practice material](practice/arp-dhcp-local-discovery/README.md) |
| 11.4 | Investigate Name-Resolution Anomalies | [Practice material](materials/stage-11/lesson-4/README.md) |
| 11.5 | Compare Authorized Scanners and Adversarial Discovery | [Practice material](practice/scanner-authorization/README.md) |
| 11.6 | Build a Discovery Scope Map | [Practice material](practice/discovery-scope-map/README.md) |

## Stage 12: Stage 12 — Investigate Authentication and Credential-Related Signals

| Lesson | Title | Start |
|---|---|---|
| 12.1 | Recognize Common Authentication Conversations | [Concept exercise](materials/concept-worksheets-v1/stage-12/lesson-01/README.md) |
| 12.2 | Distinguish Failures, Retries and Suspicious Bursts | [Practice material](materials/stage-12/lesson-02/README.md) |
| 12.3 | Inspect Cleartext Exposure in Training Traffic | [Practice material](practice/cleartext-training-practice/README.md) |
| 12.4 | Understand Ticket and Relay Investigation Limits | [Practice material](materials/stage-12/lesson-4/README.md) |
| 12.5 | Project 4: Discovery Followed by Authentication Activity | [Practice material](practice/project-4-auth-followup/README.md) |
| 12.6 | Write a Credential-Risk Escalation | [Concept exercise](materials/concept-worksheets-v1/stage-12/lesson-06/README.md) |

## Stage 13: Stage 13 — Find and Validate Beacon-Like Behaviour

| Lesson | Title | Start |
|---|---|---|
| 13.1 | Define a Beaconing Hypothesis | [Concept exercise](materials/concept-worksheets-v3/stage-13/lesson-01/README.md) |
| 13.2 | Measure Inter-Arrival Timing | [Practice material](materials/stage-13/lesson-2/README.md) |
| 13.3 | Interpret Jitter, Gaps and Long-Lived Sessions | [Practice material](materials/stage-13/lesson-3/README.md) |
| 13.4 | Compare Direction, Size and Session Reuse | [Practice material](materials/stage-13/lesson-4/README.md) |
| 13.5 | Rule Out Updates, Monitoring and Keepalives | [Practice material](practice/rule-out-ordinary-traffic/README.md) |
| 13.6 | Document a Beacon Candidate | [Practice material](materials/stage-13/lesson-6/README.md) |

## Stage 14: Stage 14 — Investigate TLS, QUIC and Visibility Limits

| Lesson | Title | Start |
|---|---|---|
| 14.1 | Read the Visible TLS Handshake | [Practice material](materials/stage-14/lesson-1/README.md) |
| 14.2 | Use Server Names and Certificates Carefully | [Practice material](practice/server-names-certificates/README.md) |
| 14.3 | Decrypt a Controlled TLS Session | [Practice material](materials/stage-14/lesson-3/README.md) |
| 14.4 | Troubleshoot Decryption Expectations | [Practice material](practice/tls-decryption-expectations/README.md) |
| 14.5 | Recognize HTTP/2, QUIC and HTTP/3 Boundaries | [Practice material](materials/stage-14/lesson-5/README.md) |
| 14.6 | Hunt When Names and Payloads Are Hidden | [Practice material](practice/hidden-flow/README.md) |

## Stage 15: Stage 15 — Investigate DNS Tunneling and Alternative Channels

| Lesson | Title | Start |
|---|---|---|
| 15.1 | Define the Channel and the Observable Claim | [Concept exercise](materials/concept-worksheets-v3/stage-15/lesson-01/README.md) |
| 15.2 | Analyze Query Shape, Diversity and Volume | [Practice material](materials/stage-15/lesson-2/README.md) |
| 15.3 | Use Timing and Direction to Strengthen the Case | [Practice material](practice/dns-timing-direction/README.md) |
| 15.4 | Examine Synthetic Encoded Training Content | [Practice material](materials/stage-15/lesson-4/README.md) |
| 15.5 | Review ICMP and Unusual-Port Candidates | [Practice material](practice/icmp-unusual-port/README.md) |
| 15.6 | Build a Channel Investigation Worksheet | [Concept exercise](materials/concept-worksheets-v3/stage-15/lesson-06/README.md) |

## Stage 16: Stage 16 — Correlate a Multi-Protocol Command-and-Control Case

| Lesson | Title | Start |
|---|---|---|
| 16.1 | Start from a Weak Indicator and Expand Carefully | [Practice material](materials/stage-16/lesson-1/README.md) |
| 16.2 | Build a Host-to-Infrastructure Timeline | [Concept exercise](materials/concept-worksheets-v1/stage-16/lesson-02/README.md) |
| 16.3 | Evaluate Fingerprints and Infrastructure Similarity | [Concept exercise](materials/concept-worksheets-v1/stage-16/lesson-03/README.md) |
| 16.4 | Project 5: The Quiet Callback | [Practice material](practice/project5-quiet-callback/README.md) |
| 16.5 | Challenge Your Own C2 Conclusion | [Practice material](materials/stage-16/lesson-5/README.md) |
| 16.6 | Deliver a C2 Investigation Brief | [Concept exercise](materials/concept-worksheets-v3/stage-16/lesson-06/README.md) |

## Stage 17: Stage 17 — Investigate SMB and Windows East-West Activity

| Lesson | Title | Start |
|---|---|---|
| 17.1 | Establish Normal Windows Network Relationships | [Practice material](practice/windows-normal-relationships/README.md) |
| 17.2 | Read SMB Sessions and Visible Operations | [Practice material](materials/stage-17/lesson-2/README.md) |
| 17.3 | Analyze Administrative Shares and File Transfers | [Practice material](materials/stage-17/lesson-3/README.md) |
| 17.4 | Correlate RPC and Service-Related Traffic | [Practice material](materials/stage-17/lesson-4/README.md) |
| 17.5 | Track Internal Fan-Out and Sequencing | [Practice material](practice/internal-fanout-sequencing/README.md) |
| 17.6 | Write a Lateral-Movement Hypothesis | [Concept exercise](materials/concept-worksheets-v1/stage-17/lesson-06/README.md) |

## Stage 18: Stage 18 — Investigate Remote Services Across Platforms

| Lesson | Title | Start |
|---|---|---|
| 18.1 | Recognize Remote-Service Session Patterns | [Concept exercise](materials/concept-worksheets-v3/stage-18/lesson-01/README.md) |
| 18.2 | Understand Encrypted Remote-Access Limits | [Concept exercise](materials/concept-worksheets-v1/stage-18/lesson-02/README.md) |
| 18.3 | Correlate Remote Access with Identity Events | [Practice material](practice/ssh-auth-correlation/README.md) |
| 18.4 | Investigate Pivoting and Multi-Hop Sequences | [Practice material](materials/stage-18/lesson-4/README.md) |
| 18.5 | Project 6: The Internal Hop | [Practice material](practice/project-6-internal-hop-supplement/setup.md) |
| 18.6 | Scope the Response Without Overreaching | [Practice material](materials/stage-18/lesson-6/README.md) |

## Stage 19: Stage 19 — Detect and Quantify Potential Data Exfiltration

| Lesson | Title | Start |
|---|---|---|
| 19.1 | Define What Data Loss Would Mean in the Case | [Concept exercise](materials/concept-worksheets-v1/stage-19/lesson-01/README.md) |
| 19.2 | Analyze Upload Patterns and Directionality | [Practice material](practice/upload-directionality/README.md) |
| 19.3 | Look for Low-Volume and Staged Transfers | [Practice material](practice/low-volume-staged-transfers/README.md) |
| 19.4 | Measure Bytes Without Double Counting | [Concept exercise](materials/concept-worksheets-v1/stage-19/lesson-04/README.md) |
| 19.5 | Distinguish Backup, Synchronization and Exfiltration | [Practice material](practice/backup-purpose-comparison/README.md) |
| 19.6 | State the Data-Loss Confidence Level | [Concept exercise](materials/concept-worksheets-v1/stage-19/lesson-06/README.md) |

## Stage 20: Stage 20 — Reconstruct a Multi-Stage Network Intrusion

| Lesson | Title | Start |
|---|---|---|
| 20.1 | Build a Consistent Case Time Window | [Concept exercise](materials/concept-worksheets-v2/stage-20/lesson-01/README.md) |
| 20.2 | Connect Entry, Callback and Internal Activity | [Practice material](materials/stage-20/lesson-2/README.md) |
| 20.3 | Trace Collection and Outbound Transfer Clues | [Practice material](materials/stage-20/lesson-3/README.md) |
| 20.4 | Project 7: From Suspicious Download to Outbound Transfer | [Practice material](materials/stage-20/lesson-4/README.md) |
| 20.5 | Handle a Misleading Lead and Missing Evidence | [Practice material](practice/misleading-lead-missing-evidence/README.md) |
| 20.6 | Present the Incident Narrative | [Concept exercise](materials/concept-worksheets-v1/stage-20/lesson-06/README.md) |

## Stage 21: Stage 21 — Use Packet Evidence in Incident Response

| Lesson | Title | Start |
|---|---|---|
| 21.1 | Fit Hunting into the Response Process | [Concept exercise](materials/concept-worksheets-v1/stage-21/lesson-01/README.md) |
| 21.2 | Write a High-Value Escalation | [Concept exercise](materials/concept-worksheets-v3/stage-21/lesson-02/README.md) |
| 21.3 | Choose the Next Evidence Collection | [Concept exercise](materials/concept-worksheets-v1/stage-21/lesson-03/README.md) |
| 21.4 | Recommend Containment with Operational Context | [Practice material](practice/containment-decision/supplemental-scenario.md) |
| 21.5 | Verify Containment and Look for Recurrence | [Practice material](materials/stage-21/lesson-5/README.md) |
| 21.6 | Project the Lessons into Recovery and Improvement | [Concept exercise](materials/concept-worksheets-v1/stage-21/lesson-06/README.md) |

## Stage 22: Stage 22 — Build a Defensible Network Forensics Report

| Lesson | Title | Start |
|---|---|---|
| 22.1 | Create a Unified Evidence Timeline | [Practice material](practice/unified-evidence-timeline/README.md) |
| 22.2 | Separate Facts, Inferences and Unknowns | [Concept exercise](materials/concept-worksheets-v2/stage-22/lesson-02/README.md) |
| 22.3 | Make Packet Citations Reproducible | [Practice material](practice/packet-citations/README.md) |
| 22.4 | Write the Technical Investigation Narrative | [Concept exercise](materials/concept-worksheets-v1/stage-22/lesson-04/README.md) |
| 22.5 | Write the Executive Summary | [Concept exercise](materials/concept-worksheets-v1/stage-22/lesson-05/README.md) |
| 22.6 | Peer-Review the Case and Fix Weak Claims | [Concept exercise](materials/concept-worksheets-v2/stage-22/lesson-06/README.md) |

## Stage 23: Stage 23 — Turn Hunts into Reusable Detections

| Lesson | Title | Start |
|---|---|---|
| 23.1 | Choose the Durable Behaviour to Monitor | [Practice material](materials/stage-23/lesson-1/README.md) |
| 23.2 | Write a Reusable Hunt Playbook | [Concept exercise](materials/concept-worksheets-v4/stage-23/lesson-02/README.md) |
| 23.3 | Translate Packet Findings into Detection Logic | [Concept exercise](materials/concept-worksheets-v1/stage-23/lesson-03/README.md) |
| 23.4 | Test Against Benign and Suspicious Cases | [Practice material](materials/stage-23/lesson-4/README.md) |
| 23.5 | Tune Thresholds to the Environment | [Practice material](practice/environment-thresholds/README.md) |
| 23.6 | Plan Ownership, Monitoring and Review | [Practice material](materials/stage-23/lesson-6/README.md) |

## Stage 24: Stage 24 — Capstone: Lead a Complete Threat Hunt

| Lesson | Title | Start |
|---|---|---|
| 24.1 | Receive the Capstone Case Brief | [Practice material](practice/capstone-intake/setup.md) |
| 24.2 | Plan the Investigation and Preserve the Evidence | [Concept exercise](materials/concept-worksheets-v2/stage-24/lesson-02/README.md) |
| 24.3 | Project 8: Investigate the Unfamiliar Incident | [Practice material](practice/unfamiliar-incident/README.md) |
| 24.4 | Defend the Findings Under Review | [Concept exercise](materials/concept-worksheets-v3/stage-24/lesson-04/README.md) |
| 24.5 | Compare with the Annotated Solution | [Concept exercise](materials/concept-worksheets-v2/stage-24/lesson-05/README.md) |
| 24.6 | Complete Your Portfolio and Next-Step Plan | [Concept exercise](materials/concept-worksheets-v4/stage-24/lesson-06/README.md) |

