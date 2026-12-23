# NIDPS - Final Demonstration Runbook

## Demonstration Goal

Show a complete AI-assisted network monitoring workflow:

Capture -> Detection -> Response -> Enforcement -> Recovery

## Before the Presentation

- Confirm that the repository opens correctly in VS Code.
- Confirm the Python environment is available.
- Confirm Npcap and model assets are installed.
- Confirm Ethernet 2 is the correct laboratory interface.
- Confirm no leftover lab firewall rule is active.
- Confirm a valid historical detection session is available.
- Use DRY_RUN for the default live demonstration.

## Part 1 - Project Introduction

Explain the project objective:

Detect malicious network behavior using ML classification
and behavioral analysis, then provide controlled responses
with visible verification evidence.

## Part 2 - Architecture

Explain the system components:

1. Network packet capture using Scapy/Npcap.
2. Network-flow processing and ML inference.
3. Behavioral PortScan detection.
4. Prevention decision and firewall worker.
5. JSON event logging and live telemetry.
6. Streamlit Security Operations Dashboard.

## Part 3 - Dashboard Walkthrough

Open:

    http://127.0.0.1:8501

Demonstrate:

- Monitoring controls
- Session selection
- Flow classification metrics
- Behavioral alerts
- Security analytics
- Event timeline
- Prevention Center
- Event Explorer

Explain that live and historical sessions are separated.

## Part 4 - Demonstrate Recorded DRY_RUN Evidence

Use the recorded DRY_RUN PortScan session.

Verified example:

- 109 recorded events
- 106 ML flows
- 1 Behavioral PortScan alert
- 1 Prevention event
- 1 Firewall event
- 0 actual blocks

Explain:

A behavioral alert may identify a PortScan even if the
ML model classifies the individual network flows as benign.

The prevention action is simulated, not enforced.

## Part 5 - Demonstrate REAL Prevention Evidence

Use the previously recorded REAL session.

Show:

- PORT_SCAN detection
- REAL prevention decision
- Firewall event with enforced = True
- Historical Windows Firewall rule evidence
- Recorded cleanup result
- Subsequent verification of rule absence

Validated laboratory rule:

    NIDPS-LAB-BLOCK-19216856101

Validated cleanup result:

    2026-12-23 04:41:01 +02:00 | SUCCESS | Rule absent

Explain that this was a controlled historical laboratory test.

Do not rerun real enforcement during a presentation unless
the full lab safety checklist has been completed and an
independent cleanup mechanism is confirmed operational.

## Part 6 - Show Live Monitoring

Start a DRY_RUN detection session.

Explain the distinction between:

- Packets Captured: packets accepted by the capture callback
- Recorded ML Flows: completed and logged flow decisions
- Recorded Events: all event types
- Last Packet: most recent accepted packet timestamp
- Capture Activity: recent observed traffic, not a health guarantee

Validated live telemetry test:

- 250 packets captured
- 11 recorded ML flows
- Graceful stop status: STOPPED

These are historical test measurements, not current metrics.

## Part 7 - Stop and Review

Click Stop.

Confirm the process exits and session telemetry shows STOPPED.

Open the newly recorded session in the history selector.

Show that detection and telemetry are retained for review.

## Part 8 - Limitations and Future Work

Discuss:

- Explicit incident IDs and stronger event correlation
- More comprehensive capture health signals
- Broader attack detection evaluation
- Automated deployment and integration testing
- Additional safety controls for production environments

## Closing Statement

NIDPS demonstrates an integrated workflow for capturing
network traffic, classifying flows, detecting behavioral
attacks, reporting controlled prevention decisions, and
verifying laboratory recovery using recorded evidence.
