# NIDPS - Operations Guide

## Project Overview

AI Network Intrusion Detection and Prevention System (NIDPS)
combines machine-learning flow classification, behavioral
intrusion detection, and controlled firewall prevention.

The application provides a Streamlit Security Operations
Dashboard for monitoring real network events.

## System Architecture

Network Traffic (Npcap / Scapy)
    |
    v
Packet Capture
    |
    v
Flow Processing + Behavioral Detection
    |
    +--> ML Flow Classification
    |
    +--> PortScan Detection
              |
              v
        Prevention Engine
              |
              +--> DRY_RUN: Simulated response
              |
              +--> REAL: Lab-restricted firewall enforcement
                            |
                            v
                    Independent Cleanup Task
                            |
                            v
                    Firewall Recovery Verification

Detection events, telemetry, and enforcement evidence
are displayed through the Streamlit dashboard.

## Environment

Validated development environment:

- Windows 11
- Python virtual environment (.venv)
- VS Code with PowerShell
- Npcap and Scapy
- Streamlit, pandas, Plotly, psutil
- VirtualBox isolated Ubuntu laboratory

## Setup

Open PowerShell in the repository root.

Create a virtual environment if one does not already exist:

    py -m venv .venv

Activate it:

    .\.venv\Scripts\Activate.ps1

If a requirements.txt file is provided, install dependencies:

    python -m pip install -r requirements.txt

Otherwise, install the dependencies specified by the project's
existing environment and setup instructions.

Npcap is required for Windows packet capture.

Model artifacts and other required runtime assets must be
available at the paths expected by the backend.

## Start Dashboard

From the repository root:

    .\.venv\Scripts\python.exe -m streamlit run dashboard\app.py --server.address 127.0.0.1

Open:

    http://127.0.0.1:8501

## Start Detection

In the Dashboard:

1. Select Ethernet 2.
2. Select DRY_RUN.
3. Click Start.
4. Observe live packet telemetry and recorded events.
5. Click Stop for graceful shutdown.

DRY_RUN is the default and recommended mode.

## Terminal-Based Detection

    .\.venv\Scripts\python.exe src\run_detection.py --interface "Ethernet 2" --prevention-mode DRY_RUN --stop-file ".nidps_terminal_stop.signal"

To request graceful shutdown, run from a separate PowerShell
terminal in the same repository:

    New-Item -ItemType File -Path ".nidps_terminal_stop.signal" -Force

Remove the signal file after the process exits:

    Remove-Item ".nidps_terminal_stop.signal" -ErrorAction SilentlyContinue

## Dashboard Features

- Start and Stop Detection
- Current Session and Historical Session selection
- Real packet capture telemetry
- ML Flow Classification
- Behavioral PortScan Alerts
- Prevention Decision Tracking
- Firewall Enforcement Event History
- Live Windows Firewall Verification
- Recorded Cleanup and Recovery Evidence
- Event Analytics and Timeline
- CSV Event Export

## Prevention Modes

### DRY_RUN

- Produces simulated enforcement events.
- Does not add firewall blocking rules.
- Recommended for demonstrations.

### REAL

Restricted to the isolated VirtualBox laboratory.

Validated configuration:

- Source IP: 192.168.56.101
- Destination IP: 192.168.56.1
- Interface: Ethernet 2
- Protocol: TCP
- Destination Port: 8765
- Block duration: 60 seconds

REAL requires:

- Administrator privileges
- Explicit lab-block authorization
- Installed cleanup script
- Independent Windows Scheduled Task
- Verification that the lab adapter and safety restrictions match

Do not use REAL mode on production networks.

## Automatic Recovery

Firewall enforcement schedules an independent cleanup task
before applying the temporary laboratory firewall block.

The cleanup task runs under the Windows SYSTEM account.

Recovery evidence includes:

1. Firewall enforcement event.
2. Cleanup log entry.
3. Subsequent read-only Windows Firewall verification.

Rule absence is a point-in-time result and does not, by itself,
prove which process removed a rule.

## Runtime Files

- outputs/detection_*.json: Recorded detection events
- .nidps_dashboard_runtime/session.json: Dashboard session state
- .nidps_dashboard_runtime/telemetry_*.json: Live packet telemetry
- .nidps_dashboard_runtime/firewall_verifications.json: Saved checks
- C:\ProgramData\NIDPSLab\cleanup.log: Cleanup evidence

Runtime files should not be committed as demonstration results
unless intentionally sanitized and documented.

## Known Limitations

- Incident correlation primarily uses IP addresses and timing.
- A unique incident_id is not consistently propagated through
  the complete detection/prevention lifecycle.
- Packet telemetry reports accepted IPv4 TCP/UDP packets
  processed by the capture callback, not every network frame.
- Logged flows may lag active flows due to expiration and flushing.
- Capture activity is not equivalent to full pipeline health.
- Firewall verification is a point-in-time check.
- Historical enforcement does not imply an active firewall rule.
- REAL prevention is restricted to the validated laboratory.
