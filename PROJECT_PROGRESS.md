# AI Network Intrusion Detection and Prevention System

## Development Progress ? December 17, 2026

### Current Status

Working Network Intrusion Detection and Prevention prototype with:

- Live network packet capture using Scapy and Npcap.
- CIC-IDS2017 HGB machine learning inference.
- Behavioral PortScan detection.
- Automated prevention decisions.
- Asynchronous Windows Firewall enforcement.
- Temporary firewall blocking within an isolated VirtualBox lab.
- Independent scheduled firewall cleanup.
- JSON event logging.

### Completed Components

1. CIC-IDS2017 machine learning experiments.
2. CICIoT2023 MLP and CNN experiments.
3. Live packet capture.
4. Real-time HGB inference.
5. Behavioral PortScan detection.
6. Prevention Engine with DRY_RUN and REAL modes.
7. FirewallEnforcer adapter.
8. Asynchronous FirewallWorker.
9. 60-second prevention cooldown.
10. Firewall Event JSON serialization.
11. Explicit REAL mode CLI activation.
12. Windows Firewall enforcement script.
13. Scheduled automatic firewall cleanup.
14. End-to-end behavioral PortScan prevention validation.

### Verified End-to-End Test ? December 17, 2026

Laboratory:

- Windows Host: 192.168.56.1
- Ubuntu Target: 192.168.56.101
- Ubuntu Tester: 192.168.56.102
- Network: VirtualBox Host-Only
- Windows Interface: Ethernet 2

Test traffic:

- 70 TCP destination ports scanned from Ubuntu.
- 306 packets captured.
- 76 network flows analyzed.

Detection results:

- HGB BENIGN predictions: 76.
- HGB ATTACK predictions: 0.
- Behavioral PORT_SCAN alerts: 1.

Prevention events:

- BEHAVIORAL: PORT_SCAN.
- PREVENTION: WOULD_BLOCK, REAL, PENDING_ENFORCEMENT.
- FIREWALL: BLOCK, REAL, ACTIVE_PENDING_CLEANUP.

Automatic cleanup:

- Scheduled task executed at 07:45:33.
- Scheduled task exit code: 0.
- Cleanup log success at 07:45:39.
- Firewall rule removal verified.

Network recovery:

- Windows HTTP request succeeded after restarting the test server.
- Ubuntu HTTP request succeeded after restarting the test server.
- HTTP response confirmed: 200.
- The test server was not continuously running throughout the full block/unblock interval.

### Important Technical Notes

- PortScan detection was triggered by the behavioral detector.
- The HGB model classified all 76 analyzed flows as BENIGN.
- Firewall enforcement is restricted to the isolated lab configuration.
- DRY_RUN remains the default mode.
- REAL mode requires explicit CLI authorization and Administrator privileges.
- Firewall cleanup is scheduled before creating the blocking rule.
- Firewall enforcement runs outside the packet-processing thread.
- A 60-second cooldown prevents repeated requests within one worker process.
- The cleanup task is independent of the Python detection process.

### Remaining Work

- Validate continuous HTTP service operation throughout blocking and unblocking.
- Verify firewall rule and cleanup-task configuration during REAL execution.
- Add explicit UNBLOCK_CONFIRMED event generation after independent verification.
- Improve prevention failure recovery and monitoring.
- Evaluate false positives and detection limitations.
- Integrate and validate the frontend dashboard.
- Expand attack detection and prevention coverage.
- Review and consolidate project documentation.

### Safety

REAL enforcement must remain restricted to the VirtualBox Host-Only laboratory.

Do not enable automatic blocking against production systems or external networks.

The test firewall rule and completed cleanup task were removed after validation.
