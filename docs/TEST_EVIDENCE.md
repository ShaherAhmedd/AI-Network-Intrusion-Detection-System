# NIDPS - Validation Evidence

## Validation Summary

The results below were observed during local development
and testing on December 23, 2026, unless otherwise stated.

They are historical test evidence, not live measurements.

## DRY_RUN PortScan Test

Detection log:

    detection_20261223_035232_166231.json

Observed results:

| Metric | Value |
|---|---:|
| Total Events | 109 |
| ML Flows | 106 |
| BENIGN ML Classifications | 106 |
| ML ATTACK Classifications | 0 |
| Behavioral PortScan Alerts | 1 |
| Prevention Events | 1 |
| Firewall Events | 1 |
| Actual Firewall Blocks | 0 |

The PortScan alert identified:

- Source: 192.168.56.101
- Destination: 192.168.56.1
- Unique ports at detection: 50
- Detection window: 5 seconds

The firewall event reported:

- Mode: DRY_RUN
- Action: WOULD_BLOCK
- Status: SIMULATED
- Enforced: false

## Live Dashboard Validation

A recorded session demonstrated:

- 75 total events
- 72 recorded ML flows
- 1 behavioral alert
- 1 prevention event
- 1 firewall event
- 0 real blocks

The dashboard showed updated event metrics while the
capture process was still running.

## REAL Firewall Enforcement

A controlled laboratory test recorded an enabled Windows
Firewall rule with:

- Rule: NIDPS-LAB-BLOCK-19216856101
- Direction: Inbound
- Action: Block
- Enabled: True

The subsequent inspection confirmed that the rule was absent.

The cleanup log contained:

    2026-12-23T04:41:01.5916257+02:00 | SUCCESS | Rule absent

The dashboard also recorded a subsequent firewall verification
and displayed RECOVERY VERIFIED.

This is evidence of successful lab enforcement and subsequent
recovery verification. The current correlation method uses
the firewall rule name and timestamps rather than a unique
incident identifier.

## Packet Telemetry Validation

A separate DRY_RUN traffic test reported:

| Metric | Value |
|---|---:|
| Packets Captured | 250 |
| Recorded ML Flows | 11 |
| Final Telemetry Status | STOPPED |

The last packet was timestamped:

    2026-12-23T02:52:51.198327+00:00

Telemetry was also observed updating periodically with
increasing session uptime.

## Git History

Previously pushed milestones:

- fc67c8e: Dashboard monitoring and event analytics
- 2aa260b: Dashboard-controlled graceful shutdown
- 768dd6b: Prevention lifecycle and live packet telemetry

Branch:

    feature/deep-learning-experiments

## Validation Boundaries

These observations validate the tested laboratory scenarios.
They do not establish performance across all attack types,
network configurations, operating systems, or traffic loads.

The machine-learning results should be evaluated using
independent and representative test datasets before making
general detection-accuracy claims.
