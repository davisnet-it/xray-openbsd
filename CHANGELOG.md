# Changelog

All notable changes to X-RAY are documented in this file.

X-RAY is currently under active development. Versions prior to 1.0.0 may introduce architectural changes, configuration changes and incompatible interfaces.

## [Unreleased]

### Planned

- Initial public source code release.
- Configuration portability and standardization.
- Reproducible installation procedures.
- Automated regression testing.
- Extended FRITZ!Box compatibility documentation.
- MCP interface documentation.
- Security and privilege management review.

## [0.8] — Development Series

### Added

- Automated reputation-based threat containment through OpenBSD PF.
- Immediate termination of existing PF states associated with blocked endpoints.
- Persistent reputation ban tracking with expiration timestamps.
- Dynamic PF reputation table management.
- AbuseIPDB TAXII threat intelligence acquisition.
- Local threat intelligence indicator storage.
- Threat intelligence export for Suricata IP reputation.
- Automated web security abuse reporting.
- Individual malicious request reporting.
- Correlation between Suricata alerts and PF observations.
- Blocked IP address visualization.
- Experimental Model Context Protocol (MCP) integration.
- Distributed web log acquisition through X-RAY Relay.

### Improved

- Real-time security event correlation.
- Automated firewall enforcement.
- Web vulnerability scanning detection.
- Reputation-based security decisions.
- Dashboard consistency across security and network views.
- Telegram security notifications.
- Distributed log acquisition reliability.

### Fixed

- Inconsistent blocked IP counters across dashboard sections and notifications.
- Invalid addresses appearing in blocked IPv4 address lists.
- Existing PF states remaining active after reputation-based blocking.

### Operational Validation

- Automated PF blocking and state termination validated against real-world network traffic.
- Multiple reputation-based containment operations completed successfully.
- Detection-to-enforcement latency of approximately one second observed in a production event.

## [0.7] — Security Intelligence

### Added

- Expanded web security intelligence.
- HTTP access log analysis.
- Suspicious request pattern identification.
- Web reconnaissance detection.
- Security event aggregation.
- External IP reputation enrichment.

### Improved

- Security dashboard presentation.
- Network intelligence correlation.
- Historical security event analysis.

## [0.5] — Network Intelligence

### Added

- Extended passive network intelligence.
- TLS SNI analysis.
- Network organization and service identification.
- Enhanced DNS intelligence.
- Security event correlation.

### Improved

- Separation between network overview and detailed traffic intelligence.
- Dashboard usability.
- Network telemetry classification.

## [0.4] — Persistence and Traffic Investigation

### Added

- SQLite-based persistent storage.
- Historical network traffic statistics.
- Persistent PF observations.
- Traffic spike detection.
- Automated packet capture.
- Traffic anomaly history.
- Remote FRITZ!Box packet capture integration.
- Distributed network observation capabilities.

### Improved

- Operational continuity across service restarts.
- Historical traffic investigation.
- Visibility into network environments involving NAT.

## Early Development

Initial X-RAY development established the core network monitoring and security observation capabilities.

- OpenBSD-native network monitoring.
- Passive packet capture.
- PF statistics and firewall visibility.
- Suricata integration.
- Go-based processing engine.
- Integrated web dashboard.
- Telegram notifications.

---

# X-RAY Relay

X-RAY Relay follows an independent component versioning lifecycle.

## [Relay 0.3.1]

### Added

- Log rotation detection and recovery mechanisms.
- Recovery of unread data from rotated log files.
- Support for historical log recovery.
- Exporter metadata and capability verification.
- Recovery of interrupted log acquisition.

### Improved

- Persistent spool management.
- Checkpoint consistency.
- Delivery acknowledgement handling.
- Log acquisition continuity.

### Validation Status

- Source build and automated tests completed successfully.
- Exporter compatibility verified.
- Historical log recovery validated in production.
- Log acquisition and delivery resumed successfully following deployment.
- Full production log rotation regression validation remains pending.

## [Relay 0.3.0]

### Added

- Distributed log acquisition.
- Remote log exporter integration.
- Persistent local buffering.
- Delivery acknowledgements.
- Checkpoint-based acquisition.
- Integration with X-RAY Web Security Intelligence.

---

## Versioning Strategy

| Version | Objective |
|---|---|
| 0.8 | Initial public preview |
| 0.9 | Portability and operational reliability |
| 1.0 | First stable and documented release |

For architectural details, see [System Architecture](docs/architecture.md).

---

**Observe. Correlate. Understand. Defend.**
