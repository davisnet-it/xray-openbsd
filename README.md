# X-RAY

### Network Security Intelligence & Active Defense for OpenBSD

![Status](https://img.shields.io/badge/status-active%20development-orange)
![Platform](https://img.shields.io/badge/platform-OpenBSD-yellow)
![Language](https://img.shields.io/badge/language-Go-00ADD8)
![Version](https://img.shields.io/badge/version-0.8-blue)
![Architecture](https://img.shields.io/badge/architecture-self--hosted-green)

## Overview

X-RAY is a lightweight, self-hosted network security intelligence and automated threat containment platform designed for OpenBSD.

It combines passive network monitoring, intrusion detection, threat intelligence, distributed packet capture, web security analytics and automated firewall enforcement into a unified security platform.

Developed and continuously tested in a real-world network environment, X-RAY focuses on operational visibility, architectural simplicity, resource efficiency and rapid threat response.

Unlike traditional monitoring solutions focused primarily on detection and reporting, X-RAY integrates security intelligence with active network defense, enabling automated containment of malicious activity directly at the firewall level.

## Screenshots

### Security Overview

![X-RAY Security Overview](docs/screenshots/overview.jpg)

### Network & PF Intelligence

![X-RAY Network and PF Intelligence](docs/screenshots/network-pf.jpg)


## Core Capabilities

### Network Intelligence

- Passive and transparent network traffic monitoring.
- Real-time traffic analysis.
- Network flow and endpoint identification.
- TLS Server Name Indication (SNI) analysis.
- DNS traffic intelligence.
- Network service and organization identification.
- Historical traffic analytics.

### Intrusion Detection

- Native Suricata integration.
- EVE JSON event processing.
- Security event aggregation and correlation.
- Severity-based event classification.
- Correlation between IDS alerts and PF observations.

### Active Threat Prevention

- Automated reputation-based firewall enforcement.
- Dynamic PF table management.
- Immediate blocking of malicious IP addresses.
- Automatic termination of existing PF states.
- Time-based ban expiration.
- Persistent reputation ban tracking.
- Correlation between threat detection and enforcement.

### Threat Intelligence

- AbuseIPDB integration.
- TAXII threat intelligence feed integration.
- IP reputation assessment.
- External threat intelligence correlation.
- Automated reputation-based security decisions.
- Local threat intelligence storage.

### Web Security Intelligence

- Distributed HTTP access log analysis.
- Web vulnerability scanning detection.
- Suspicious request pattern identification.
- Sensitive resource access detection.
- Automated abuse reporting.
- Correlation between web security events and network-level observations.

### Traffic Anomaly Detection

- Real-time traffic spike detection.
- Configurable detection thresholds.
- Traffic anomaly investigation.
- Automated packet capture (PCAP).
- Historical anomaly tracking.

### FRITZ!Box Integration

X-RAY integrates with AVM FRITZ!Box routers to extend packet capture and network investigation capabilities beyond the local monitoring interface.

This integration is particularly relevant in network architectures where NAT limits the visibility of individual client addresses from the primary monitoring point.

Capabilities include:

- Remote packet capture through FRITZ!Box routers.
- Distributed PCAP acquisition.
- Traffic investigation across multiple network observation points.
- Improved client-level visibility in NAT environments.
- Correlation between network anomalies and remote packet captures.
- Non-intrusive integration with existing network infrastructure.

This approach extends network visibility without requiring additional dedicated monitoring appliances at every observation point.

### Persistent Security Analytics

- SQLite-based persistent storage.
- Historical security event analysis.
- Network traffic statistics.
- Reputation ban tracking.
- Traffic anomaly history.
- Packet capture metadata.

### Security Dashboard

An integrated web-based dashboard provides operational visibility across network traffic, security events and firewall activity.

- Security overview.
- Network and PF statistics.
- Threat intelligence insights.
- Security event correlation.
- Blocked IP addresses.
- Traffic anomaly history.
- Web security intelligence.

### Notifications

- Telegram-based security notifications.
- Security event reporting.
- Operational status updates.
- Threat containment notifications.
- Traffic anomaly alerts.

### X-RAY Relay

X-RAY Relay extends the platform through distributed log acquisition and reliable delivery.

- Remote log collection.
- Persistent local buffering.
- Delivery acknowledgements.
- Checkpoint-based recovery.
- Log rotation handling.
- Recovery following interrupted connectivity.
- Integration with distributed web server environments.

### AI and MCP Integration

X-RAY exposes selected security telemetry through the Model Context Protocol (MCP), enabling integration with AI assistants and external analytical tools.

The objective is to enable contextual security analysis while maintaining local control over infrastructure, telemetry and enforcement decisions.

## Architecture

```text
                      EXTERNAL INTELLIGENCE
                  AbuseIPDB / TAXII / IDS Feeds
                              |
                              v
+---------------------------------------------------------+
|                   NETWORK ENVIRONMENT                   |
|                                                         |
|   Internet Traffic       FRITZ!Box       Web Servers     |
|          |                   |                |         |
|          v                   v                v         |
|     OpenBSD PF          Remote PCAP      X-RAY Relay    |
|     Suricata IDS             |                |         |
|          |                   |                |         |
+----------|-------------------|----------------|---------+
           |                   |                |
           +-------------------+----------------+
                               |
                               v
                  +-------------------------+
                  |      X-RAY ENGINE       |
                  |                         |
                  |   Network Intelligence  |
                  |   Event Correlation     |
                  |   Threat Intelligence   |
                  |   Anomaly Detection     |
                  |   Reputation Engine     |
                  +------------+------------+
                               |
           +---------+---------+---------+---------+
           |         |         |         |         |
           v         v         v         v         v
        SQLite   Dashboard  Telegram    MCP    PF Defense
                                                 |
                                         +-------+-------+
                                         |               |
                                         v               v
                                    Dynamic Ban      State Kill
```

## Active Defense Workflow

X-RAY correlates network security observations with threat intelligence and can automatically enforce containment decisions through OpenBSD PF.

```text
Threat Detection
       |
       v
Event Correlation
       |
       v
Reputation Assessment
       |
       v
Enforcement Decision
       |
       +----------------------+
       |                      |
       v                      v
Dynamic PF Blocking     PF State Termination
       |                      |
       +----------+-----------+
                  |
                  v
       Persistent Ban Tracking
                  |
                  v
          Automatic Expiration
```

By combining dynamic firewall blocking with existing state termination, X-RAY can prevent new connections and interrupt existing tracked network flows associated with malicious endpoints.

## Design Principles

- **OpenBSD-native** — Built around the security and networking capabilities of OpenBSD.
- **Passive by design** — Network observation without unnecessary interference with monitored traffic.
- **Active when required** — Automated firewall enforcement based on security intelligence.
- **Distributed visibility** — Multiple network observation points and remote packet capture.
- **Self-hosted** — No mandatory cloud infrastructure.
- **Data ownership** — Security telemetry and historical data remain under local control.
- **Resource efficiency** — Designed for compact, low-power infrastructure.
- **Architectural simplicity** — Minimal external dependencies.
- **Transparency** — Observable and traceable security decisions.
- **Operational resilience** — Persistent state, recovery mechanisms and reliable data acquisition.

## Technology Stack

| Component | Technology |
|---|---|
| Primary Operating System | OpenBSD |
| Core Engine | Go |
| Firewall | OpenBSD PF |
| Intrusion Detection | Suricata |
| Network Capture | BPF / tcpdump |
| Remote Packet Capture | AVM FRITZ!Box |
| Persistence | SQLite |
| Frontend | HTML, CSS, JavaScript |
| Threat Intelligence | AbuseIPDB, TAXII |
| Log Collection | X-RAY Relay |
| Notifications | Telegram |
| AI Integration | Model Context Protocol (MCP) |

## Target Environments

X-RAY is designed for:

- OpenBSD-based network gateways.
- Advanced home networks and homelabs.
- Self-hosted infrastructure.
- Small network security environments.
- Security research and experimentation.
- Distributed network monitoring.
- Privacy-conscious infrastructure.

## Project Status

**Current development series: 0.8**

X-RAY is under active development and currently operates in a real-world network environment.

This repository represents the initial public introduction of the project.

Source code, architecture documentation, installation procedures and configuration examples will be introduced progressively as the platform is prepared for its initial public source code release.

The project is currently focused on operational reliability, security enforcement, configuration portability and documentation.


## Documentation

- [System Architecture](docs/architecture.md)
- [Development Roadmap](docs/roadmap.md)
- [Security Policy](SECURITY.md)
- [Changelog](CHANGELOG.md)
- [License](LICENSE)


## Roadmap

### Public Preview — 0.8

- Public project documentation.
- Architecture overview.
- Source code preparation.
- Security and configuration review.
- Initial public source code release.

### Portability and Reliability — 0.9

- Configuration standardization.
- Reproducible installation procedures.
- Automated regression testing.
- Extended threat intelligence capabilities.
- FRITZ!Box integration documentation.
- Distributed log collection improvements.
- MCP interface documentation.
- Enhanced security enforcement controls.

### Stable Release — 1.0

- Stable and documented core architecture.
- Complete installation and configuration guides.
- Operational troubleshooting documentation.
- Validated upgrade and recovery procedures.
- Documented security and deployment requirements.

## Security Considerations

X-RAY includes automated firewall enforcement capabilities that can directly affect network connectivity.

Reputation-based security decisions may produce false positives. Automated blocking should therefore be configured according to the operational requirements and risk tolerance of each deployment.

Packet captures and security telemetry may contain sensitive information and must be handled appropriately.

External threat intelligence services may require API credentials and are subject to their respective terms of use.

FRITZ!Box integration capabilities may vary depending on router model and firmware version.

X-RAY is not intended to replace a comprehensive security strategy.

## Contributing

The project is currently being prepared for its initial public source code release.

Technical feedback, architectural discussions and suggestions are welcome through GitHub Issues.

Contribution guidelines will be introduced alongside the public source code.

## License

The project is intended to be released under a permissive open-source license.

Final licensing details will be published alongside the initial source code release.

## Acknowledgements

X-RAY builds upon the capabilities of several established technologies and open-source projects:

- OpenBSD
- Packet Filter (PF)
- Suricata
- Go
- SQLite
- AbuseIPDB
- TAXII
- Model Context Protocol

X-RAY is an independent project and is not affiliated with or endorsed by the organizations behind these technologies.

## Author

**Davis**

Personal technology projects, Unix systems, network security and retrocomputing.

Website: [www.davisnet.it](https://www.davisnet.it)

---

**Observe. Correlate. Understand. Defend.**
