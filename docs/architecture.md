# X-RAY — System Architecture

## 1. Architectural Overview

X-RAY is a distributed network security intelligence and active defense platform built around OpenBSD.

The architecture combines passive network observation, intrusion detection, external threat intelligence, distributed log acquisition and automated firewall enforcement.

Its primary objective is to transform heterogeneous security observations into actionable intelligence while maintaining local control over network infrastructure and security decisions.

X-RAY follows a modular architecture with a clear separation between:

- Data acquisition.
- Intelligence and correlation.
- Persistent storage.
- Security enforcement.
- Visualization and external interfaces.

```mermaid
flowchart TD
    NET[Network Traffic] --> CAP[Passive Packet Capture]
    NET --> PF[OpenBSD PF]
    NET --> IDS[Suricata IDS]

    FRITZ[FRITZ!Box] --> PCAP[Remote PCAP]
    WEB[Web Servers] --> RELAY[X-RAY Relay]

    CAP --> ENGINE[X-RAY Core Engine]
    PF --> ENGINE
    IDS --> ENGINE
    PCAP --> ENGINE
    RELAY --> ENGINE

    TI[External Threat Intelligence] --> ENGINE

    ENGINE --> DB[(SQLite)]
    ENGINE --> REP[Reputation Engine]
    ENGINE --> UI[Security Dashboard]
    ENGINE --> TG[Telegram]
    ENGINE --> MCP[MCP Server]

    REP --> ENF[PF Enforcement]
    ENF --> PF
```

## 2. Architectural Principles

| Principle | Description |
|---|---|
| OpenBSD-native | Integration with native networking and firewall capabilities. |
| Passive observation | Network intelligence without unnecessary interference with monitored traffic. |
| Active defense | Automated containment when security policies require intervention. |
| Local-first | Local processing and persistent storage of security telemetry. |
| Distributed visibility | Acquisition from multiple network observation points. |
| Minimal dependencies | Reduced infrastructure and operational complexity. |
| Traceability | Observable security events and enforcement decisions. |
| Resource efficiency | Suitability for compact, low-power infrastructure. |

## 3. Network Observation Layer

The network observation layer collects information from multiple sources.

### 3.1 Passive Packet Capture

X-RAY observes network traffic through OpenBSD packet capture facilities.

The collected information supports:

- Network flow analysis.
- Source and destination identification.
- Protocol and service identification.
- Traffic volume measurement.
- DNS intelligence.
- TLS SNI analysis.
- Traffic anomaly detection.

Passive observation does not require X-RAY to operate as an application-layer proxy or terminate TLS sessions.

### 3.2 OpenBSD Packet Filter

PF provides both network-level telemetry and active enforcement capabilities.

X-RAY integrates with PF to observe:

- Firewall activity.
- Blocked traffic.
- Active connection states.
- Dynamic address tables.
- Network security events.

PF remains responsible for packet filtering and connection state management.

### 3.3 Suricata Integration

Suricata provides signature-based intrusion detection and protocol-aware security analysis.

X-RAY processes Suricata EVE JSON events and correlates relevant observations with other network and security telemetry.

Supported intelligence sources include:

- IDS alerts.
- DNS events.
- TLS observations.
- Threat intelligence signatures.
- IP reputation alerts.

## 4. Distributed Packet Capture

### 4.1 FRITZ!Box Integration

Network architectures involving NAT can reduce visibility into individual client activity.

When X-RAY observes traffic from an upstream network segment, multiple clients may appear under a single translated source address.

FRITZ!Box integration extends packet capture capabilities to additional network observation points.

```mermaid
flowchart LR
    C1[Client A] --> FRITZ[FRITZ!Box]
    C2[Client B] --> FRITZ
    C3[Client C] --> FRITZ

    FRITZ --> NAT[NAT Boundary]
    NAT --> XRAY[OpenBSD / X-RAY]
    XRAY --> WAN[Internet]

    FRITZ -. Remote PCAP .-> XRAY
```

Remote packet acquisition supports investigation of network anomalies and improves visibility into client activity that may otherwise be obscured by address translation.

The objective is to extend monitoring coverage without deploying dedicated capture appliances on every network segment.

Capture availability and visibility depend on router model, firmware and the selected capture interface.

## 5. Intelligence and Correlation Engine

The X-RAY core engine processes heterogeneous observations and organizes them into actionable security intelligence.

Its responsibilities include:

- Event normalization.
- Security event aggregation.
- Temporal correlation.
- Severity classification.
- Endpoint identification.
- Reputation assessment.
- Historical analysis.
- Enforcement decision processing.

```mermaid
flowchart LR
    A[Raw Observations] --> B[Normalization]
    B --> C[Aggregation]
    C --> D[Correlation]
    D --> E[Security Intelligence]
    E --> F[Visualization]
    E --> G[Enforcement Decision]
    E --> H[Persistent Storage]
```

Correlation is particularly important when multiple systems observe different aspects of the same network activity.

For example, a Suricata alert can be associated with PF observations and external IP reputation information.

## 6. Threat Intelligence

X-RAY integrates external threat intelligence to enrich local network observations.

### 6.1 AbuseIPDB

AbuseIPDB provides IP reputation information that can support security assessment and automated containment decisions.

### 6.2 TAXII

TAXII integration supports the acquisition of structured threat intelligence indicators.

Locally maintained intelligence can be used to support network security analysis and Suricata reputation-based detection.

### 6.3 Intelligence Lifecycle

Threat intelligence requires lifecycle management to avoid relying indefinitely on outdated indicators.

Relevant considerations include:

- Indicator acquisition.
- Confidence assessment.
- Local persistence.
- Periodic synchronization.
- Indicator expiration.
- Integration with detection and enforcement components.

External intelligence is treated as an input to security decisions rather than as an unconditional guarantee of malicious activity.

## 7. Active Threat Prevention

X-RAY implements automated threat containment through OpenBSD PF.

The enforcement mechanism combines dynamic address blocking with termination of existing firewall states.

### 7.1 Dynamic Blocking

When a security event satisfies the configured enforcement criteria, the associated IP address is added to a dedicated PF reputation table.

PF rules enforce the corresponding blocking policy.

### 7.2 State Termination

Adding an address to a firewall table does not necessarily terminate existing stateful connections.

X-RAY therefore integrates PF state termination into its reputation enforcement workflow.

```mermaid
sequenceDiagram
    participant IDS as Detection Source
    participant XRAY as X-RAY
    participant PF as OpenBSD PF
    participant DB as SQLite

    IDS->>XRAY: Security observation
    XRAY->>XRAY: Reputation assessment
    XRAY->>PF: Add address to reputation table
    PF-->>XRAY: Operation result
    XRAY->>PF: Terminate matching states
    PF-->>XRAY: State termination result
    XRAY->>DB: Persist ban and expiration
```

This mechanism prevents new matching connections and interrupts existing tracked flows within the configured enforcement scope.

### 7.3 Ban Lifecycle

Reputation-based bans are associated with expiration information.

The lifecycle includes:

- Enforcement decision.
- PF table insertion.
- Existing state termination.
- Persistent ban tracking.
- Expiration and removal.
- Recovery and restoration following service restart.

### 7.4 Operational Validation

The combined PF blocking and state termination mechanism has been validated against real-world network traffic.

In observed production events, X-RAY successfully added malicious endpoints to its reputation table and terminated associated PF states.

Response times depend on detection latency, processing load and the underlying infrastructure.

## 8. Web Security Intelligence

X-RAY extends network-level intelligence with application-layer observations obtained from HTTP access logs.

The web intelligence component supports identification of:

- Vulnerability scanning.
- Suspicious HTTP request patterns.
- Sensitive resource discovery attempts.
- Automated reconnaissance.
- Abnormal access behavior.

Web security observations can be correlated with network-level activity and IP reputation information.

The platform also supports automated abuse reporting, subject to configuration and reporting policy.

## 9. X-RAY Relay

X-RAY Relay provides distributed log acquisition and reliable delivery between remote systems and the X-RAY engine.

The relay architecture separates log acquisition from central security processing.

```mermaid
flowchart LR
    LOG[Remote Log Files] --> EXP[Log Exporter]
    EXP --> RELAY[X-RAY Relay]
    RELAY --> SPOOL[(Persistent Spool)]
    SPOOL --> CORE[X-RAY Engine]
    CORE -. Delivery Acknowledgement .-> RELAY
    RELAY --> CP[(Checkpoint)]
```

The relay design includes:

- Remote log acquisition.
- Persistent buffering.
- Delivery acknowledgements.
- Checkpoint management.
- Interrupted connectivity recovery.
- Log rotation handling.
- Historical log recovery.

The objective is to minimize data loss across temporary connectivity failures, service restarts and log rotation events.

Log rotation recovery remains an area of ongoing regression testing.

## 10. Traffic Anomaly Detection

X-RAY continuously evaluates network traffic measurements to identify abnormal traffic spikes.

The anomaly detection component supports:

- Configurable detection thresholds.
- Traffic spike identification.
- Endpoint and flow investigation.
- Local packet capture.
- Remote FRITZ!Box packet capture.
- Historical event tracking.

Packet captures provide additional forensic context for investigating significant traffic anomalies.

## 11. Persistence Layer

SQLite provides local persistent storage for security and operational telemetry.

The persistence architecture supports:

- Security event history.
- Network traffic statistics.
- Firewall observations.
- Reputation ban tracking.
- Traffic anomaly history.
- Packet capture metadata.

Packet capture files are maintained separately from structured database records.

Local persistence reduces dependence on external infrastructure and supports historical analysis, recovery and operational continuity.

## 12. Presentation and Integration Layer

### 12.1 Security Dashboard

The web-based dashboard provides operational visibility into the platform.

Its functional areas include:

- Security overview.
- Network intelligence.
- PF activity.
- Threat intelligence.
- Blocked endpoints.
- Traffic anomalies.
- Web security events.

The frontend uses standard web technologies without requiring a heavyweight application framework.

### 12.2 Telegram Notifications

Telegram integration provides asynchronous operational and security notifications.

Notifications complement the dashboard by making significant events visible without requiring continuous manual monitoring.

### 12.3 Model Context Protocol

X-RAY exposes selected security telemetry through the Model Context Protocol.

```mermaid
flowchart LR
    XRAY[X-RAY Engine] --> MCP[MCP Server]
    MCP --> AI[AI Assistant]
    MCP --> TOOL[External Analytical Tools]
```

The MCP interface enables contextual analysis of security telemetry by compatible AI assistants.

The architectural objective is to separate AI-assisted interpretation from deterministic security enforcement.

AI integration should not require transferring control of firewall enforcement to an external language model.

## 13. Deployment Architecture

X-RAY is designed around an OpenBSD-based network observation and enforcement node.

Additional components may operate on separate systems.

| Component | Deployment role |
|---|---|
| X-RAY Core | OpenBSD security and monitoring node. |
| PF | Firewall and stateful enforcement. |
| Suricata | Intrusion detection and network intelligence. |
| SQLite | Local persistent storage. |
| X-RAY Relay | Distributed log acquisition. |
| FRITZ!Box | Additional packet capture observation point. |
| Dashboard | Operational visualization. |
| MCP Server | External analytical integration. |

Deployment topology, interface selection, firewall policy and external integrations depend on the target network environment.

## 14. Security Boundaries

X-RAY operates across multiple trust boundaries.

Important security considerations include:

- Privileged access to packet capture facilities.
- Controlled access to PF enforcement operations.
- Protection of external service credentials.
- Authentication of distributed log acquisition.
- Protection of packet captures and historical telemetry.
- Restricted access to dashboard and analytical interfaces.
- Validation of externally acquired threat intelligence.
- Separation between analytical and enforcement capabilities.

Automated reputation-based blocking can produce false positives and must be configured according to the operational requirements of each deployment.

## 15. Architectural Status

X-RAY is currently in the 0.8 development series and operates in a real-world network environment.

The architecture continues to evolve through operational testing and incremental development.

| Capability | Status |
|---|---|
| Passive network monitoring | Operational |
| PF integration | Operational |
| Suricata integration | Operational |
| Reputation-based blocking | Operational |
| PF state termination | Validated in production |
| AbuseIPDB integration | Operational |
| TAXII integration | Operational |
| SQLite persistence | Operational |
| Web security intelligence | Operational |
| FRITZ!Box packet capture | Implemented |
| X-RAY Relay | Operational, ongoing validation |
| MCP integration | Experimental |
| Portable deployment | Planned |
| Automated installation | Planned |
| Public source code release | In preparation |

## 16. Future Architectural Evolution

Future development will focus on:

- Configuration portability.
- Reproducible deployment.
- Automated regression testing.
- Extended threat intelligence correlation.
- Improved distributed acquisition reliability.
- Documented FRITZ!Box compatibility.
- Expanded analytical interfaces.
- Enhanced security policy controls.
- Stable and documented component interfaces.

---

[X-RAY Project](../README.md)

**Observe. Correlate. Understand. Defend.**
