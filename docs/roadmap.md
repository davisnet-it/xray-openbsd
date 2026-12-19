# X-RAY — Development Roadmap

## Vision

X-RAY aims to provide an independent, lightweight and OpenBSD-native platform for network security intelligence, distributed visibility and automated threat containment.

The project prioritizes security, operational reliability, architectural simplicity and local control over network infrastructure.

Development is driven by real-world operational requirements rather than fixed release schedules.

## 0.8 — Public Preview

**Status: In progress**

Objective: establish the public project and prepare the initial source code release.

### Project Foundation

- [x] Public GitHub repository.
- [x] Project documentation.
- [x] Architecture documentation.
- [x] Dashboard screenshots.
- [x] Security policy.
- [x] Private vulnerability reporting.
- [x] Development changelog.
- [ ] Open-source license.
- [ ] Source code publication.

### Core Security Capabilities

- [x] Passive network monitoring.
- [x] OpenBSD PF integration.
- [x] Suricata integration.
- [x] SQLite persistence.
- [x] Reputation-based threat containment.
- [x] Automatic PF state termination.
- [x] AbuseIPDB integration.
- [x] TAXII threat intelligence acquisition.
- [x] Web security intelligence.
- [x] Automated abuse reporting.
- [x] FRITZ!Box remote packet capture.
- [x] Distributed log acquisition through X-RAY Relay.
- [x] Experimental MCP integration.

### Release Preparation

- [ ] Source code security review.
- [ ] Removal of environment-specific configuration.
- [ ] Credential and secret exposure review.
- [ ] Dependency and licensing review.
- [ ] Example configuration files.
- [ ] Minimum deployment requirements.
- [ ] Documented known limitations.

### Exit Criteria

The initial source code can be published without exposing private infrastructure details, credentials or sensitive operational data.

## 0.9 — Portability and Operational Reliability

**Status: Planned**

Objective: enable reproducible deployment beyond the original development environment.

### Configuration and Deployment

- [ ] Centralized configuration management.
- [ ] Configurable network interfaces.
- [ ] Configurable network topology.
- [ ] Configurable database and runtime paths.
- [ ] OpenBSD service integration documentation.
- [ ] Reproducible build procedures.
- [ ] Installation and upgrade procedures.
- [ ] Dependency management.

### Security and Active Defense

- [ ] Least-privilege execution model review.
- [ ] Configurable enforcement policies.
- [ ] Trusted network and endpoint exclusions.
- [ ] Reputation ban lifecycle regression testing.
- [ ] PF state termination regression testing.
- [ ] Administrative recovery procedures.
- [ ] Enforcement auditability.
- [ ] False-positive mitigation controls.

### Distributed Visibility

- [ ] FRITZ!Box model and firmware compatibility documentation.
- [ ] Remote capture configuration standardization.
- [ ] Distributed packet capture reliability testing.
- [ ] X-RAY Relay production log rotation validation.
- [ ] Interrupted connectivity recovery testing.
- [ ] Persistent spool and checkpoint regression testing.

### Threat Intelligence

- [ ] Indicator lifecycle management improvements.
- [ ] Feed synchronization monitoring.
- [ ] Intelligence freshness and confidence visibility.
- [ ] External provider failure handling.
- [ ] Threat intelligence licensing documentation.

### Dashboard and Analytics

- [ ] Dashboard usability improvements.
- [ ] Extended historical analysis.
- [ ] Improved security event investigation.
- [ ] Enforcement decision visibility.
- [ ] Data retention configuration.

### AI and MCP

- [ ] Documented MCP interfaces.
- [ ] Read-only analytical access controls.
- [ ] Telemetry exposure policy.
- [ ] Prompt injection risk mitigation.
- [ ] Separation of analytical and enforcement interfaces.

### Quality Engineering

- [ ] Automated build validation.
- [ ] Unit testing.
- [ ] Integration testing.
- [ ] Security regression testing.
- [ ] Documented test environments.

### Exit Criteria

X-RAY can be deployed in an independent OpenBSD environment using documented configuration and installation procedures.

Core security enforcement, persistence and recovery mechanisms are covered by reproducible tests.

## 1.0 — Stable Release

**Status: Planned**

Objective: deliver the first stable, documented and independently deployable X-RAY release.

### Release Requirements

- [ ] Stable core architecture.
- [ ] Documented configuration format.
- [ ] Complete installation guide.
- [ ] Documented deployment prerequisites.
- [ ] Security hardening guide.
- [ ] Operational troubleshooting guide.
- [ ] Validated upgrade procedures.
- [ ] Backup and recovery documentation.
- [ ] Documented component interfaces.
- [ ] Core regression test coverage.
- [ ] Published known limitations.
- [ ] Versioned release artifacts.

### Exit Criteria

X-RAY provides a stable operational baseline with documented installation, security, maintenance and recovery procedures.

## Long-Term Exploration

Potential areas of future development include:

- Multi-node security intelligence.
- Distributed network observation.
- Extended threat intelligence correlation.
- IPv6 security intelligence and enforcement.
- Advanced network anomaly detection.
- Enhanced forensic investigation capabilities.
- Additional router and network appliance integrations.
- Local AI-assisted security analysis.
- Extended MCP capabilities.

These areas represent potential directions rather than committed features.

## Release Philosophy

X-RAY follows an incremental, operationally driven development model.

Features are introduced, evaluated and refined through real-world deployment and
