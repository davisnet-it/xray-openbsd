# Security Policy

## Project Status

X-RAY is currently under active development in the 0.8 development series.

The platform operates in a real-world network environment, but its source code is currently being prepared for public release.

Until the first stable release, security fixes will primarily target the latest development version.

## Supported Versions

| Version | Security Support |
|---|---|
| 0.8.x | Active development |
| 0.7.x and earlier | Not supported |
| 1.0.x | Planned stable release |

## Reporting a Vulnerability

Security vulnerabilities should be reported privately through GitHub Private Vulnerability Reporting, when enabled.

Please do not disclose exploitable vulnerabilities, sensitive configuration details or proof-of-concept exploits through public GitHub Issues.

A vulnerability report should include, where applicable:

- Affected component and version.
- Vulnerability description.
- Potential security impact.
- Conditions required for exploitation.
- Steps to reproduce the issue.
- Relevant logs or diagnostic information.
- Suggested mitigation, if available.

Please remove credentials, personal information and sensitive network details from submitted reports.

As X-RAY is an independently maintained project, response and remediation times may vary.

## Security Scope

Security reports are particularly relevant to the following components:

- X-RAY Core Engine.
- PF enforcement and state termination.
- Reputation Engine.
- Threat intelligence acquisition.
- Web Security Intelligence.
- X-RAY Relay and log exporter.
- FRITZ!Box remote packet capture.
- SQLite persistence.
- Security Dashboard.
- MCP interfaces.
- Authentication and privilege management.
- External integrations.

## Threat Model

X-RAY processes network telemetry and potentially untrusted data from multiple external and internal sources.

Relevant security risks include:

- Unauthorized firewall modifications.
- Privilege escalation.
- Command injection.
- Malicious or malformed security events.
- Threat intelligence poisoning.
- Unauthorized access to network telemetry.
- Credential exposure.
- Unauthorized remote packet capture.
- Manipulation of distributed log acquisition.
- Denial of service.
- False-positive enforcement decisions.
- Unauthorized access through analytical interfaces.

External intelligence and observed network data must be treated as potentially untrusted inputs.

## Privilege Management

X-RAY integrates with operating system capabilities that may require elevated privileges, including packet capture and PF enforcement.

Deployments should follow the principle of least privilege.

Privileged operations should be restricted to the components and commands required for their intended functionality.

Unrestricted administrative access should not be granted to external analytical interfaces or integrations.

## Automated Firewall Enforcement

X-RAY can automatically modify PF address tables and terminate existing firewall states.

These capabilities may directly affect network connectivity and service availability.

Operators should:

- Review enforcement policies before deployment.
- Evaluate reputation thresholds.
- Define appropriate exclusions for trusted infrastructure.
- Monitor automated enforcement decisions.
- Configure appropriate ban expiration policies.
- Maintain an independent administrative recovery path.

Reputation-based detection does not guarantee that an endpoint is malicious.

False positives remain possible.

## Threat Intelligence

X-RAY integrates external threat intelligence sources, including AbuseIPDB and TAXII-based feeds.

External indicators may be inaccurate, incomplete, outdated or intentionally manipulated.

Threat intelligence should be evaluated according to its source, confidence, freshness and operational context.

Operators are responsible for complying with the licensing and usage requirements of external intelligence providers.

## Packet Capture and Privacy

Local and remote packet captures may contain sensitive information, including:

- Network addresses.
- Device identifiers.
- Application metadata.
- Unencrypted communications.
- Authentication information.
- Personal data.

Packet captures should be protected through appropriate access controls, retention policies and secure storage.

Remote FRITZ!Box packet capture must only be performed on infrastructure for which the operator has explicit authorization.

## Distributed Log Acquisition

X-RAY Relay extends the platform across multiple systems and trust boundaries.

Distributed log acquisition should use authenticated communication channels and restricted remote access.

Log exporters, checkpoints, persistent spools and delivery mechanisms should be protected against unauthorized access and modification.

## Dashboard and External Interfaces

The X-RAY dashboard and analytical interfaces may expose sensitive operational information.

Direct exposure to untrusted networks is discouraged.

Access should be restricted through appropriate network controls, authentication and encrypted communication where applicable.

## AI and MCP Security

X-RAY exposes selected security telemetry through the Model Context Protocol.

Network telemetry, HTTP requests, logs and other externally supplied data may contain adversarial content, including prompt injection attempts.

AI-assisted analysis must remain separate from privileged security enforcement.

External AI systems should not receive unrestricted access to firewall operations, administrative commands, credentials or sensitive packet captures.

## Credential Management

Credentials and secrets must not be committed to the source repository.

This includes:

- API keys.
- Telegram bot tokens.
- SSH private keys.
- Router credentials.
- Authentication tokens.
- Production configuration files containing secrets.

Operators should use restricted configuration files, environment variables or appropriate secret management mechanisms.

## Responsible Disclosure

Coordinated vulnerability disclosure is encouraged.

Security research must be conducted only against systems for which the researcher has authorization.

Public disclosure should allow reasonable time for investigation and remediation.

## Disclaimer

X-RAY is an independently developed security platform.

It is not a substitute for a comprehensive security architecture, professional security assessment or appropriate operational controls.

Operators remain responsible for deployment decisions, network availability, privacy protection and regulatory compliance.

---

**Observe. Correlate. Understand. Defend.**
