# X-RAY

### Network Security Intelligence & Active Defense for OpenBSD

![Status](https://img.shields.io/badge/status-active%20development-orange)
![Platform](https://img.shields.io/badge/platform-OpenBSD-yellow)
![Language](https://img.shields.io/badge/language-Go-00ADD8)
![Version](https://img.shields.io/badge/version-0.8--preview-blue)
![Architecture](https://img.shields.io/badge/architecture-self--hosted-green)

**Network security monitoring and optional active threat prevention for OpenBSD.**

X-RAY is a personal project for observing network traffic, correlating security events and investigating activity on an OpenBSD gateway. It brings PF and Suricata visibility, reputation checks, web-log intelligence and optional FRITZ!Box capture into a single dashboard.

> **Status: source preview — not a production-ready release.** The 0.8.0-preview.1 source was built and its automated Go tests passed on an OpenBSD system. The preview's runtime configuration, PF enforcement, privilege separation and FRITZ!Box integration still need end-to-end testing in an isolated environment. Do not use it as an in-place production upgrade.

## Screenshots

### Security Overview

![X-RAY Security Overview](docs/screenshots/overview.jpg)

### Network & PF Intelligence

![X-RAY Network and PF Intelligence](docs/screenshots/network-pf.jpg)

## Why X-RAY?

A transparent OpenBSD bridge can observe traffic between a router and a network while PF and Suricata provide complementary firewall and detection data. X-RAY brings observations together for investigation. In a NAT deployment, optional FRITZ!Box captures can help investigate traffic on router interfaces where original client addresses are visible; availability and attribution depend on the capture interface and topology.

X-RAY is not a replacement for a firewall, an IDS or an incident-response process. It integrates with PF and Suricata. It does not claim to prevent every attack or identify every client behind NAT.

## Capabilities

- **Network and PF visibility:** traffic counters, flow information, PF block observations and historical events.
- **Suricata integration:** reads EVE data and correlates relevant events with other observations.
- **Investigation dashboard:** explores security events, findings, network activity and capture metadata.
- **Web Intelligence:** parsing, aggregation and detection components for web logs. The core expects a separately populated database; the complete remote log ingestion pipeline is not included in this preview.
- **Reputation Guard:** optional AbuseIPDB checks and, only when explicitly enabled, managed entries in a dedicated PF table. See the safety notes below.
- **FRITZ!Box integration:** optional manual or spike-triggered packet captures and flow analysis; disabled in the example configuration. Router model, firmware, interfaces and permissions affect compatibility.
- **NetWatch:** optional integration with a separately configured endpoint.

## What is in this repository?

The preview includes the Go core, dashboard assets, tests, configuration example and `internal/webintel` components. The service definition, remote web-log exporter, Raspberry Pi relay, ingest receiver and importer executable/scheduling are not part of the preview snapshot reviewed here. The external TAXII integration and MCP server are separate components and are not documented as capabilities of this core.

The Web Intelligence library contains an importer, but this snapshot does not contain its executable or scheduling. The preview cannot by itself deliver the complete remote web-log pipeline. Error-log parsing in that importer is not implemented.

## Build and test

Build on a separate OpenBSD development machine as an ordinary user. The source requires Go 1.23.2 or later, CGO, a C compiler and SQLite 3 headers and library. Web Intelligence also invokes the SQLite CLI at `/usr/local/bin/sqlite3`.

```sh
CGO_ENABLED=1 go vet ./...
CGO_ENABLED=1 go test -count=1 ./...
CGO_ENABLED=1 go build -trimpath -o xray.preview ./cmd/xray
```

These commands were run successfully on an OpenBSD system for the 0.8.0-preview.1 snapshot. Hardware, OpenBSD version, CPU/RAM consumption and traffic capacity have not yet been documented as reproducible benchmarks. Tests and a successful build do not establish that production runtime behavior is safe.

## Configuration and dashboard

[`xray.example.json`](xray.example.json) is a starting point, not a configuration for your network. Review interface roles, the monitored IPv4 address, local networks and FRITZ client networks for your topology. The backend requires a root-owned, private `/etc/xray.json`; it will fail to start if the required main configuration is absent or invalid. Do not overwrite an existing deployment's configuration.

The preview's web process binds to **`127.0.0.1:9091`**. There is no built-in dashboard authentication or TLS. For a test host, one option is to use an authenticated SSH tunnel:

```sh
ssh -N -L 9091:127.0.0.1:9091 user@openbsd-host
```

Then open `http://127.0.0.1:9091` locally. Treat local users and tunnel access as trusted: dashboard access includes capture-control APIs. Do not expose it directly to untrusted networks.

The backend runs as root for its operating-system operations, including packet capture and PF interactions. The web proxy runs under `_xray` and connects to the backend over a private Unix socket. On OpenBSD, the web proxy uses `pledge`; the backend is not covered by that pledge. This snapshot does not implement `unveil`.

## PF and reputation safety

In the example, `reputation_mode` is `observe`, the confidence threshold is `100`, and the local daily lookup limit is `100`. `observe` performs reputation lookups when configured but does **not** make Reputation Guard add or remove PF entries. Use `off` to disable those checks. `prevention_policy` is a separate dashboard recommendation setting; it does not switch Reputation Guard to enforce mode.

`enforce` is an explicit opt-in. The preview checks completed IPv4 HTTPS handshakes to the configured endpoint, and qualifying reputation results can lead to managed entries in `xray_reputation` and a request to remove matching connection states. It uses a 24-hour managed expiry. PF rules are separate and must be designed and reviewed for the intended topology; X-RAY does not install them.

**Do not enable enforcement on a production gateway on the basis of this preview.** A misclassification or unsuitable PF rule can interrupt access. The daily lookup limit is not a cap on active bans. A locally enforced exemption/allowlist and a maximum number of managed bans must not be assumed without verifying the enforcement code and configuration. Existing PF entries are not automatically flushed merely by changing to `observe` or `off`. The PF update and its SQLite record are not atomic; failure can leave them out of sync. Design and test recovery and out-of-band access before any future deployment.

Reputation lookups transmit public peer IP addresses to AbuseIPDB. The API key is read from `/etc/xray/abuseipdb.key`; the preview checks for a trusted directory and a private root-owned regular file. Web reporting has separate controls and an allowlist; do not assume that allowlist protects the PF ban path.

## Sensitive data and captures

FRITZ!Box credentials can be supplied in the private configuration; protect the file and backups. Reputation keys, NetWatch credentials, logs, SQLite databases and packet captures should not be committed. Do not publish production configuration or network data.

The example config sets FRITZ capture retention to seven days, a maximum of 128 MiB per capture, and an archive target of 2048 MiB. These are configuration values, not verified guarantees under every failure condition. The capture code creates its output directory with mode `0700` and new capture files with mode `0600`; existing directory permissions should be checked independently. PCAPs can contain sensitive traffic. The preview does not claim built-in PCAP encryption. Prefer HTTPS with a trusted certificate for FRITZ communication; HTTP does not encrypt session traffic.

## Limitations and roadmap

- Preview, not a packaged installer or a drop-in replacement for an existing deployment.
- Runtime verification of the public preview remains outstanding, including PF rules and recovery, pledge, FRITZ captures and the end-to-end ingest path.
- IPv4 reputation enforcement is scoped to the coded HTTPS-handshake path; a web finding is not itself proof that PF blocked the client.
- Feed synchronization, remote log transport and MCP are separate integrations, not complete bundled features of this core snapshot.
- No published security audit or performance benchmark; dependencies and licenses still require review.

See [PUBLIC-PREVIEW.md](PUBLIC-PREVIEW.md) for additional snapshot notes and [THREAT-MODEL.md](THREAT-MODEL.md) for the preliminary trust boundaries and open risks.

## Documentation

- [System Architecture](docs/architecture.md)
- [Development Roadmap](docs/roadmap.md)
- [Security Policy](SECURITY.md)
- [Changelog](CHANGELOG.md)
- [Public preview notes](PUBLIC-PREVIEW.md)
- [Preliminary threat model](THREAT-MODEL.md)

The architecture, roadmap and changelog may describe the wider deployment as well as future work; component availability should be checked against the source in the repository.

## Roadmap

- **0.8 public preview:** security and configuration review, runtime validation and clear documentation of the included source.
- **0.9 portability and reliability:** configuration, installation and recovery procedures, regression coverage, FRITZ integration and separately documented distributed collection.
- **1.0 goal:** stable core architecture and validated operational, security and upgrade documentation.

These are development goals, not commitments or evidence of completed functionality.

## Contributing

Technical feedback, issue reports and architectural discussion are welcome through GitHub Issues. Please do not include credentials, private logs, PCAPs or personal data in public reports. Follow [SECURITY.md](SECURITY.md) for security issues.

## License

ISC — see [LICENSE](LICENSE). Third-party dependencies and optional external data remain subject to their own licenses and terms.

## Acknowledgements

X-RAY builds on technologies and projects including OpenBSD, PF, Suricata, Go, SQLite and AbuseIPDB. It is an independent project and is not affiliated with or endorsed by their organizations.

## Author

**Davis** — personal technology projects, Unix systems, network security and retrocomputing.

Website: [www.davisnet.it](https://www.davisnet.it)

---

**Observe. Correlate. Understand. Defend.**
