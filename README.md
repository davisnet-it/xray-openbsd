# X-RAY

### Network security intelligence for OpenBSD

![Status](https://img.shields.io/badge/status-active%20development-orange)
![Platform](https://img.shields.io/badge/platform-OpenBSD-yellow)
![Language](https://img.shields.io/badge/language-Go-00ADD8)
![Version](https://img.shields.io/badge/version-0.8--preview-blue)

X-RAY is a personal project I built to understand what is happening on my network. It brings together OpenBSD PF, Suricata, reputation checks and traffic observations in a single place, with a dashboard for investigation and optional firewall enforcement.

It grew around my own OpenBSD gateway and the questions I wanted to answer: which traffic is crossing the network, what has PF blocked, what did Suricata see, and what was happening when something unusual occurred?

X-RAY has been developed privately on my gateway since version 0.1. I published the source code once I had something working and ready to share. The public Git history starts at that point; earlier development is summarized in the [CHANGELOG](CHANGELOG.md).

The repository contains a **public preview**, adapted from my personal deployment. The reorganized source has passed build and automated tests on OpenBSD 8.0; the public preview still needs end-to-end runtime testing. It is not a drop-in update for an existing installation.

## Why OpenBSD instead of OPNsense?

OPNsense is a capable firewall platform, but X-RAY started from a different place: my interest in Unix, OpenBSD and understanding how the systems I run actually work.

My gateway was already built around OpenBSD and PF. Rather than replacing it, I wanted to build on that foundation: observe the traffic, bring existing security tools together, and experiment with detection and response in my own environment.

One requirement came directly from my network design. X-RAY runs on a transparent OpenBSD gateway, while the FRITZ!Box handles routing and NAT. Depending on where traffic is observed, the gateway may not see the original client address. X-RAY can request packet captures from selected FRITZ!Box interfaces and use them alongside gateway observations to help investigate traffic and identify clients.

X-RAY is not intended to compete with OPNsense or to be a general-purpose firewall distribution. It is a personal project shaped by the network I run and by the things I want to learn from it.


## A look at X-RAY

### Security Overview

![X-RAY Security Overview](docs/screenshots/overview.jpg)

### Network & PF Intelligence

![X-RAY Network and PF Intelligence](docs/screenshots/network-pf.jpg)

## What it does

- **Network and PF:** observes traffic, endpoints, firewall activity and historical events.
- **Suricata:** reads EVE events and helps correlate IDS observations with other network data.
- **Reputation Guard:** checks eligible public IPs against AbuseIPDB. Optional PF enforcement can add qualifying addresses to a dedicated table and request termination of matching states.
- **Web Intelligence:** parses and analyses web access data for suspicious request patterns. The complete remote log-ingestion pipeline is a separate component and is not included in this core preview.
- **Traffic spikes and FRITZ!Box:** detects traffic spikes and can request optional packet captures from a FRITZ!Box for further investigation. Depending on the router interface and topology, those captures can help reveal client addresses hidden behind NAT.
- **History and integrations:** stores events and capture metadata in SQLite and can use a separately configured NetWatch endpoint.

I use X-RAY alongside PF and Suricata, not as a replacement for them. The diagrams and screenshots describe the project and may include capabilities of the wider personal deployment, not just this repository.

## What is in this repository?

The repository includes the Go core, dashboard, tests, configuration example and the `internal/webintel` library. The remote log exporter, Raspberry Pi relay, ingest receiver, importer executable and its scheduling, TAXII integration and MCP server were not included in the reviewed core snapshot. The library has importer code, but the complete web-log delivery pipeline is not provided here. Error-log parsing in that importer is not implemented.

```text
cmd/xray/           X-RAY application, tests and embedded dashboard
internal/webintel/  Web intelligence components
docs/               Architecture, roadmap and screenshots
xray.example.json   Example configuration
```

## Build and test

On an OpenBSD development machine, install Go 1.23.2 or newer, a C compiler and SQLite 3 headers and libraries. Web Intelligence also invokes the SQLite CLI at `/usr/local/bin/sqlite3`.

Build as an ordinary user:

```sh
CGO_ENABLED=1 go vet ./...
CGO_ENABLED=1 go test -count=1 ./...
CGO_ENABLED=1 go build -trimpath -o xray.preview ./cmd/xray
```

These checks passed on OpenBSD 8.0 after the repository was reorganized. They do not replace runtime testing: the public preview's PF behavior, privilege separation, FRITZ!Box captures and end-to-end ingestion still need to be tested together in an isolated environment. There is no packaged installer yet.

## Before running it

Start with [`xray.example.json`](xray.example.json) and review the interface names, monitored IPv4 address and network ranges for your own topology. The backend requires a root-owned, private `/etc/xray.json` and fails to start if the required configuration is absent or invalid. Do not overwrite an existing deployment's configuration.

The preview's dashboard listens on `127.0.0.1:9091`. It has no built-in authentication or TLS. For a test host, an SSH tunnel is one option:

```sh
ssh -N -L 9091:127.0.0.1:9091 user@openbsd-host
```

Open `http://127.0.0.1:9091` locally. Treat local users and tunnel access as trusted: the dashboard includes capture controls. Do not expose it directly to untrusted networks.

The backend runs as root for operations including PF and packet capture. The web proxy runs as `_xray`, connects to the backend over a private Unix socket and uses OpenBSD `pledge`. That pledge applies to the web process, not the backend. The preview does not implement `unveil`.

## A note on automatic blocking

Reputation Guard defaults to `observe` in the example configuration. In that mode it can make AbuseIPDB lookups, but does not add or remove PF entries. Use `off` to disable those lookups; use `enforce` only when you have reviewed and tested the behavior and PF rules for your network.

The preview checks completed inbound IPv4 HTTPS handshakes to the configured endpoint. Qualifying results can lead to a managed PF entry with a 24-hour expiry and a request to terminate matching states. PF rules are configured separately: X-RAY does not install them. A web finding alone does not establish that the address was blocked.

Automatic enforcement can interrupt legitimate access. The daily lookup limit is not a cap on active bans, and the web-report allowlist must not be assumed to protect the PF ban path. Turning enforcement off does not flush existing entries. PF and SQLite updates are not atomic, so a failure can leave them out of sync. Test recovery and maintain independent administrative access before any deployment.

Lookups send public peer IP addresses to AbuseIPDB. The API key is read from `/etc/xray/abuseipdb.key`; protect credentials, logs, databases and their backups. For more detail see the [threat model](THREAT-MODEL.md).

## Packet captures and privacy

FRITZ!Box capture is disabled in the example. Compatibility depends on the router model, firmware, interfaces and account permissions. Prefer HTTPS with a trusted certificate where available: HTTP does not encrypt session traffic.

PCAPs can contain sensitive data. The example specifies seven days' retention, a 128 MiB maximum per capture and a 2048 MiB archive target; these limits still require runtime validation. New capture files are created with restrictive permissions, but check existing directory permissions and protect backups. The preview does not provide a documented PCAP-encryption feature.

## Documentation

- [System architecture](docs/architecture.md)
- [Development roadmap](docs/roadmap.md)
- [Public preview notes](PUBLIC-PREVIEW.md)
- [Threat model](THREAT-MODEL.md)
- [Security policy](SECURITY.md)
- [Changelog](CHANGELOG.md)

The architecture and roadmap may describe the wider deployment or future work as well as the public core. Hardware requirements, performance measurements and traffic capacity have not yet been published as reproducible benchmarks.

## Contributing

X-RAY is a personal project and a work in progress. Questions, technical feedback and issue reports are welcome. Please do not include credentials, private logs, PCAPs or personal data in public issues; see [SECURITY.md](SECURITY.md) for security reports.

## License

ISC — see [LICENSE](LICENSE). Third-party software and external data are subject to their own licenses and terms.

## About

I'm Davis, an Enterprise Architect and Unix enthusiast. I enjoy working with OpenBSD, network security and vintage computers. X-RAY is one of the projects I build and run in my own environment.

More projects and retrocomputing: [www.davisnet.it](https://www.davisnet.it)

---

**Observe. Correlate. Understand. Defend.**
