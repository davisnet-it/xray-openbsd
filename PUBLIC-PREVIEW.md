# X-RAY 0.8.0-preview.1 — core source review

Development snapshot based on X-RAY 0.8.0-dev7. This is a source-review candidate,
**not a tested production release or an in-place upgrade**. The project is
designed for OpenBSD, including transparent bridge deployments.

## Scope

Included: Go core, embedded dashboard, Suricata EVE correlation, PF
observations, network analysis, SQLite history, reputation checks and optional
PF enforcement, FRITZ interface capture and flow analysis, NetWatch integration
and Web Intelligence library (parser, detector, importer, schema and tests).
The operating-system service definition, remote log exporter, Raspberry Pi
relay, ingest receiver, importer executable/scheduling, external TAXII feed
integration and MCP server are not included. Web Intelligence reads an
externally populated database; the main process does not import logs itself.
Error-log parsing is not implemented. FRITZ capture compatibility depends on
the router model, firmware, interfaces and account permissions.

## Build and validation

On a dedicated OpenBSD development machine, install a supported Go toolchain
that meets the minimum in go.mod, the system C toolchain, and SQLite 3 (CLI,
headers, libraries). Build as an ordinary user. Do not execute the service
during the build and test gate.

```sh
CGO_ENABLED=1 go vet ./...
CGO_ENABLED=1 go test -count=1 ./...
CGO_ENABLED=1 go build -trimpath -o xray.preview ./cmd/xray
```

The SQLite CLI is expected at /usr/local/bin/sqlite3. These commands must pass
on OpenBSD before tagging or publishing the preview. The following commands passed on an OpenBSD 8.0 host for this snapshot : `go vet ./...`, `go test -count=1 ./...`, and `go build -trimpath -o xray.preview .` Native runtime and integration tests remain outstanding.
The standard Go commands replace any private build script.

## Configuration and runtime

Use a separate test host. The backend requires root for PF and packet capture;
the HTTP proxy requires a dedicated, unprivileged `_xray` account. The Unix
backend socket is private and the web process uses pledge on OpenBSD. Runtime
files, logs, database backups and PCAPs are sensitive; do not commit them.
Configure the example for the **actual** network before starting anything.
The service requires /etc/xray.json to be a regular, root-owned private file
(mode 0600, no symlink). An absent or invalid main config causes startup to fail.

| Field | Purpose |
| --- | --- |
| capture_interface | Physical interface to observe (not the bridge device) |
| lan_interface | Opposite physical bridge port, used for PF direction fallback |
| monitored_ipv4 | IPv4 address of the observed endpoint, e.g. FRITZ WAN on the transparent segment |
| management_interface, management_ipv4 | Optional management PF filtering; leave IP blank to retain all management observations |
| interfaces | Interface display labels |
| local_networks | Explicit local scopes |
| fritz_client_networks | Actual FRITZ LAN/guest CIDRs used for flow attribution |
| reputation_mode | off, observe (default), or enforce |
| reputation_threshold | AbuseIPDB confidence threshold, default 100 |
| reputation_daily_limit | Local check quota, default 100; adjust to your API subscription |
| prevention_policy | observe (default) or recommend for the dashboard's recommendations; independent of reputation enforcement |

For a fresh test installation, provision the example as a root-owned 0600
file, then edit it. Do not overwrite an existing deployment's configuration.
Use root-owned directories with restricted write access for configuration
and data. Consult the OpenBSD administrator to configure PF and capturing
interfaces before starting the service.

The dashboard is bound to 127.0.0.1:9091 and has no built-in authentication.
Access it locally or through an SSH tunnel, for example:

```sh
ssh -N -L 9091:127.0.0.1:9091 user@openbsd-host
```

Open http://127.0.0.1:9091 on the client. Do not expose the port to untrusted
clients or forward it through a public reverse proxy. Local processes and
SSH tunnel users can access the dashboard and request FRITZ captures.

## PF and external services

Reputation checks require a private, root-owned /etc/xray/abuseipdb.key
(mode 0600) in a trusted root-owned directory. In observe mode they may send
public peer IPs to AbuseIPDB but do not modify PF. Use off to disable lookups.
In enforce mode X-RAY checks the configured, dedicated xray_reputation
table. The threshold is based on external reputation, not on Web Intelligence
findings alone. The code observes completed IPv4 HTTPS handshakes, inserts
eligible addresses with 24-hour managed expiry, and requests state shutdown
between a newly banned peer and monitored_ipv4. Reconciliation restores
managed bans. Enforcement requires compatible, separately reviewed PF rules;
the code does not install or reload pf.conf. It does not own arbitrary PF
entries. The legacy malicious/xray_dynamic tables and file paths are optional
read-only telemetry conventions. Never point a test instance at production PF
or copy production ban databases. Turning enforcement off does not flush
existing PF entries; manage existing bans through the firewall administrator.
The lookup quota is not a cap on active bans. Do not assume the separate web
report allowlist applies to the PF enforcement path; verify protections and
recovery before any future enforcement test.

FRITZ capture is disabled in the example. Prefer HTTPS with a trusted
certificate when supported. HTTP is for a trusted isolated management network
only, as session traffic is not encrypted. PCAPs may contain sensitive traffic.
Use the separate web reporting control only after reviewing provider policy,
privacy, evidence, quota and allowlists. Reporting is off on a clean
installation unless explicitly enabled via the root-only control; no live
API key, report setting, allowlist or database is bundled.

## Review changes

- Replaced deployment-specific topology with validated configuration.
- Removed private hostnames and site-derived IP values from test fixtures;
  synthetic private networks and documentation addresses replace them.
  Well-known public resolver IPs remain in tests of public-IP eligibility.
- Default PF behavior is observation; explicit opt-in, configurable threshold
  and quota, configured state-kill target, private key checks.
- Fixed duplicate network sampler startup and associated WaitGroup imbalance;
  config and ASN database setup precede capture.
- Localhost-only dashboard with Host and Origin checks.
- Incoming blocks read without following symlinks and with a bounded read.
- Canonical module path and version updated; security and config tests added.

## Remaining work before a release

Formatting, continued regression testing, OpenBSD capture/pledge and PF behavior tests in an isolated environment,
dependency/advisory and licensing review, deployment service and documentation,
and the separate end-to-end remote ingest pipeline. The PF/SQLite ban
persistence path still has a non-atomic failure window; logging/capture/SQL
resource use requires load testing. This snapshot is not a security certification.
