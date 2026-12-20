# X-RAY public preview — preliminary threat model

This document describes the 0.8.0-preview.1 core snapshot, not an audit or a production security guarantee. Confirm details against the exact repository revision and deployment before relying on them.

## Assets and trust boundaries

- OpenBSD gateway and PF state, network availability and administrative access.
- Backend running as root, private Unix socket, unprivileged pledged HTTP proxy and localhost dashboard.
- API keys, FRITZ credentials, configuration, local SQLite databases, logs and PCAPs.
- Network observations, HTTP paths, user agents, hostnames and Suricata data can contain attacker-controlled values. Downstream rendering, parsing and integrations must treat them as untrusted.
- External services receive data: AbuseIPDB checks send IP addresses; web reports, when explicitly enabled, send report information. FRITZ capture interacts with a router. Understand privacy and provider terms.

## Principal risks and current boundaries

**Firewall changes and lockout.** Reputation enforcement is off unless `reputation_mode` is set to `enforce`; `observe` can still send lookups. A scoring error or incorrect PF rule can block useful traffic or management. The local lookup quota is not a ban cap. Do not assume the web-report allowlist applies to the PF ban path. Test isolated from production, and retain independent recovery access.

**Persistence mismatch.** PF insertion and SQLite recording are not a single atomic transaction. A failure between them can leave an unmanaged PF entry. Enabling or disabling enforcement does not automatically create safe PF rules or flush existing entries.

**Dashboard and control.** The preview listens on localhost, with no built-in authentication or TLS. Local users or users of a forwarded port can reach data and capture controls. Host and Origin checks do not replace authentication. Keep the listener private; use an authenticated tunnel where appropriate.

**Privilege boundaries.** The web proxy runs under `_xray`, uses an OpenBSD `pledge`, and connects through a private Unix socket. The backend runs as root and has broader filesystem, capture and PF capabilities. This snapshot does not implement `unveil` or claim full backend confinement.

**Secrets and packet captures.** Credentials and PCAPs are sensitive. Main configuration is required to be private and root-owned. New capture files are created with restrictive permissions; existing directory permissions must be verified. Configured retention/size limits need runtime validation. Encryption at rest is not provided by the preview as a documented feature.

**External ingestion.** The remote exporter, relay, receiver and importer executable/scheduler are outside this core snapshot. Their authentication, message handling, spool and recovery must be reviewed independently. The core's parser and importer code do not establish end-to-end security of the missing transport.

**MCP and AI.** An MCP server is outside the reviewed core snapshot. If integrated, data from logs and network peers must be treated as untrusted input, never as instructions. Review its transport, authentication, exposed tools, authorization and any write actions separately. Human confirmation and additional controls would need design and enforcement; they are not claimed here.

## Before any production trial

1. Verify the exact source, dependencies, configuration and build; test runtime on isolated OpenBSD hardware.
2. Define PF rule scope, a verified enforcement allowlist and ban cap, plus manual recovery and out-of-band access; implement and test where absent.
3. Test start, stop, restart, failure, PF/SQLite reconciliation and existing-state handling; distinguish lookup, reporting and blocking.
4. Review dashboard access, secrets, log/PCAP retention, backup permissions and data sharing.
5. Independently validate the remote ingestion, FRITZ, TAXII and MCP components actually deployed.

Automated tests passed for the source snapshot on an OpenBSD system; end-to-end security, runtime behavior and performance remain unverified.
