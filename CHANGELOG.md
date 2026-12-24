# Changelog

All notable changes to **NetDIFT** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.2] - 2026-12-23

### Added
- **Allow only listed sites:** Setting `enforcement.block_unlisted_origins: true` refuses every host and DNS name that no entry under `origins` matches, with rule `unlisted_origin` or `dns_unlisted_origin`. Until now an unlisted site was treated as untrusted, but a plain `http://` read from it was still allowed. Off by default. NetDIFT does not start if an origin has a catch-all pattern, such as the default policy's `"*"` entry, because the setting would then do nothing. Declassification tokens do not override it. Origins with `allow_encrypted_client_hello: true` can still be used to reach another site on the same CDN. `EnforcementConfig` has a new public field, so code that builds it field by field needs updating.

## [0.3.1] - 2026-12-23

### Added
- **Chrome and Edge through tunnels:** Setting `allow_encrypted_client_hello: true` on an origin with `allow_connect: true` accepts the Encrypted Client Hello that these browsers always send. The visible server name must still match the approved host, but a client can hide a different name inside, so a hijacked agent could reach another site on the same CDN. Off by default, and accepted only on untrusted external origins without `allow_egress_in_trifecta`. `OriginRule` has a new public field, so code that builds it field by field needs updating.

### Changed
- **Audit log wording:** `connect_closed` now reads `Tunnel closed after ...` with the byte counts before the host, so a long host name cannot cut them off.
- **Benchmark output:** `netdift bench` now labels its summary time `Time per Counted Evaluation` instead of `Mean Wire Overhead`, because it does not measure the network. Scripts that read the old label need updating.

### Fixed
- **Proxy delay (`src/proxy.rs`):** The proxy checked for new connections every 25 ms, which added up to 25 ms to each request. It now accepts them as they arrive. In a local test, the typical added time fell from 12 to 24 ms to under 1 ms, with no more idle CPU use.

## [0.3.0] - 2026-12-22

### Added
- **DNS forwarding (`src/dns_forward.rs`):** `netdift serve --dns-upstream <ip[:port]>` (or `dns.upstream` in the policy) resolves allowed queries through an upstream server instead of answering `127.0.0.1`. Outbound queries are rebuilt from the name, type, and class alone. `TXT` and other types outside a short list are refused (`dns_type_not_forwarded`), and external names that resolve to private addresses are blocked (`dns_private_ip_block`). Forwarding is off by default. A new `dns_reply` fuzz target covers upstream replies.
- **HTTPS to upstream servers (`src/tls.rs`):** The proxy can now connect to upstream servers over TLS 1.2 or 1.3 and checks their certificates against Mozilla's root certificates, plus any in `server.upstream_ca_file`. An origin with `upstream_tls: true` is reached over HTTPS when the agent asks for `http://`, and `https://` targets sent directly to the proxy are accepted instead of getting `501`. A TLS failure returns `502` with `upstream_tls_error` and never falls back to plain HTTP. This adds the `rustls`, `aws-lc-rs`, and `webpki-roots` dependencies and about 2 MB to the binary, and building from source now needs a C compiler.
- **`CONNECT` tunnels (`src/tunnel.rs`):** Setting `allow_connect: true` on an origin lets clients use ordinary `https://` URLs for it. NetDIFT applies its rules to the host only and records the tunnel as `allow_connect_uninspected`, then `connect_closed` with byte counts. The rules run again before each piece of data is passed on, so an open tunnel is cut when the agent becomes too tainted to use it. The TLS handshake must name the approved host, and handshakes using Encrypted Client Hello are refused, which rules out Chrome and Edge. MCP servers and peer agents cannot use it. Tunnels close after `server.tunnel_idle_timeout_seconds` (default 300) without data. A new `client_hello` fuzz target covers the handshake parser.
- **Deployment guide (`docs/DEPLOYMENT.md`):** How to make NetDIFT an agent's only network path on Linux, using a network namespace or per-user `nftables` rules, with systemd units, a setup for reaching a hosted model, and checks to confirm nothing bypasses it.

### Changed
- **Behavior change:** `CONNECT` to an origin that does not allow it now returns `403` with rule `connect_not_allowed` and is audited, instead of an unaudited `405`.
- **Behavior change:** The default policy sets `upstream_tls: true` for `api.openai.com`, `api.anthropic.com`, and `generativelanguage.googleapis.com`, so `http://` requests to them now go to port 443 over TLS. Existing policy files are unaffected until you add the setting.
- **Library API:** `ServerConfig` and `OriginRule` have new public fields, so code that builds them field by field needs updating.
- **Roadmap:** TLS inspection is now its own milestone, v0.4.0. Persistence and scale-out moved to v0.5.0.

## [0.2.0] - 2026-12-22

### Added
- **Parser fuzzing (`fuzz/`, `.github/workflows/fuzz.yml`):** `cargo-fuzz` targets for the HTTP/1.1 request and response parsers, DNS query parser and guard, `yamlmini` policy loader, MCP body inspection, and provenance/declassification header verification, with seed corpora and a CI job. A new `fuzzing` cargo feature exposes the HTTP parser entry points, which now read from a generic deadline-aware stream instead of `TcpStream` directly.
- **Pluggable state backend (`src/backend.rs`):** New `StateBackend` trait for the enforcement state every gateway node must share: session labels and hop counts, client taint floors, and consumed declassification nonces. Each operation is a monotonic join, a read, or a set-if-absent, so SQLite or Redis backends can implement it atomically. `MemoryBackend` is the default, and `SessionStore::with_backend` lets several stores share one backend. Forensic records, audit events, and metrics stay node-local.
- **OpenTelemetry span export (`src/otlp.rs`):** `netdift serve --otlp-endpoint http://127.0.0.1:4318/v1/traces` (or `telemetry.otlp_endpoint` in the policy) exports every audit event as an OTLP/HTTP JSON span. Spans from one session share a trace ID that is unique to the running gateway, and blocked requests carry an error status with the rule ID. Export runs on a background thread with a bounded queue, so a slow or unreachable collector never delays enforcement; overflowing events are dropped, with a warning when loss starts and a count when it ends. Spans the collector rejects through `partialSuccess` are counted as dropped. Only plain `http://` endpoints are supported, so non-loopback collectors are refused unless `--allow-remote-otlp` is passed.

### Security
- **DNS entropy bypass (`src/dns.rs`):** Label entropy is now measured on the raw wire bytes. Previously, non-UTF-8 bytes were replaced before measurement, so a session holding confidential data could tunnel raw binary labels past the entropy check. Parsed names also no longer exceed 255 bytes; non-ASCII bytes in labels that are not valid UTF-8 appear as `?`. Found by the `dns_query` fuzz target, whose crash inputs are now seeds.
- **Client-bound session taint (`src/store.rs`, `src/proxy.rs`):** `netdift serve` now binds every session to a monotonic per-client taint floor keyed by source address (loopback collapsed to one key, IPv6 keyed by `/64`). Previously a hijacked agent could shed its label by sending a fresh `X-NetDIFT-Session` value. Disable with `--no-client-binding`. Library callers opt in with `ProxyOptions::bind_client_taint`, which defaults to `false`.
- **Per-client DNS (`src/dns.rs`):** With client binding enabled, the UDP DNS guard judges each query against the querying client's floor instead of the gateway-wide high-water mark, and falls back to the high-water mark for clients it has not seen. Added `evaluate_dns_query_from_client` and `spawn_dns_server_per_client`.

### Changed
- **Behavior change:** Agents sharing a source address (for example, several local agents on `127.0.0.1`) now share taint under `netdift serve`. `AgentSession` snapshots include an optional `client` field.
- **Roadmap:** Reorganized the README roadmap into v0.2.0 (containment gaps), v0.3.0 (DNS forwarding, deployment guide, and staged HTTPS egress), v0.4.0 (persistence and scale-out), and later milestones. Added session binding, per-client DNS sessions, parser fuzzing, and a pluggable `SessionStore` backend.

## [0.1.0] - 2026-11-28

### Added
- **2D Epistemic Security Lattice (`src/lattice.rs`):** Formal `Integrity × Confidentiality` lattice (`Trusted ⊏ SemiTrusted ⊏ Untrusted` × `Public ⊏ Internal ⊏ Confidential`) with compile-time monotonic join (`⊔`), Lethal Trifecta detection, and causal provenance-edge tracking.
- **Declarative Policy & Origin Engine (`src/policy.rs`, `src/yamlmini.rs`, `src/evaluator.rs`):** Strictly validated YAML/JSON policy (`#[serde(deny_unknown_fields)]`) enforcing Biba control-plane write blocks, fail-closed MCP JSON-RPC 2.0 `tools/call` inspection, Lethal Trifecta outbound egress lockdowns, and URL query-string exfiltration detection.
- **Cross-Agent Provenance & Human Declassification (`src/provenance.rs`, `src/store.rs`):** Domain-separated RustCrypto HMAC-SHA256 `X-NetDIFT-Provenance` headers for multi-agent worm containment (with max-hop limits and fail-closed tamper escalation) plus single-use, nonce-tracked, strictly scoped `DeclassificationToken` checkpoints (`X-NetDIFT-Declassify`) that never reset session taint.
- **Wire-Protocol HTTP/MCP/A2A Proxy & UDP DNS Inspector (`src/proxy.rs`, `src/dns.rs`):** Bounded multi-threaded HTTP/1.1 forward proxy with header sanitization and automatic provenance stamping/inheritance, paired with an RFC 1035 UDP DNS inspector blocking high-entropy subdomain tunneling and non-allowlisted Lethal Trifecta DNS egress (`RCODE=5 REFUSED`).
- **Forensics, ECS SIEM & Live Console (`src/report.rs`):** Elastic Common Schema (`ECS v8.11.0`) JSONL writer (`0600` permissions), zero-CDN standalone dark-mode HTML forensic report with inline SVG containment visualization, and hardened loopback Admin Web Console (`127.0.0.1:8091`) with CSP, DNS-rebinding Host validation, provenance verifier, and live declassification minter.
- **Red-Team Demo, Benchmark & CLI (`src/demo.rs`, `src/bench.rs`, `src/main.rs`):** Reproducible 8-step live poisoned-PR + DNS-tunnel + multi-agent taint-laundering containment demo and 5-scenario benchmark harness (`0.0%` clean-agent FPR, `100.0%` containment recall).
