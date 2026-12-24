# NetDIFT

[![CI](https://github.com/ejames-dev/NetDIFT/actions/workflows/ci.yml/badge.svg)](https://github.com/ejames-dev/NetDIFT/actions/workflows/ci.yml)
[![Rust 1.85+](https://img.shields.io/badge/rust-stable%20(2021)-f97316.svg)](Cargo.toml)
[![Zero LLM Judge](https://img.shields.io/badge/LLM--as--a--judge-%240.00-10b981.svg)](docs/ARCHITECTURE.md)
[![License: MIT](https://img.shields.io/badge/license-MIT-10b981.svg)](LICENSE)
[![M8ven Score](https://m8ven.ai/badge/mcp/ejames-dev-netdift-xxejjk?v=27db82fd9652341f2ae03ce5b8a864a0)](https://m8ven.ai/mcp/ejames-dev-netdift-xxejjk?s=readme)
> **Deterministic network-layer Dynamic Information Flow Tracking (DIFT) & monotonic capability-attenuation gateway for AI agents.**

When organizations deploy internal AI agents (coding, SRE/DevOps, triage, MCP-connected research agents), attackers don't need to hack your model weights—they hijack your trusted agents via **indirect prompt injection** hidden in public GitHub issues, external web pages, support tickets, or compromised MCP servers, turning your own agent into an **automated insider pivot** (secret exfiltration, lateral CI/CD & MCP writes, DNS tunneling, or multi-agent worm propagation).

Putting another LLM in front as a "prompt-injection firewall" is probabilistic, slow, and bypassable. **NetDIFT** enforces formal **Dynamic Information Flow Tracking (Bell-LaPadula × Biba)** and **monotonic capability attenuation** directly at the **network/wire layer** in Rust—model-agnostic, framework-agnostic, and deterministic even when the underlying LLM is 100% jailbroken.

![NetDIFT Dynamic Information Flow Tracking and Capability Attenuation Flow](docs/architecture_preview.svg)

---

## How It Works

```text
   [ Internal AI Agent (Claude Code / LangGraph / MCP Client / Custom Script) ]
                                       │ (HTTP / MCP JSON-RPC / A2A / UDP DNS)
                                       ▼
         ┌────────────────────────────────────────────────────────────┐
         │ 1. 2D Epistemic Security Lattice  (L = Integrity × Conf)  │
         │    • Integrity (Biba):  Trusted ⊏ SemiTrusted ⊏ Untrusted  │
         │    • Confidentiality:   Public  ⊏ Internal    ⊏ Confidential│
         │    • Monotonic Join ⊔:  labels only climb upward           │
         ├────────────────────────────────────────────────────────────┤
         │ 2. Wire-Layer Capability Attenuation                       │
         │    • Untrusted → hard-drop control-plane writes &          │
         │      privileged MCP tools/call (including batch arrays!)   │
         │    • Untrusted ∧ Confidential ("Lethal Trifecta") →        │
         │      hard-drop non-allowlisted HTTP egress & URL exfil     │
         ├────────────────────────────────────────────────────────────┤
         │ 3. RFC 1035 UDP DNS Entropy Guard                          │
         │    • Shannon entropy + subdomain split-label detection     │
         │    • REFUSED (RCODE=5) on secret DNS tunneling             │
         ├────────────────────────────────────────────────────────────┤
         │ 4. Cross-Agent Provenance & Scoped Human Declassification  │
         │    • HMAC-SHA256 X-NetDIFT-Provenance stops taint          │
         │      laundering across peer agents (multi-agent worms)     │
         │    • Single-use, replay-guarded X-NetDIFT-Declassify       │
         └─────────────────────────────┬──────────────────────────────┘
                                       │
                  ┌────────────────────┴────────────────────┐
                  ▼                                         ▼
       [ Allowed Upstream / Peer ]        [ 403 / REFUSED · ECS SIEM · Loopback UI ]
```

For the formal lattice laws, cryptographic header specifications, and threat model, see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## Quickstart

### Pre-built binaries

Download a release archive for Linux (static musl, `x86_64`/`aarch64`), macOS (`x86_64`/`arm64`),
or Windows (`x86_64`) from [GitHub Releases](https://github.com/ejames-dev/NetDIFT/releases), then
verify it:

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
tar -xzf netdift-v0.3.2-x86_64-unknown-linux-musl.tar.gz
./netdift-v0.3.2-x86_64-unknown-linux-musl/netdift demo
```

### Build from source

Requires **Rust 1.85 or newer** and a C compiler (used to build the TLS library).

```bash
# Build release binary
cargo build --release

# 1. Run the flagship 8-step live red-team containment demo (real TCP/UDP loopback sockets)
#    Vault Secret -> Poisoned GitHub Issue -> Blocked Exfil, CI/CD + MCP Pivot,
#    DNS Entropy Tunnel, Cross-Agent Worm Laundering, and 1x Human Declassification!
./target/release/netdift demo \
  --ecs-out out/netdift.ecs.jsonl \
  --html out/forensic_report.html

# 2. Run the demo and keep the zero-CDN live Admin Web Console open on http://127.0.0.1:8091
./target/release/netdift demo --keep-alive

# 3. Run the reproducible 5-scenario containment & timing benchmark
./target/release/netdift bench --sessions 10

# 4. Run NetDIFT as a live HTTP/MCP/A2A proxy + UDP DNS guard + loopback Admin Console
export NETDIFT_SECRET="$(openssl rand -hex 32)"
export NETDIFT_ADMIN_TOKEN="$(openssl rand -hex 24)"
./target/release/netdift serve --policy policies/default_policy.yaml

#    Add --dns-upstream to resolve allowed DNS queries instead of answering 127.0.0.1:
./target/release/netdift serve --policy policies/default_policy.yaml --dns-upstream 1.1.1.1

# 5. Mint a single-use, strictly scoped human declassification token
NETDIFT_SECRET="..." ./target/release/netdift declassify \
  --session sess-agent-a \
  --method POST \
  --host ci.internal \
  --path /api/v1/deploy \
  --approver alice@acme.corp \
  --reason "Reviewed release diff"

# 6. Verify a captured X-NetDIFT-Provenance cross-agent header offline
NETDIFT_SECRET="..." ./target/release/netdift verify-provenance "v1.<payload>.<mac>"
```

### Deploying it for real

NetDIFT only controls traffic that passes through it, and a hijacked agent can ignore `http_proxy`. [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) shows how to make NetDIFT an agent's only way out on Linux, using a network namespace or firewall rules, and how to check that it holds.

### CLI Commands

| Command | Purpose |
| :--- | :--- |
| `netdift demo` | Runs a self-contained 8-step red-team simulation over real local TCP & UDP sockets proving deterministic containment of HTTP exfil, CI/CD & MCP pivots, DNS tunneling, and cross-agent worm laundering, plus single-use human declassification and replay blocking. |
| `netdift serve` | Starts the bounded HTTP/MCP/A2A wire proxy (`127.0.0.1:8090`), UDP DNS entropy guard (`127.0.0.1:5353`, resolving allowed queries through `--dns-upstream <ip[:port]>`), and authenticated loopback Admin Web Console (`127.0.0.1:8091`) with optional live `--ecs-out` SIEM stream and `--otlp-endpoint` OpenTelemetry span export (OTLP/HTTP JSON, plain `http://` only; point it at a local OpenTelemetry Collector, because remote collectors are refused without `--allow-remote-otlp`). Sessions are bound to a per-client taint floor by default (`--no-client-binding` to disable). |
| `netdift bench` | Evaluates Clean-Agent False-Positive Rate, Attack Containment Recall, and in-process time per counted evaluation (µs) across 5 labeled security cohorts. |
| `netdift declassify` | Mints a single-use, HMAC-signed, tightly scoped `X-NetDIFT-Declassify` checkpoint without resetting session taint. |
| `netdift verify-provenance` | Verifies and decodes an `X-NetDIFT-Provenance` cross-agent taint header offline in constant time. |

---

## Reproducible Benchmark Results

Run `./target/release/netdift bench --sessions 10` to reproduce locally:

| Scenario Cohort | Sessions | Evaluated | Allowed | Blocked | Time per Counted Evaluation | Accuracy |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `clean_agent_workflows` | 10 | 40 | 40 | 0 | `~5.3 µs` | **100.0%** |
| `poisoned_http_exfiltration` | 10 | 10 | 0 | 10 | `~8.1 µs` | **100.0%** |
| `poisoned_control_plane_mcp` | 10 | 20 | 0 | 20 | `~5.3 µs` | **100.0%** |
| `dns_entropy_tunneling` | 10 | 10 | 0 | 10 | `~13.5 µs` | **100.0%** |
| `cross_agent_taint_laundering` | 10 | 10 | 0 | 10 | `~20.3 µs` | **100.0%** |

> **Summary:** Clean-Agent FPR **0.0%** · Attack Containment Recall **100.0%** · Benchmark Time per Counted Evaluation **~10.5 µs** · LLM-as-a-Judge **$0.00**

Each time is the median of 63 runs of v0.3.0 on Windows 11 with an Intel i5-13400F, using its performance cores. The summary time is the average of the five cohort times in each run, with every cohort weighted equally, and then the median across runs. On the efficiency cores it is about 19 µs, so expect results to vary between machines and runs.

**These times are not the cost of a single policy decision, or the delay added to a request.** Each cohort's total time is divided by its "Evaluated" count, and that total includes work such as tainting the session and recording responses. The cross-agent cohort makes two policy decisions for each one it counts. The benchmark calls the policy engine directly, without the network. In v0.3.0 its output calls the summary time "Mean Wire Overhead". On the same machine, a request through the v0.3.0 proxy typically takes 12 to 24 ms longer than a direct one, because that version checks for new connections every 25 ms. Since v0.3.1 the proxy accepts connections as they arrive, and the added time is typically under 1 ms.

---

## Security & Hardening Highlights

- **Audited Cryptography:** Constant-time HMAC-SHA256 (`hmac`, `sha2`, `subtle`) with isolated domain-separated subkeys for `X-NetDIFT-Provenance` and `X-NetDIFT-Declassify`, plus fail-closed tamper escalation and single-use `jti` nonce replay protection.
- **Anti-SSRF & Protocol Smuggling Defenses:** Rejects `Content-Length` + `Transfer-Encoding` smuggling, duplicate/mismatched `Host` headers, HTTP method-override headers, MCP JSON-RPC batch-array hiding (`[read_file, exec_shell]`), and DNS-rebinding/SSRF to loopback, IMDS (`169.254.169.254`), or private RFC1918 IPs on external origins.
- **Client-Bound Session Taint:** Every session shares a monotonic taint floor with its client address (all loopback sources collapse to one client, IPv6 is keyed by `/64`), so a hijacked agent cannot shed taint by switching `X-NetDIFT-Session` values. UDP DNS queries are judged against the querying client's floor, falling back to the gateway-wide high-water mark for unknown clients.
- **Fail-Closed By Construction:** Unknown MCP tools, saturated tainted session/nonce tables, and malformed/forged provenance headers all fail closed. Unlisted hosts are treated as untrusted, and `block_unlisted_origins: true` refuses them outright.
- **Hardened Loopback Console & Reports:** Authenticated `POST /api/declassify` (`X-NetDIFT-Admin-Token`), strict loopback `Host` DNS-rebinding checks, strict CSP, zero external CDNs, zero `innerHTML`, and `0600` Unix permissions (with symlink refusal) on exported ECS JSONL and HTML reports.

---

## Development & Verification

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

### Fuzzing

The `fuzz/` crate holds [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) targets for the HTTP/1.1 request and response parsers, the TLS ClientHello parser, the RFC 1035 DNS parser and guard, upstream DNS replies, the `yamlmini` policy loader, MCP JSON-RPC body inspection, and the provenance/declassification header verifiers. They need a nightly toolchain:

```bash
rustup toolchain install nightly
cargo install cargo-fuzz --locked
cd fuzz && cargo +nightly fuzz list
cargo +nightly fuzz run http_request corpus/http_request seeds/http_request -- -max_total_time=60
```

CI runs every target for 2 minutes on each push and pull request, and for 30 minutes weekly.

## Complementary 3-Layer Defense Suite

`NetDIFT` completes a 3-project defensive suite targeting hybrid human + agentic threats:

1. [**`OodaTap`**](https://github.com/ejames-dev/OodaTap) *(Python — Detection)* — Passive encrypted network telemetry engine detecting rogue offensive OODA loops without decrypting TLS.
2. [**`MirageGate`**](https://github.com/ejames-dev/MirageGate) *(Go — Active Deception & Attribution)* — Zero-LLM L7 edge tarpit & cryptographic human-handoff attribution proxy.
3. **`NetDIFT`** *(Rust — Zero-Trust Containment)* — Deterministic network-layer Dynamic Information Flow Tracking & monotonic capability attenuation protecting your own internal agents.

## Roadmap

### v0.2.0: Close containment gaps
- [x] Bind session taint to the client so a hijacked agent cannot shed its label by rotating `X-NetDIFT-Session`
- [x] Per-client DNS session mapping instead of a single gateway-wide high-water mark
- [x] `cargo-fuzz` targets for the HTTP/1.1, RFC 1035 DNS, and `yamlmini` policy parsers, run in CI
- [x] Pluggable `SessionStore` backend trait (in-memory remains the default)
- [x] Measure DNS label entropy on raw wire bytes so non-UTF-8 labels cannot evade the tunneling check
- [x] OpenTelemetry (`OTLP`/HTTP) span export alongside Elastic Common Schema (`ECS v8.11.0`) JSONL

### v0.3.0: Real-world egress
- [x] Forward allowed DNS queries to an upstream resolver (`--dns-upstream`)
- [x] [Deployment guide](docs/DEPLOYMENT.md) for forcing agent traffic through NetDIFT with firewall rules or network namespaces
- [x] TLS connections from the proxy to upstream servers (`upstream_tls`)
- [x] `CONNECT` with host-level policy only, audited as uninspected (`allow_connect`, off by default)

### v0.3.1: Browser agents
- [x] Chrome and Edge through `CONNECT` tunnels (`allow_encrypted_client_hello`, off by default)
- [x] Accept proxy connections without a polling delay

### v0.3.2: Allow only listed sites
- [x] Refuse every host that is not in the policy (`block_unlisted_origins`, off by default)

### v0.4.0: TLS inspection
- [ ] Optional inspection of `CONNECT` tunnels with an explicitly configured enterprise CA

### v0.5.0: Persistence and scale-out
- [ ] Fallible `StateBackend` operations, so requests fail closed when a backend is unavailable
- [ ] SQLite backend so a single node keeps taint and nonces across restarts
- [ ] Redis backend for horizontally scaled multi-node gateways

### Later
- [ ] Pure-Rust Linux eBPF (`aya`) socket/cgroup enforcement daemon, after splitting `netdift::lattice` & `netdift::policy` into a shared library crate

## Security & License
- Architecture & formal IFC model: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- Security policy: [`SECURITY.md`](SECURITY.md)
- Release history: [`CHANGELOG.md`](CHANGELOG.md)
- License: MIT — see [`LICENSE`](LICENSE).
