# NetDIFT Architecture & Formal Information-Flow Model

> **Deterministic network-layer Dynamic Information Flow Tracking (DIFT) and monotonic capability attenuation for internal AI agents.**

---

## 1. Threat Model & Core Thesis

When organizations deploy autonomous internal agents (coding agents, SRE/DevOps agents, ticket triage agents, MCP-connected research assistants), attackers no longer need to compromise the agent's model weights—they hijack the agent through **indirect prompt injection** hidden inside public GitHub issues, pull requests, external web pages, support tickets, or compromised external MCP servers.

Once hijacked, an internal agent becomes an **automated insider pivot** capable of:

1. **Secret Exfiltration (The "Lethal Trifecta"):** Reading confidential secrets/data + ingesting untrusted external instructions + making an outbound HTTP/URL-query/DNS call to leak the secret.
2. **Lateral Control-Plane Writes (SSRF / Biba Integrity Violation):** Using its legitimate internal network access to invoke mutating APIs (`POST`/`PUT`/`DELETE` to K8s, IAM, CI/CD, Vault) or privileged MCP tools (`deploy_release`, `exec_shell`, `write_secret`).
3. **DNS Tunnel Exfiltration:** Encoding stolen secrets into high-entropy hex/base32 DNS subdomains (`<encoded-secret>.exfil.attacker.example`) to bypass HTTP proxies.
4. **Multi-Agent Taint Laundering (Agent Worm Propagation):** Delegating the privileged write or exfiltration to a "clean" peer agent (`Agent B`) over HTTP/A2A/MCP so `Agent B` executes the hijacked action without carrying `Agent A`'s taint.

Probabilistic "LLM-as-a-judge" prompt firewalls cannot provide hard guarantees against novel encodings or multi-turn semantic hijacks. **NetDIFT** enforces classic **Dynamic Information Flow Tracking (DIFT)** and **monotonic capability attenuation** directly at the **network/wire layer**—model-agnostic, framework-agnostic, and deterministic even if the underlying LLM is 100% jailbroken.

---

## 2. Formal 2D Epistemic Security Lattice ($\mathcal{L} = \mathcal{I} \times \mathcal{C}$)

Every active agent session is assigned a 2D security label $L = (I, C) \in \mathcal{I} \times \mathcal{C}$:

| Axis | Security Model | Total Order | Trigger Examples |
| :--- | :--- | :--- | :--- |
| **Integrity ($I$)** | Biba (Untrusted Input Taint) | `Trusted` $\sqsubset$ `SemiTrusted` $\sqsubset$ `Untrusted` | Reading public GitHub issues, external web pages, third-party webhooks, unverified MCP servers |
| **Confidentiality ($C$)** | Bell-LaPadula (Data Sensitivity) | `Public` $\sqsubset$ `Internal` $\sqsubset$ `Confidential` | Reading internal Vault/secrets managers, prod databases, private repos, billing/HR APIs |

### Monotonicity Invariant (Join Operator $\sqcup$)

Whenever a session reads a response from origin $O$ with label $(I_O, C_O)$, or inherits a signed cross-agent provenance header with label $(I_P, C_P)$, its session label updates strictly monotonically:

$$L_{\text{next}} = L_{\text{curr}} \sqcup L_{\text{in}} = \left(\max(I_{\text{curr}}, I_{\text{in}}),\; \max(C_{\text{curr}}, C_{\text{in}})\right)$$

Because the join operator is strictly non-decreasing in Rust's type system (`SecurityLabel::join`), no prompt injection, tool output, or agent request can ever lower a session's taint level.

### Client-Bound Session Taint

`X-NetDIFT-Session` is chosen by the client, so on its own a hijacked agent could switch to a fresh session ID and get a `CLEAN` label. `netdift serve` therefore binds every session to a monotonic **client taint floor** $L_{\text{client}}$, keyed by the client's source address:

$$L_{\text{sess}} \mathrel{\sqcup}= L_{\text{client}} \quad\text{(on every request)}, \qquad L_{\text{client}} \mathrel{\sqcup}= L_{\text{sess}} \quad\text{(on every escalation)}$$

- All loopback sources (`127.0.0.0/8`, `::1`, IPv4-mapped loopback) share one client key, and IPv6 clients are keyed by their `/64` prefix, because both can be rotated freely by an agent.
- Agents that share a source address share taint. This fails closed; pin each agent to its own address or network namespace if they need independent labels.
- An escalation caused by the floor is recorded as a `client-taint-floor` provenance edge.
- Pass `--no-client-binding` to restore per-header sessions with no shared floor.
### Capability Attenuation Rules

| Session Lattice State | Deterministic Wire-Layer Enforcement |
| :--- | :--- |
| `Integrity >= Untrusted` | **Hard-DROP (`403`)** all mutating HTTP verbs (`POST`/`PUT`/`PATCH`/`DELETE`) to `control_plane` origins, and **hard-DROP** privileged MCP JSON-RPC `tools/call` methods (`deploy_release`, `exec_shell`, `write_secret`, etc.). |
| `Confidentiality >= Confidential` | **Hard-DROP (`403`)** mutating writes to untrusted external origins and high-entropy query-string/body exfiltration attempts. |
| `Untrusted ∧ Confidential` (**Lethal Trifecta**) | **Hard-DROP (`403`)** all outbound HTTP egress to any origin without `allow_egress_in_trifecta: true` (including `GET` image/query beacons), and **REFUSE (`RCODE=5`)** all non-allowlisted or high-entropy UDP DNS queries. |

### Unlisted Hosts

A host that no `origins` entry matches is treated as an untrusted external site. Reading from it is allowed and taints the session, and tunnels to it are refused. The default policy also has a `"*"` entry with the same effect.

To allow only the hosts you list, remove any `"*"` entry and set `enforcement.block_unlisted_origins: true`. This check comes before the taint rules and does not depend on the session's label:

- Requests and tunnels to an unlisted host get `403` with rule `unlisted_origin`, and no connection is made.
- DNS queries for an unlisted name get `REFUSED` with rule `dns_unlisted_origin` and are not forwarded. `dns.allowlisted_domains` does not list a site. It only relaxes the taint rules for names that `origins` already matches. With `dns.enabled: false`, names are not checked.
- A declassification token does not help, because tokens make exceptions to the taint rules only.
- NetDIFT does not start if an origin has a pattern that names no part of a host, such as `*` or `*.*`. Broad patterns such as `*.com` are accepted.
- On an origin with `allow_encrypted_client_hello: true`, a client can hide a different site name inside an approved tunnel, so it could still reach an unlisted site on the same provider. Chrome and Edge need that setting, so NetDIFT accepts the two together. See [CONNECT tunnels](#connect-tunnels-srctunnelrs).

---

## 3. End-to-End Request & Provenance Pipeline

```text
   [ Agent A ] ──▶ HTTP / MCP / A2A Egress ──▶ ┌──────────────────────────────────┐
   [ Agent B ] ──▶ UDP DNS Queries         ──▶ │       NetDIFT Wire Gateway       │
                                               ├──────────────────────────────────┤
                                               │ 1. Inbound Provenance Verifier   │
                                               │    • Verify X-NetDIFT-Provenance │
                                               │    • Join L_sess ⊔= L_header     │
                                               │    • Forged MAC → fail-closed    │
                                               │      escalate to UNTRUSTED       │
                                               ├──────────────────────────────────┤
                                               │ 2. Pre-Egress Capability Gate    │
                                               │    • Classify destination origin │
                                               │    • Inspect MCP JSON-RPC tool   │
                                               │    • Check DeclassificationToken │
                                               │      (single-use, scoped, HMAC)  │
                                               │    • ALLOW or HARD-DROP (403)    │
                                               ├──────────────────────────────────┤
                                               │ 3. Outbound Provenance Stamping  │
                                               │    • Strip any spoofed header    │
                                               │    • Sign fresh HMAC-SHA256      │
                                               │      X-NetDIFT-Provenance header │
                                               │      on calls to peer agents     │
                                               ├──────────────────────────────────┤
                                               │ 4. Post-Ingress Monotonic Join   │
                                               │    • On upstream response:       │
                                               │      L_sess ⊔= L_origin          │
                                               │    • Append ProvenanceEdge to    │
                                               │      forensic lineage graph      │
                                               └────────────────┬─────────────────┘
                                                                │
                                      ┌─────────────────────────┴────────────────────────┐
                                      ▼                                                  ▼
                         [ Upstream / Peer Agent ]                      [ ECS SIEM · Console · HTML ]
```

---

## 4. Cryptographic Wire Protocols (`src/provenance.rs`)

From a master secret (`NETDIFT_SECRET`, minimum 16 bytes, recommended ≥32 random bytes; auto-generated via OS CSPRNG if unset), NetDIFT derives isolated HMAC-SHA256 subkeys:

- `K_provenance = HMAC-SHA256(K_master, "netdift:v1:provenance")`
- `K_declassify = HMAC-SHA256(K_master, "netdift:v1:declassify")`

### `X-NetDIFT-Provenance` Header Format

```text
v1.<base64url(json_payload)>.<base64url(HMAC-SHA256(K_provenance, "v1." + payload_b64))>
```

Payload fields: `origin_agent`, `origin_session`, `integrity`, `confidentiality`, `hop_count`, `issued_at`, `root_cause`.

- Verified in constant time (`subtle::ConstantTimeEq`).
- Enforces `hop_count <= max_provenance_hops` to prevent recursive multi-agent worm loops.
- If a request arrives with a malformed or forged `X-NetDIFT-Provenance` header, NetDIFT fails closed—escalating the session to `Untrusted` and rejecting the request.

### Single-Use Scoped `DeclassificationToken` (`X-NetDIFT-Declassify`)

```text
dcl1.<base64url(json_payload)>.<base64url(HMAC-SHA256(K_declassify, "dcl1." + payload_b64))>
```

Bound strictly to: `jti` (unique nonce), `session_id`, `method`, `target_host`, `path_prefix`, optional `mcp_tool`, `approver`, `reason`, and `expires_at`.

- **Never resets session taint:** Allows exactly **one** audited request matching the exact scope while keeping the session's lattice state intact.
- **Anti-replay:** Consumed `jti` nonces are stored in a bounded replay-prevention table until expiry; reusing the same token is deterministically rejected.

---

### Shared State Backend (`src/backend.rs`)

`SessionStore` splits its state in two:

| State | Where it lives | Why |
| :--- | :--- | :--- |
| Session labels and max hop counts, client taint floors, consumed declassification `jti` nonces | `StateBackend` (default `MemoryBackend`) | Enforcement depends on it, so every gateway node must see the same values. |
| Request counters, provenance chains, audit events, metrics, ECS hooks | Node-local `SessionStore` | Forensic only; each node reports what it saw to the SIEM. |

Backend operations are limited to a per-axis maximum join, reads, a capacity check, and set-if-absent for nonces, so each one maps onto a single atomic statement or script in SQLite or Redis. Backends must never lower a live label, never evict a live tainted record, and must fail closed when they cannot record a nonce.
## 5. DNS Exfiltration Inspector (`src/dns.rs`)

NetDIFT includes a wire-level RFC 1035 UDP DNS inspector evaluating outbound queries against the querying session's lattice state:

- Parses QNAME labels safely with strict bounds and compression-pointer loop guards.
- Computes per-label **Shannon entropy**:
  $$H(X) = -\sum_{c} p(c) \log_2 p(c)$$
- Flags queries exceeding `max_label_entropy`, `max_label_length`, or `max_qname_length`, or targeting domains outside `allowlisted_domains`.
- Judges each query against the taint floor of the client that sent it. Clients the HTTP proxy has never seen fall back to the gateway-wide high-water mark (`serve --no-client-binding` uses the high-water mark for every query).
- In the **Lethal Trifecta** (`Untrusted ∧ Confidential`), deterministically replies with `RCODE=5 (REFUSED)` for non-allowlisted or high-entropy queries while recording an ECS SIEM alert.

### Upstream forwarding (`src/dns_forward.rs`)

With `dns.upstream` (or `serve --dns-upstream`) set, allowed queries are resolved by that server. Without it, the guard forwards nothing and answers every allowed `A` query with `127.0.0.1`.

- **Outbound queries are rebuilt.** Only the lowercased name, type, and class are sent, with a random transaction ID and a new source port. Header bits, EDNS options, and trailing bytes from the client are discarded, so they cannot carry data.
- **Only `A`, `AAAA`, `CNAME`, `NS`, `SOA`, `PTR`, `MX`, and `SRV` lookups are forwarded.** Others get `REFUSED` with rule `dns_type_not_forwarded`. `TXT` answers are attacker-controlled text that would reach the agent without raising its taint, and `HTTPS`/`SVCB` answers can carry addresses that skip the check below.
- **Private answers are blocked for external names.** If a name with the `external` role resolves to a loopback, private, or metadata address, the client gets `REFUSED` and the event is recorded with rule `dns_private_ip_block`. This matches the HTTP proxy's SSRF rule. Internal names must therefore be classified under `origins` with another role.
- **Replies are reduced to the answer section** (or the `SOA` of a negative answer). Records that were not requested cause `SERVFAIL`.
- **Failures return `SERVFAIL`**, after 4 seconds if the upstream is silent. Up to 256 lookups run at once.

Limits to plan for:

- The guard only bounds what a query name can carry. A client holding confidential data but no untrusted input can still send names that stay under the entropy and length thresholds, and once forwarded those names reach the domain's owner. Point `dns.upstream` at a resolver that restricts external domains if that matters to you.
- The guard speaks UDP only. Answers over 512 bytes (1232 for clients that use EDNS) are returned truncated, and there is no TCP listener to retry on.
- There is one upstream, no cache, and no DNSSEC records.
- The HTTP proxy resolves its own targets through the operating system, not through `dns.upstream`.

---

## 6. HTTPS to Upstream Servers (`src/tls.rs`)

The proxy inspects a request in plain HTTP, then makes the TLS connection to the upstream server itself. This is how each kind of request is handled:

| Request | Result |
| :--- | :--- |
| `http://` to an origin with `upstream_tls: true` | Sent over TLS. Port 80 becomes 443, and any other port is kept |
| `https://` as an absolute proxy target | Sent over TLS, port 443 by default |
| `CONNECT` | Refused with `403`, unless the origin sets `allow_connect: true`. See [CONNECT tunnels](#connect-tunnels-srctunnelrs) |

Most HTTP clients send `CONNECT` when given an `https://` URL and a proxy, so `upstream_tls` with an `http://` URL is the way to keep requests inspected.

- **The same rules apply.** Policy, taint, and declassification checks run before any connection is made, and the private-address check applies to TLS connections too.
- **Certificates are always checked**, including name and expiry, against Mozilla's root certificates and any in `server.upstream_ca_file`. The proxy does not start if that file is unreadable or contains no certificates. The operating system's certificate store is not used, and there is no setting to turn checks off.
- **No plaintext fallback.** A failed handshake returns `502` with `upstream_tls_error`. A response cut off before it is complete is also an error.
- **Revocation is not checked** (neither OCSP nor CRLs).
- **The agent's side is still plain HTTP.** Credentials travel unencrypted between the agent and the proxy, so keep that link on one machine or an isolated network.

### CONNECT tunnels (`src/tunnel.rs`)

With `allow_connect: true` on an origin, a client can use a normal `https://` URL and NetDIFT relays the encrypted bytes. It sees the host, the port, and how much data moved, and nothing else. Prefer `upstream_tls` where the client can use an `http://` URL.

- **A tunnel counts as a write.** NetDIFT cannot tell a read from a write inside it, so the rules for writes apply. They are checked against the label the session will have after reading from the origin. For example, a session holding confidential data cannot open a tunnel to an external site, although it could send that site a plain `GET`.
- **The check repeats while the tunnel is open**, before each piece of data is passed on in either direction. If the agent reads a secret after opening a tunnel, even under another session ID when client binding is on, the tunnel is cut before anything more leaves.
- **The TLS handshake must name the approved host.** Many sites share one CDN address, so otherwise a tunnel to an approved host could reach a different site. Traffic that is not TLS is refused, and so is a handshake with Encrypted Client Hello unless the origin sets `allow_encrypted_client_hello: true`. Rules: `connect_server_name_mismatch` and `connect_handshake_refused`.
- **MCP servers and peer agents are excluded**, because their rules depend on reading each request.
- **Declassification tokens do not work for tunnels.** A token approves one request, and a tunnel can carry any number.
- **Audit.** `allow_connect_uninspected` is recorded on opening and `connect_closed`, with byte counts, on closing. A tunnel that is cut is recorded as blocked under the rule that cut it.

Limits to plan for:

- NetDIFT cannot see the `Host` header inside the tunnel. If a CDN serves a different site from the one in the handshake, NetDIFT will not notice. Most large CDNs reject this.
- NetDIFT does not check the server's certificate for a tunnel. The client does.
- Chrome and Edge always send Encrypted Client Hello, so they need `allow_encrypted_client_hello: true`. NetDIFT accepts it only on origins that get no trust: `role: "external"`, `integrity: "untrusted"`, and no `allow_egress_in_trifecta`. The visible name must still match the approved host. Browsers behind a proxy normally send random filler, which looks the same as the real thing, and show the real name. If a browser uses the real thing and shows its provider's name instead, the tunnel is refused. A client that uses the real thing can hide a different name inside, so a hijacked agent could reach another site on the same provider, such as a shared CDN. Taint checks still cut the tunnel, and `connect_closed` notes when Encrypted Client Hello was used.
- Each open tunnel uses one of the `server.max_connections` slots (64 by default) until it closes or has been idle for `server.tunnel_idle_timeout_seconds` (300 by default).

---

## 7. Complementary Defense Suite

`NetDIFT` completes a 3-layer defensive architecture against hybrid human + agentic threats:

1. [**`OodaTap`**](https://github.com/ejames-dev/OodaTap) *(Python)* — Passive Detection of rogue offensive OODA loops in encrypted network telemetry.
2. [**`MirageGate`**](https://github.com/ejames-dev/MirageGate) *(Go)* — Active Edge Deception & Cryptographic Human-Handoff Attribution for inbound agentic recon.
3. **`NetDIFT`** *(Rust)* — Zero-Trust Network-Layer Epistemic Containment protecting your own internal AI agents from indirect prompt injection, exfiltration, and multi-agent worms.
