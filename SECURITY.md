# Security Policy

## Scope & Defensive Intent

**NetDIFT** is a strictly defensive network-layer Dynamic Information Flow Tracking (DIFT) and capability-attenuation gateway designed to protect your own internal AI agents from indirect prompt injection, secret exfiltration, unauthorized control-plane writes, DNS tunneling, and multi-agent taint laundering.

- Enforces deterministic Bell-LaPadula / Biba information-flow rules at the wire layer with **zero probabilistic LLM-as-a-judge** dependencies.
- Fails closed on unknown MCP tools and forged `X-NetDIFT-Provenance` headers. Unlisted hosts are treated as untrusted external sites, or refused entirely with `enforcement.block_unlisted_origins: true`.
- Binds the proxy, DNS inspector, and Admin Web Console strictly to loopback (`127.0.0.1`) by default.

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `0.3.x` | Yes |
| `0.2.x` | No |
| `0.1.x` | No |

## Reporting a Vulnerability

If you discover a security vulnerability in NetDIFT—such as an IFC lattice bypass, HTTP/MCP parsing discrepancy, cross-agent provenance forgery, declassification replay bypass, DNS parser panic, or console XSS/DNS-rebinding issue—please report it responsibly:

1. Use GitHub's **Private Vulnerability Reporting** ("Security" → "Advisories" → "Report a vulnerability") on [`ejames-dev/NetDIFT`](https://github.com/ejames-dev/NetDIFT/security/advisories), or
2. Contact the maintainer directly with minimal reproduction steps.

## Operational Hardening Checklist

- Make NetDIFT the agent's only network path, as described in [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md). Proxy environment variables alone are not a boundary.
- Provide a high-entropy secret (`>= 32` random bytes) via `NETDIFT_SECRET` in production; never commit secrets to git.
- Keep `server.admin_listen` bound to loopback (`127.0.0.1`) and behind authenticated administrative controls.
- Review [`policies/default_policy.yaml`](policies/default_policy.yaml) to accurately classify your internal Vault, CI/CD, Kubernetes, MCP servers, and peer agent domains before rollout.
- Treat `DeclassificationToken` approvals as high-privilege break-glass exceptions with short TTLs (`<= 300s`).
