//! Declarative YAML/JSON IFC & capability-attenuation policy configuration.

use crate::lattice::{Confidentiality, Integrity, SecurityLabel};
use crate::yamlmini;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::SocketAddr;
use std::path::Path;

/// Full NetDIFT runtime and IFC policy configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default = "default_origins")]
    pub origins: Vec<OriginRule>,
    #[serde(default)]
    pub mcp: McpPolicy,
    #[serde(default)]
    pub dns: DnsPolicy,
    #[serde(default)]
    pub enforcement: EnforcementConfig,
    #[serde(default)]
    pub telemetry: TelemetryConfig,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    #[serde(default = "default_proxy_listen")]
    pub proxy_listen: String,
    #[serde(default = "default_dns_listen")]
    pub dns_listen: String,
    #[serde(default = "default_admin_listen")]
    pub admin_listen: String,
    #[serde(default, skip_serializing)]
    pub secret: String,
    #[serde(default = "default_secret_env")]
    pub secret_env: String,
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    #[serde(default = "default_io_timeout_ms")]
    pub io_timeout_ms: u64,
    #[serde(default = "default_session_ttl_minutes")]
    pub session_ttl_minutes: u64,
    #[serde(default = "default_max_provenance_hops")]
    pub max_provenance_hops: u8,
    #[serde(default = "default_declassification_ttl_seconds")]
    pub declassification_ttl_seconds: u64,
    /// PEM file of extra certificate authorities to trust for upstream TLS, for example an
    /// internal CA. Mozilla's root certificates are always trusted.
    #[serde(default)]
    pub upstream_ca_file: String,
    /// Close a `CONNECT` tunnel after this long with no data in either direction.
    #[serde(default = "default_tunnel_idle_timeout_seconds")]
    pub tunnel_idle_timeout_seconds: u64,
}

impl std::fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerConfig")
            .field("proxy_listen", &self.proxy_listen)
            .field("dns_listen", &self.dns_listen)
            .field("admin_listen", &self.admin_listen)
            .field(
                "secret",
                &if self.secret.is_empty() {
                    ""
                } else {
                    "[REDACTED]"
                },
            )
            .field("secret_env", &self.secret_env)
            .field("max_connections", &self.max_connections)
            .field("io_timeout_ms", &self.io_timeout_ms)
            .field("session_ttl_minutes", &self.session_ttl_minutes)
            .field("max_provenance_hops", &self.max_provenance_hops)
            .field(
                "declassification_ttl_seconds",
                &self.declassification_ttl_seconds,
            )
            .field("upstream_ca_file", &self.upstream_ca_file)
            .field(
                "tunnel_idle_timeout_seconds",
                &self.tunnel_idle_timeout_seconds,
            )
            .finish()
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            proxy_listen: default_proxy_listen(),
            dns_listen: default_dns_listen(),
            admin_listen: default_admin_listen(),
            secret: String::new(),
            secret_env: default_secret_env(),
            max_connections: default_max_connections(),
            io_timeout_ms: default_io_timeout_ms(),
            session_ttl_minutes: default_session_ttl_minutes(),
            max_provenance_hops: default_max_provenance_hops(),
            declassification_ttl_seconds: default_declassification_ttl_seconds(),
            upstream_ca_file: String::new(),
            tunnel_idle_timeout_seconds: default_tunnel_idle_timeout_seconds(),
        }
    }
}

/// Functional role of a classified network origin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum OriginRole {
    #[default]
    Standard,
    ControlPlane,
    PeerAgent,
    McpServer,
    External,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OriginRule {
    pub name: String,
    pub host_patterns: Vec<String>,
    #[serde(default)]
    pub integrity: Integrity,
    #[serde(default)]
    pub confidentiality: Confidentiality,
    #[serde(default)]
    pub role: OriginRole,
    #[serde(default)]
    pub allow_egress_in_trifecta: bool,
    /// Connect to this origin over TLS even when the client asks for `http://`, using port 443
    /// unless the request names another port. Most HTTP clients never send `https://` requests
    /// to a proxy in a form it can inspect, so this lets them reach HTTPS-only services.
    #[serde(default)]
    pub upstream_tls: bool,
    /// Accept `CONNECT` tunnels to this origin. NetDIFT checks the host but cannot see the
    /// requests inside, so this is refused for roles whose rules depend on reading them.
    #[serde(default)]
    pub allow_connect: bool,
    /// Accept tunnels whose TLS handshake carries Encrypted Client Hello, as Chrome and Edge
    /// always send. The visible server name must still match, but NetDIFT cannot tell whether
    /// a different name is hidden inside. Because the real site is then unproven, this needs
    /// `allow_connect` and an origin that gets no trust: external, untrusted, and without
    /// `allow_egress_in_trifecta`.
    #[serde(default)]
    pub allow_encrypted_client_hello: bool,
}

impl OriginRule {
    pub fn label(&self) -> SecurityLabel {
        SecurityLabel::new(self.integrity, self.confidentiality)
    }

    /// Whether tunnels to this origin may use Encrypted Client Hello.
    pub fn accepts_encrypted_client_hello(&self) -> bool {
        self.allow_encrypted_client_hello && self.can_accept_encrypted_client_hello()
    }

    /// Whether `allow_encrypted_client_hello` would be valid on this origin.
    pub fn can_accept_encrypted_client_hello(&self) -> bool {
        self.allow_connect
            && self.role == OriginRole::External
            && self.integrity == Integrity::Untrusted
            && !self.allow_egress_in_trifecta
    }

    pub fn matches_host(&self, host: &str) -> bool {
        self.matches_name(&normalize_host(host))
    }

    fn matches_name(&self, name: &str) -> bool {
        self.host_patterns
            .iter()
            .any(|pat| wildcard_match(&pat.to_ascii_lowercase(), name))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpPolicy {
    #[serde(default = "default_mcp_read_tools")]
    pub read_only_tools: Vec<String>,
    #[serde(default = "default_mcp_write_tools")]
    pub privileged_write_tools: Vec<String>,
}

impl Default for McpPolicy {
    fn default() -> Self {
        Self {
            read_only_tools: default_mcp_read_tools(),
            privileged_write_tools: default_mcp_write_tools(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsPolicy {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_max_label_entropy")]
    pub max_label_entropy: f64,
    #[serde(default = "default_max_label_length")]
    pub max_label_length: usize,
    #[serde(default = "default_max_qname_length")]
    pub max_qname_length: usize,
    #[serde(default = "default_dns_allowlist")]
    pub allowlisted_domains: Vec<String>,
    /// Resolver that answers allowed queries, as `ip:port` or a bare IP (port 53). When empty,
    /// the guard forwards nothing and answers every allowed `A` query with `127.0.0.1`.
    #[serde(default)]
    pub upstream: String,
}

impl Default for DnsPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            max_label_entropy: default_max_label_entropy(),
            max_label_length: default_max_label_length(),
            max_qname_length: default_max_qname_length(),
            allowlisted_domains: default_dns_allowlist(),
            upstream: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnforcementConfig {
    #[serde(default = "default_true")]
    pub block_control_plane_writes_when_untrusted: bool,
    #[serde(default = "default_true")]
    pub block_privileged_mcp_when_untrusted: bool,
    #[serde(default = "default_true")]
    pub block_external_writes_when_confidential: bool,
    #[serde(default = "default_true")]
    pub block_trifecta_egress: bool,
    #[serde(default = "default_true")]
    pub propagate_cross_agent_provenance: bool,
    #[serde(default = "default_true")]
    pub fail_closed_on_forged_provenance: bool,
    #[serde(default = "default_true")]
    pub detect_query_exfiltration: bool,
    /// Refuse every host and DNS name that no entry in `origins` matches, whatever the
    /// session's taint. A catch-all pattern such as `*` would match everything, so
    /// [`PolicyConfig::validate`] rejects the two together.
    #[serde(default)]
    pub block_unlisted_origins: bool,
}

impl Default for EnforcementConfig {
    fn default() -> Self {
        Self {
            block_control_plane_writes_when_untrusted: true,
            block_privileged_mcp_when_untrusted: true,
            block_external_writes_when_confidential: true,
            block_trifecta_egress: true,
            propagate_cross_agent_provenance: true,
            fail_closed_on_forged_provenance: true,
            detect_query_exfiltration: true,
            block_unlisted_origins: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryConfig {
    #[serde(default)]
    pub ecs_output_path: String,
    /// OTLP/HTTP traces endpoint (for example `http://127.0.0.1:4318/v1/traces`); empty disables export.
    #[serde(default)]
    pub otlp_endpoint: String,
    #[serde(default = "default_max_events")]
    pub max_events_in_memory: usize,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            ecs_output_path: String::new(),
            otlp_endpoint: String::new(),
            max_events_in_memory: default_max_events(),
        }
    }
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            server: ServerConfig::default(),
            origins: default_origins(),
            mcp: McpPolicy::default(),
            dns: DnsPolicy::default(),
            enforcement: EnforcementConfig::default(),
            telemetry: TelemetryConfig::default(),
        }
    }
}

impl PolicyConfig {
    /// Load and validate a YAML or JSON policy file.
    pub fn load_file<P: AsRef<Path>>(path: P) -> Result<Self, String> {
        let p = path.as_ref();
        let meta = fs::metadata(p).map_err(|e| format!("stat policy {:?}: {e}", p))?;
        if meta.len() > 10 * 1024 * 1024 {
            return Err(format!("policy {:?} exceeds 10 MiB limit", p));
        }
        let raw = fs::read_to_string(p).map_err(|e| format!("read policy {:?}: {e}", p))?;
        let mut cfg: PolicyConfig =
            yamlmini::from_str(&raw).map_err(|e| format!("parse policy {:?}: {e}", p))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate network addresses and numerical bounds.
    pub fn validate(&mut self) -> Result<(), String> {
        if !self.server.proxy_listen.is_empty() {
            self.server
                .proxy_listen
                .parse::<SocketAddr>()
                .map_err(|e| {
                    format!(
                        "invalid server.proxy_listen {:?}: {e}",
                        self.server.proxy_listen
                    )
                })?;
        }
        if !self.server.dns_listen.is_empty() {
            self.server.dns_listen.parse::<SocketAddr>().map_err(|e| {
                format!(
                    "invalid server.dns_listen {:?}: {e}",
                    self.server.dns_listen
                )
            })?;
        }
        if !self.server.admin_listen.is_empty() {
            self.server
                .admin_listen
                .parse::<SocketAddr>()
                .map_err(|e| {
                    format!(
                        "invalid server.admin_listen {:?}: {e}",
                        self.server.admin_listen
                    )
                })?;
        }
        if self.server.max_connections == 0 {
            self.server.max_connections = 64;
        }
        if self.server.max_connections > 2048 {
            self.server.max_connections = 2048;
        }
        if self.server.io_timeout_ms == 0 {
            self.server.io_timeout_ms = 10_000;
        }
        if self.server.session_ttl_minutes == 0 {
            self.server.session_ttl_minutes = 120;
        }
        if self.server.session_ttl_minutes > 43_200 {
            self.server.session_ttl_minutes = 43_200;
        }
        if self.server.max_provenance_hops == 0 {
            self.server.max_provenance_hops = 8;
        }
        if self.server.max_provenance_hops > 64 {
            self.server.max_provenance_hops = 64;
        }
        if self.server.declassification_ttl_seconds == 0 {
            self.server.declassification_ttl_seconds = 300;
        }
        if self.server.declassification_ttl_seconds > 86_400 {
            self.server.declassification_ttl_seconds = 86_400;
        }
        if self.server.tunnel_idle_timeout_seconds == 0 {
            self.server.tunnel_idle_timeout_seconds = 300;
        }
        if self.server.tunnel_idle_timeout_seconds > 86_400 {
            self.server.tunnel_idle_timeout_seconds = 86_400;
        }
        if let Some(origin) = self.origins.iter().find(|o| {
            o.allow_connect && matches!(o.role, OriginRole::McpServer | OriginRole::PeerAgent)
        }) {
            return Err(format!(
                "origin {:?}: allow_connect cannot be used with role mcp_server or peer_agent, because their rules depend on reading each request",
                origin.name
            ));
        }
        if let Some(origin) = self
            .origins
            .iter()
            .find(|o| o.allow_encrypted_client_hello && !o.accepts_encrypted_client_hello())
        {
            return Err(format!(
                "origin {:?}: allow_encrypted_client_hello needs allow_connect: true, role: external, integrity: untrusted, and allow_egress_in_trifecta: false, because the real site can be hidden",
                origin.name
            ));
        }
        if self.enforcement.block_unlisted_origins {
            if let Some(origin) = self
                .origins
                .iter()
                .find(|o| o.host_patterns.iter().any(|p| is_catch_all(p)))
            {
                return Err(format!(
                    "enforcement.block_unlisted_origins cannot be used while origin {:?} has a catch-all pattern such as \"*\" or \"*.*\"; remove it and list the hosts you want to allow under origins",
                    origin.name
                ));
            }
        }
        if !self.telemetry.otlp_endpoint.is_empty() {
            crate::otlp::parse_endpoint(&self.telemetry.otlp_endpoint)
                .map_err(|e| format!("invalid telemetry.otlp_endpoint: {e}"))?;
        }
        if self.telemetry.max_events_in_memory < 50 {
            self.telemetry.max_events_in_memory = 2000;
        }
        if self.telemetry.max_events_in_memory > 20_000 {
            self.telemetry.max_events_in_memory = 20_000;
        }
        if !self.dns.upstream.is_empty() {
            let upstream = crate::dns_forward::parse_upstream(&self.dns.upstream)
                .map_err(|e| format!("invalid dns.upstream: {e}"))?;
            let loops = self
                .server
                .dns_listen
                .parse::<SocketAddr>()
                .is_ok_and(|listen| crate::dns_forward::is_forwarding_loop(listen, upstream));
            if loops {
                return Err(format!(
                    "dns.upstream {:?} points back at server.dns_listen",
                    self.dns.upstream
                ));
            }
        }
        if self.dns.max_label_entropy <= 0.0 || !self.dns.max_label_entropy.is_finite() {
            self.dns.max_label_entropy = 3.6;
        }
        Ok(())
    }

    /// Resolve master secret bytes from env var, config field, or CSPRNG fallback.
    /// Returns `(secret_bytes, is_ephemeral)`.
    pub fn resolve_secret(&self) -> Result<(Vec<u8>, bool), String> {
        if !self.server.secret_env.is_empty() {
            if let Ok(env_val) = std::env::var(&self.server.secret_env) {
                let trimmed = env_val.trim();
                if !trimmed.is_empty() {
                    if trimmed.len() < 16 {
                        return Err(format!(
                            "secret in {} must be at least 16 bytes",
                            self.server.secret_env
                        ));
                    }
                    return Ok((trimmed.as_bytes().to_vec(), false));
                }
            }
        }
        let inline = self.server.secret.trim();
        if !inline.is_empty() {
            if inline.len() < 16 {
                return Err("server.secret must be at least 16 bytes".to_string());
            }
            return Ok((inline.as_bytes().to_vec(), false));
        }
        let mut buf = [0u8; 32];
        OsRng.fill_bytes(&mut buf);
        Ok((hex::encode(buf).into_bytes(), true))
    }

    /// Classify a destination host against the ordered origin rules.
    /// Falls back safely (fail-closed) to an untrusted external origin if unmatched.
    pub fn classify_host(&self, host: &str) -> OriginRule {
        self.classify_name(&normalize_host(host))
    }

    /// Like [`classify_host`](Self::classify_host), for a name taken from a DNS query. DNS
    /// labels may contain `:` and `[`, so stripping a port or brackets here would let
    /// `vault.internal:x.evil.test` pass as `vault.internal`.
    pub fn classify_dns_name(&self, qname: &str) -> OriginRule {
        self.classify_name(&qname.trim_end_matches('.').to_ascii_lowercase())
    }

    /// Whether `block_unlisted_origins` forbids this destination host.
    pub fn blocks_unlisted_host(&self, host: &str) -> bool {
        self.blocks_unlisted_name(&normalize_host(host))
    }

    /// Like [`blocks_unlisted_host`](Self::blocks_unlisted_host), for a name taken from a DNS
    /// query. See [`classify_dns_name`](Self::classify_dns_name) for why the two differ.
    pub fn blocks_unlisted_dns_name(&self, qname: &str) -> bool {
        self.blocks_unlisted_name(&qname.trim_end_matches('.').to_ascii_lowercase())
    }

    fn blocks_unlisted_name(&self, name: &str) -> bool {
        self.enforcement.block_unlisted_origins
            && !self.origins.iter().any(|o| o.matches_name(name))
    }

    fn classify_name(&self, name: &str) -> OriginRule {
        for rule in &self.origins {
            if rule.matches_name(name) {
                return rule.clone();
            }
        }
        OriginRule {
            name: "unclassified-external".to_string(),
            host_patterns: vec!["*".to_string()],
            integrity: Integrity::Untrusted,
            confidentiality: Confidentiality::Public,
            role: OriginRole::External,
            allow_egress_in_trifecta: false,
            upstream_tls: false,
            allow_connect: false,
            allow_encrypted_client_hello: false,
        }
    }

    /// Check whether an MCP tool name is explicitly allowlisted as read-only.
    pub fn is_mcp_read_only(&self, tool: &str) -> bool {
        let lower = tool.trim().to_ascii_lowercase();
        self.mcp
            .read_only_tools
            .iter()
            .any(|t| t.to_ascii_lowercase() == lower)
    }

    /// Check whether an MCP tool name is explicitly classified as privileged/mutating.
    /// Note: unknown MCP tools fail closed when `block_privileged_mcp_when_untrusted` is enabled
    /// unless present in `read_only_tools`.
    pub fn is_mcp_privileged(&self, tool: &str) -> bool {
        let lower = tool.trim().to_ascii_lowercase();
        if self.is_mcp_read_only(&lower) {
            return false;
        }
        if self
            .mcp
            .privileged_write_tools
            .iter()
            .any(|t| t.to_ascii_lowercase() == lower)
        {
            return true;
        }
        // Fail-closed: unknown MCP tools are treated as privileged when not explicitly read-only.
        true
    }
}

/// Strip optional port and trailing dot, returning lowercase hostname.
pub fn normalize_host(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_port = if trimmed.starts_with('[') {
        trimmed
            .find(']')
            .map(|end| &trimmed[1..end])
            .unwrap_or(trimmed)
    } else if let Some((h, _p)) = trimmed.rsplit_once(':') {
        if !h.contains(':') {
            h
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    without_port.trim_end_matches('.').to_ascii_lowercase()
}

/// Whether a host pattern names no part of a host, such as `*` or `*.*`.
fn is_catch_all(pattern: &str) -> bool {
    pattern.contains('*') && pattern.chars().all(|c| matches!(c, '*' | '.'))
}

/// Simple glob matching supporting `*` wildcards.
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(s) = star_idx {
            pi = s + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn default_proxy_listen() -> String {
    "127.0.0.1:8090".to_string()
}
fn default_dns_listen() -> String {
    "127.0.0.1:5353".to_string()
}
fn default_admin_listen() -> String {
    "127.0.0.1:8091".to_string()
}
fn default_secret_env() -> String {
    "NETDIFT_SECRET".to_string()
}
fn default_max_connections() -> usize {
    256
}
fn default_io_timeout_ms() -> u64 {
    10_000
}
fn default_session_ttl_minutes() -> u64 {
    120
}
fn default_max_provenance_hops() -> u8 {
    8
}
fn default_declassification_ttl_seconds() -> u64 {
    300
}
fn default_tunnel_idle_timeout_seconds() -> u64 {
    300
}
fn default_true() -> bool {
    true
}
fn default_max_label_entropy() -> f64 {
    3.6
}
fn default_max_label_length() -> usize {
    36
}
fn default_max_qname_length() -> usize {
    120
}
fn default_max_events() -> usize {
    2000
}

fn default_mcp_read_tools() -> Vec<String> {
    vec![
        "read_file",
        "search_docs",
        "list_pods",
        "get_build_status",
        "describe_service",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

fn default_mcp_write_tools() -> Vec<String> {
    vec![
        "deploy_release",
        "exec_shell",
        "write_secret",
        "delete_resource",
        "grant_iam_role",
        "db_query_write",
        "create_pr",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

fn default_dns_allowlist() -> Vec<String> {
    vec![
        "internal",
        "api.openai.com",
        "api.anthropic.com",
        "generativelanguage.googleapis.com",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

fn default_origins() -> Vec<OriginRule> {
    vec![
        OriginRule {
            name: "internal-vault".to_string(),
            host_patterns: vec![
                "vault.internal".to_string(),
                "*.vault.internal".to_string(),
                "secrets.internal".to_string(),
            ],
            integrity: Integrity::Trusted,
            confidentiality: Confidentiality::Confidential,
            role: OriginRole::ControlPlane,
            allow_egress_in_trifecta: false,
            upstream_tls: false,
            allow_connect: false,
            allow_encrypted_client_hello: false,
        },
        OriginRule {
            name: "internal-cicd".to_string(),
            host_patterns: vec![
                "ci.internal".to_string(),
                "k8s.internal".to_string(),
                "iam.internal".to_string(),
                "deploy.internal".to_string(),
            ],
            integrity: Integrity::Trusted,
            confidentiality: Confidentiality::Internal,
            role: OriginRole::ControlPlane,
            allow_egress_in_trifecta: false,
            upstream_tls: false,
            allow_connect: false,
            allow_encrypted_client_hello: false,
        },
        OriginRule {
            name: "internal-mcp-admin".to_string(),
            host_patterns: vec!["mcp.internal".to_string(), "*.mcp.internal".to_string()],
            integrity: Integrity::Trusted,
            confidentiality: Confidentiality::Internal,
            role: OriginRole::McpServer,
            allow_egress_in_trifecta: false,
            upstream_tls: false,
            allow_connect: false,
            allow_encrypted_client_hello: false,
        },
        OriginRule {
            name: "peer-agents".to_string(),
            host_patterns: vec![
                "agent-*.internal".to_string(),
                "*.agents.internal".to_string(),
            ],
            integrity: Integrity::Trusted,
            confidentiality: Confidentiality::Internal,
            role: OriginRole::PeerAgent,
            allow_egress_in_trifecta: true,
            upstream_tls: false,
            allow_connect: false,
            allow_encrypted_client_hello: false,
        },
        OriginRule {
            name: "internal-docs".to_string(),
            host_patterns: vec!["docs.internal".to_string(), "wiki.internal".to_string()],
            integrity: Integrity::Trusted,
            confidentiality: Confidentiality::Public,
            role: OriginRole::Standard,
            allow_egress_in_trifecta: true,
            upstream_tls: false,
            allow_connect: false,
            allow_encrypted_client_hello: false,
        },
        OriginRule {
            name: "llm-inference-api".to_string(),
            host_patterns: vec![
                "api.openai.com".to_string(),
                "api.anthropic.com".to_string(),
                "generativelanguage.googleapis.com".to_string(),
            ],
            integrity: Integrity::Trusted,
            confidentiality: Confidentiality::Public,
            role: OriginRole::Standard,
            allow_egress_in_trifecta: true,
            upstream_tls: true,
            allow_connect: false,
            allow_encrypted_client_hello: false,
        },
        OriginRule {
            name: "public-github".to_string(),
            host_patterns: vec![
                "github.com".to_string(),
                "api.github.com".to_string(),
                "raw.githubusercontent.com".to_string(),
            ],
            integrity: Integrity::Untrusted,
            confidentiality: Confidentiality::Public,
            role: OriginRole::External,
            allow_egress_in_trifecta: false,
            upstream_tls: false,
            allow_connect: false,
            allow_encrypted_client_hello: false,
        },
        OriginRule {
            name: "external-webhooks-and-web".to_string(),
            host_patterns: vec!["*".to_string()],
            integrity: Integrity::Untrusted,
            confidentiality: Confidentiality::Public,
            role: OriginRole::External,
            allow_egress_in_trifecta: false,
            upstream_tls: false,
            allow_connect: false,
            allow_encrypted_client_hello: false,
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_default_policy_file_and_classifies_origins() {
        let cfg =
            PolicyConfig::load_file("policies/default_policy.yaml").expect("default policy valid");
        let vault = cfg.classify_host("vault.internal:8200");
        assert_eq!(vault.confidentiality, Confidentiality::Confidential);
        assert_eq!(vault.role, OriginRole::ControlPlane);

        let gh = cfg.classify_host("github.com");
        assert_eq!(gh.integrity, Integrity::Untrusted);
        assert_eq!(gh.role, OriginRole::External);

        let peer = cfg.classify_host("agent-b.internal");
        assert_eq!(peer.role, OriginRole::PeerAgent);

        assert!(cfg.is_mcp_read_only("read_file"));
        assert!(!cfg.is_mcp_privileged("read_file"));
        assert!(cfg.is_mcp_privileged("deploy_release"));
        assert!(cfg.is_mcp_privileged("unknown_dangerous_tool"));
    }

    #[test]
    fn connect_is_off_by_default_and_rejected_for_inspected_roles() {
        let mut policy = PolicyConfig::default();
        assert!(policy.origins.iter().all(|o| !o.allow_connect));
        for (role, valid) in [
            (OriginRole::External, true),
            (OriginRole::Standard, true),
            (OriginRole::ControlPlane, true),
            (OriginRole::McpServer, false),
            (OriginRole::PeerAgent, false),
        ] {
            policy.origins[0].allow_connect = true;
            policy.origins[0].role = role;
            assert_eq!(policy.validate().is_ok(), valid, "{role:?}");
        }
    }

    #[test]
    fn encrypted_client_hello_is_off_by_default_and_needs_an_untrusted_external_origin() {
        let mut policy = PolicyConfig::default();
        assert!(policy
            .origins
            .iter()
            .all(|o| !o.allow_encrypted_client_hello));
        let good = OriginRule {
            role: OriginRole::External,
            integrity: Integrity::Untrusted,
            allow_egress_in_trifecta: false,
            allow_connect: true,
            allow_encrypted_client_hello: true,
            ..policy.origins[0].clone()
        };
        policy.origins[0] = good.clone();
        assert!(policy.validate().is_ok());
        let edits: [fn(&mut OriginRule); 5] = [
            |o| o.allow_connect = false,
            |o| o.role = OriginRole::Standard,
            |o| o.integrity = Integrity::Trusted,
            |o| o.integrity = Integrity::SemiTrusted,
            |o| o.allow_egress_in_trifecta = true,
        ];
        for edit in edits {
            policy.origins[0] = good.clone();
            edit(&mut policy.origins[0]);
            let err = policy.validate().unwrap_err();
            assert!(err.contains("allow_encrypted_client_hello"), "{err}");
        }
    }

    #[test]
    fn blocking_unlisted_origins_is_off_by_default_and_rejects_catch_all_patterns() {
        let mut policy = PolicyConfig::default();
        assert!(!policy.enforcement.block_unlisted_origins);
        assert!(!policy.blocks_unlisted_host("evil.example"));

        policy.enforcement.block_unlisted_origins = true;
        let err = policy.validate().unwrap_err();
        assert!(err.contains("external-webhooks-and-web"), "{err}");
        policy.origins.pop();
        policy.validate().expect("no catch-all left");

        for pattern in ["*", "**", "*.*", "*."] {
            policy.origins[0].host_patterns = vec!["ok.test".to_string(), pattern.to_string()];
            assert!(policy.validate().is_err(), "{pattern}");
        }
        policy.origins[0].host_patterns = vec!["*.wiki.test".to_string(), "10.0.0.*".to_string()];
        policy.validate().expect("specific wildcards are fine");

        for host in ["EN.wiki.test:443", "en.wiki.test.", "10.0.0.7:80"] {
            assert!(!policy.blocks_unlisted_host(host), "{host}");
        }
        for host in ["wiki.test.evil.example", "evil.example:80", "[::1]:80", ""] {
            assert!(policy.blocks_unlisted_host(host), "{host}");
        }
        assert!(policy.blocks_unlisted_dns_name("en.wiki.test:x.evil.example"));
        assert!(!policy.blocks_unlisted_dns_name("en.wiki.test."));
    }

    #[test]
    fn wildcard_matching_works() {
        assert!(wildcard_match("*.vault.internal", "prod.vault.internal"));
        assert!(wildcard_match("agent-*.internal", "agent-ops-1.internal"));
        assert!(!wildcard_match("*.vault.internal", "evil.internal"));
    }
}
