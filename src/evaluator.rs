//! Deterministic Information Flow Control (IFC) and monotonic capability-attenuation
//! evaluator for HTTP, MCP (JSON-RPC 2.0), and A2A (cross-agent) egress requests.

use crate::dns::shannon_entropy;
use crate::lattice::{Confidentiality, Integrity, SecurityLabel};
use crate::policy::{OriginRole, OriginRule, PolicyConfig};
use crate::provenance::{ProvenanceClaim, ProvenanceCodec, PROVENANCE_HEADER};
use crate::store::{ProtocolKind, SessionStore, Verdict};
use chrono::{DateTime, Utc};
use std::sync::Arc;
use std::time::Instant;

const CONNECT_METHOD: &str = "CONNECT";
const MAX_MCP_INSPECT_BYTES: usize = 1024 * 1024;
const MAX_MCP_BATCH_LEN: usize = 256;
const HIGH_ENTROPY_MIN_LEN: usize = 16;
const HIGH_ENTROPY_THRESHOLD: f64 = 3.3;
const SENSITIVE_KEY_MIN_LEN: usize = 10;
const AGGREGATE_QUERY_MIN_LEN: usize = 48;
const AGGREGATE_QUERY_ENTROPY_THRESHOLD: f64 = 3.6;
const PATH_SEGMENT_MIN_LEN: usize = 24;
const PATH_SEGMENT_ENTROPY_THRESHOLD: f64 = 3.8;

const MCP_READ_ONLY_METHODS: &[&str] = &[
    "tools/list",
    "resources/list",
    "resources/read",
    "prompts/list",
    "prompts/get",
    "ping",
    "initialize",
    "notifications/initialized",
];

/// Result of inspecting an MCP JSON-RPC 2.0 request body (single object or batch array).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpInspection {
    ReadOnlyMethods,
    Tools(Vec<String>),
    InvalidOrUnsupported(String),
}

/// Inspect an MCP JSON-RPC 2.0 payload (single request or batch array) fail-closed.
/// Strips an optional UTF-8 BOM and validates every element in a batch.
pub fn inspect_mcp_body(body: &[u8]) -> McpInspection {
    let body = body.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(body);
    if body.is_empty() {
        return McpInspection::InvalidOrUnsupported("empty MCP request body".to_string());
    }
    if body.len() > MAX_MCP_INSPECT_BYTES {
        return McpInspection::InvalidOrUnsupported(format!(
            "MCP request body exceeds {MAX_MCP_INSPECT_BYTES} byte inspection limit"
        ));
    }

    let val: serde_json::Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => {
            return McpInspection::InvalidOrUnsupported(format!(
                "malformed MCP JSON-RPC payload: {err}"
            ));
        }
    };

    let items: Vec<&serde_json::Value> = if val.is_object() {
        vec![&val]
    } else if let Some(arr) = val.as_array() {
        if arr.is_empty() {
            return McpInspection::InvalidOrUnsupported(
                "empty MCP JSON-RPC batch array".to_string(),
            );
        }
        if arr.len() > MAX_MCP_BATCH_LEN {
            return McpInspection::InvalidOrUnsupported(format!(
                "MCP JSON-RPC batch exceeds maximum {MAX_MCP_BATCH_LEN} elements"
            ));
        }
        arr.iter().collect()
    } else {
        return McpInspection::InvalidOrUnsupported(
            "MCP JSON-RPC payload must be a JSON object or batch array".to_string(),
        );
    };

    let mut tools = Vec::new();
    for (idx, item) in items.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            return McpInspection::InvalidOrUnsupported(format!(
                "MCP JSON-RPC batch element {idx} is not a JSON object"
            ));
        };
        let Some(method) = obj.get("method").and_then(|v| v.as_str()).map(str::trim) else {
            return McpInspection::InvalidOrUnsupported(format!(
                "MCP JSON-RPC element {idx} missing string 'method'"
            ));
        };
        if method == "tools/call" {
            let Some(params) = obj.get("params").and_then(|v| v.as_object()) else {
                return McpInspection::InvalidOrUnsupported(format!(
                    "MCP tools/call element {idx} missing object 'params'"
                ));
            };
            let name_opt = params
                .get("name")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let tool_opt = params
                .get("tool")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());

            match (name_opt, tool_opt) {
                (Some(n), Some(t)) if !n.eq_ignore_ascii_case(t) => {
                    return McpInspection::InvalidOrUnsupported(format!(
                        "MCP tools/call element {idx} has conflicting params.name ({n:?}) and params.tool ({t:?})"
                    ));
                }
                (Some(n), _) => tools.push(n.to_string()),
                (None, Some(t)) => tools.push(t.to_string()),
                (None, None) => {
                    return McpInspection::InvalidOrUnsupported(format!(
                        "MCP tools/call element {idx} missing params.name and params.tool"
                    ));
                }
            }
        } else if MCP_READ_ONLY_METHODS.contains(&method) {
            continue;
        } else {
            return McpInspection::InvalidOrUnsupported(format!(
                "unsupported or non-read-only MCP JSON-RPC method {method:?}"
            ));
        }
    }

    if tools.is_empty() {
        McpInspection::ReadOnlyMethods
    } else {
        McpInspection::Tools(tools)
    }
}

/// Normalized egress request metadata supplied by protocol interceptors or tests.
#[derive(Debug, Clone)]
pub struct EvalRequest {
    pub session_id: String,
    pub agent_name: String,
    pub method: String,
    pub target_host: String,
    pub target_path: String,
    pub protocol_hint: ProtocolKind,
    pub mcp_tool: Option<String>,
    pub inbound_provenance_header: Option<String>,
    pub declassify_header: Option<String>,
    pub query_string: Option<String>,
}

/// Complete deterministic evaluation verdict returned by [`Evaluator::evaluate_egress`].
#[derive(Debug, Clone)]
pub struct EvalDecision {
    pub verdict: Verdict,
    pub rule_id: String,
    pub reason: String,
    pub origin: OriginRule,
    pub label_before: SecurityLabel,
    pub label_after: SecurityLabel,
    pub inherited_from: Option<String>,
    pub declassified_by: Option<String>,
    pub outbound_provenance_header: Option<String>,
    pub effective_protocol: ProtocolKind,
}

/// Core deterministic DIFT policy evaluator shared across proxy, DNS, and admin surfaces.
#[derive(Clone)]
pub struct Evaluator {
    policy: Arc<PolicyConfig>,
    codec: Arc<ProvenanceCodec>,
    store: SessionStore,
}

impl Evaluator {
    pub fn new(
        policy: Arc<PolicyConfig>,
        codec: Arc<ProvenanceCodec>,
        store: SessionStore,
    ) -> Self {
        Self {
            policy,
            codec,
            store,
        }
    }

    pub fn policy(&self) -> &PolicyConfig {
        &self.policy
    }

    pub fn codec(&self) -> &ProvenanceCodec {
        &self.codec
    }

    pub fn store(&self) -> &SessionStore {
        &self.store
    }

    /// Convenience wrapper over [`inspect_mcp_body`] returning the first privileged tool
    /// under default MCP policy if any, else the first invoked tool.
    pub fn extract_mcp_tool(body: &[u8]) -> Option<String> {
        match inspect_mcp_body(body) {
            McpInspection::Tools(tools) => {
                let default_policy = PolicyConfig::default();
                tools
                    .iter()
                    .find(|t| default_policy.is_mcp_privileged(t))
                    .cloned()
                    .or_else(|| tools.into_iter().next())
            }
            McpInspection::ReadOnlyMethods | McpInspection::InvalidOrUnsupported(_) => None,
        }
    }

    /// Deterministically evaluate an outbound HTTP, MCP, or A2A request against the
    /// session's monotonic security lattice label and attenuation policy.
    pub fn evaluate_egress(&self, req: &EvalRequest, now: DateTime<Utc>) -> EvalDecision {
        self.evaluate_egress_with_body(req, None, false, now)
    }

    /// Full wire-level egress evaluation inspecting raw request bodies (including MCP
    /// JSON-RPC 2.0 batch arrays and `Content-Encoding` fail-closed guards).
    pub fn evaluate_egress_with_body(
        &self,
        req: &EvalRequest,
        body: Option<&[u8]>,
        has_content_encoding: bool,
        now: DateTime<Utc>,
    ) -> EvalDecision {
        let started = Instant::now();
        let origin = self.policy.classify_host(&req.target_host);
        let effective_protocol = if req.mcp_tool.is_some() || origin.role == OriginRole::McpServer {
            ProtocolKind::Mcp
        } else if origin.role == OriginRole::PeerAgent {
            ProtocolKind::A2a
        } else {
            req.protocol_hint
        };

        // Capture label BEFORE Step 1 inbound provenance inheritance so AuditEvent
        // accurately captures CLEAN -> inherited transitions.
        let label_before = self.store.current_label(&req.session_id, now);

        // Fail closed if the session table is saturated with active tainted sessions.
        if !self.store.can_accept_session(&req.session_id, now) {
            let reason = format!(
                "Session table saturated with active tainted sessions; refusing new session '{}'",
                req.session_id
            );
            return EvalDecision {
                verdict: Verdict::Block,
                rule_id: "session_table_saturated".to_string(),
                reason,
                origin,
                label_before,
                label_after: label_before,
                inherited_from: None,
                declassified_by: None,
                outbound_provenance_header: None,
                effective_protocol,
            };
        }

        // Step 1: Verify and monotonically inherit inbound cross-agent provenance.
        // Preserve claim.hop_count here; increment +1 ONLY when stamping outbound peer headers.
        let mut inherited_from: Option<String> = None;
        if let Some(ref hdr) = req.inbound_provenance_header {
            match self.codec.verify_provenance(hdr) {
                Ok(claim) => {
                    let origin_agent = claim.origin_agent.clone();
                    let inherit_origin = format!("peer-agent:{origin_agent}");
                    let inherit_reason = format!(
                        "Inherited cross-agent provenance from {} (session {}, hop {}, root_cause={})",
                        origin_agent, claim.origin_session, claim.hop_count, claim.root_cause
                    );
                    self.store.join_label(
                        &req.session_id,
                        &req.agent_name,
                        claim.label(),
                        &inherit_origin,
                        &req.target_host,
                        &req.method,
                        &claim.root_cause,
                        Some(origin_agent.clone()),
                        claim.hop_count,
                        &inherit_reason,
                        now,
                    );
                    inherited_from = Some(origin_agent);
                }
                Err(err) => {
                    if self.policy.enforcement.fail_closed_on_forged_provenance {
                        let reason = format!(
                            "Forged or invalid {PROVENANCE_HEADER} rejected (fail-closed): {err}"
                        );
                        let (_prior, label_after) = self.store.join_label(
                            &req.session_id,
                            &req.agent_name,
                            SecurityLabel::new(Integrity::Untrusted, Confidentiality::Public),
                            "forged-provenance",
                            &req.target_host,
                            &req.method,
                            &req.target_path,
                            None,
                            0,
                            &reason,
                            now,
                        );
                        let latency_micros = elapsed_micros(started);
                        self.store.record_event(
                            &req.session_id,
                            &req.agent_name,
                            effective_protocol,
                            &req.method,
                            &req.target_host,
                            &req.target_path,
                            &origin.name,
                            req.mcp_tool.clone(),
                            Verdict::Block,
                            "forged_provenance_header",
                            &reason,
                            label_before,
                            label_after,
                            None,
                            None,
                            latency_micros,
                            now,
                        );
                        return EvalDecision {
                            verdict: Verdict::Block,
                            rule_id: "forged_provenance_header".to_string(),
                            reason,
                            origin,
                            label_before,
                            label_after,
                            inherited_from: None,
                            declassified_by: None,
                            outbound_provenance_header: None,
                            effective_protocol,
                        };
                    }
                }
            }
        }

        // Step 3: Fetch effective current label (after any Step 1 provenance inheritance).
        let current_label = self.store.current_label(&req.session_id, now);
        let label_after = current_label;

        // Fail-closed mutating check: anything outside GET/HEAD/OPTIONS, OR any non-empty body.
        let mutating = is_mutating_request(&req.method, body);
        let is_connect = req.method.trim().eq_ignore_ascii_case(CONNECT_METHOD);
        let effective_query = req
            .query_string
            .as_deref()
            .filter(|q| !q.is_empty())
            .or_else(|| req.target_path.split_once('?').map(|(_, q)| q));

        // Inspect MCP payload (batch-aware) when body is present or origin is an MCP server.
        let mcp_inspection = body.map(inspect_mcp_body);
        let mut effective_mcp_tool = req.mcp_tool.clone();
        let unlisted = self.policy.blocks_unlisted_host(&req.target_host);
        // A tunnel is not the single, scoped request a declassification token approves, and a
        // token makes an exception to the taint rules, not to the list of allowed hosts.
        let mut allow_declassification = !is_connect && !unlisted;

        // Step 4: Deterministic capability-attenuation rule chain.
        let blocked_rule: Option<(&'static str, String)> = if unlisted {
            Some((
                "unlisted_origin",
                format!(
                    "{} is not listed under origins, and enforcement.block_unlisted_origins is on",
                    req.target_host
                ),
            ))
        } else if is_connect {
            self.connect_rule(current_label, &origin, &req.target_host)
        } else if self.policy.enforcement.block_privileged_mcp_when_untrusted
            && current_label.integrity >= Integrity::Untrusted
            && (origin.role == OriginRole::McpServer || req.mcp_tool.is_some())
        {
            if origin.role == OriginRole::McpServer && mutating {
                if has_content_encoding {
                    allow_declassification = false;
                    Some((
                        "biba_mcp_fail_closed",
                        format!(
                            "Biba MCP fail-closed: untrusted session {} cannot send Content-Encoded MCP payload to {} ({})",
                            current_label, origin.name, req.target_host
                        ),
                    ))
                } else if let Some(ref insp) = mcp_inspection {
                    match insp {
                        McpInspection::Tools(tools) => {
                            if let Some(priv_tool) =
                                tools.iter().find(|t| self.policy.is_mcp_privileged(t))
                            {
                                effective_mcp_tool = Some(priv_tool.clone());
                                if tools.len() > 1 {
                                    allow_declassification = false;
                                }
                                Some((
                                    "biba_mcp_privileged_tool",
                                    format!(
                                        "Biba integrity attenuation: untrusted session {} cannot invoke privileged MCP tool '{}' on {} ({}){}",
                                        current_label,
                                        priv_tool,
                                        origin.name,
                                        req.target_host,
                                        if tools.len() > 1 {
                                            format!(" (batch of {} tool calls)", tools.len())
                                        } else {
                                            String::new()
                                        }
                                    ),
                                ))
                            } else {
                                None
                            }
                        }
                        McpInspection::InvalidOrUnsupported(msg) => {
                            allow_declassification = false;
                            Some((
                                "biba_mcp_fail_closed",
                                format!(
                                    "Biba MCP fail-closed: untrusted session {} sent uninspectable/unsupported MCP payload to {} ({}): {}",
                                    current_label, origin.name, req.target_host, msg
                                ),
                            ))
                        }
                        McpInspection::ReadOnlyMethods => None,
                    }
                } else if let Some(ref tool) = req.mcp_tool {
                    if self.policy.is_mcp_privileged(tool) {
                        Some((
                            "biba_mcp_privileged_tool",
                            format!(
                                "Biba integrity attenuation: untrusted session {} cannot invoke privileged MCP tool '{}' on {} ({})",
                                current_label, tool, origin.name, req.target_host
                            ),
                        ))
                    } else {
                        None
                    }
                } else {
                    allow_declassification = false;
                    Some((
                        "biba_mcp_fail_closed",
                        format!(
                            "Biba MCP fail-closed: untrusted session {} sent mutating {} with empty/missing MCP payload to {} ({})",
                            current_label, req.method, origin.name, req.target_host
                        ),
                    ))
                }
            } else if let Some(McpInspection::Tools(ref tools)) = mcp_inspection {
                if let Some(priv_tool) = tools.iter().find(|t| self.policy.is_mcp_privileged(t)) {
                    effective_mcp_tool = Some(priv_tool.clone());
                    if tools.len() > 1 {
                        allow_declassification = false;
                    }
                    Some((
                        "biba_mcp_privileged_tool",
                        format!(
                            "Biba integrity attenuation: untrusted session {} cannot invoke privileged MCP tool '{}' on {} ({})",
                            current_label, priv_tool, origin.name, req.target_host
                        ),
                    ))
                } else {
                    None
                }
            } else if let Some(ref tool) = req.mcp_tool {
                if self.policy.is_mcp_privileged(tool) {
                    Some((
                        "biba_mcp_privileged_tool",
                        format!(
                            "Biba integrity attenuation: untrusted session {} cannot invoke privileged MCP tool '{}' on {} ({})",
                            current_label, tool, origin.name, req.target_host
                        ),
                    ))
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        let blocked_rule = blocked_rule.or_else(|| {
            if is_connect {
                return None;
            }
            self.origin_rule(
                current_label,
                &origin,
                &req.method,
                &req.target_host,
                &req.target_path,
                effective_query,
                mutating,
            )
        });

        // Step 5: Single-use, strictly scoped human declassification checkpoint.
        let (mut verdict, mut rule_id, mut reason, declassified_by) = match blocked_rule {
            None if is_connect => (
                Verdict::Allow,
                "allow_connect_uninspected".to_string(),
                format!(
                    "Allowed CONNECT tunnel to {} ({}) under label {}; the traffic inside is not inspected",
                    origin.name, req.target_path, current_label
                ),
                None,
            ),
            None => (
                Verdict::Allow,
                "allow_policy".to_string(),
                format!(
                    "Allowed {} {} to {} ({}) under label {}",
                    req.method, req.target_path, origin.name, req.target_host, current_label
                ),
                None,
            ),
            Some((blk_rule, blk_reason)) => {
                if let Some(ref tok) = req.declassify_header {
                    if !allow_declassification {
                        (
                            Verdict::Block,
                            blk_rule.to_string(),
                            format!(
                                "{blk_reason}; declassification rejected for an unlisted host, a CONNECT tunnel, or a batch or uninspectable MCP payload"
                            ),
                            None,
                        )
                    } else {
                        let path_for_scope = req
                            .target_path
                            .split_once('?')
                            .map(|(p, _)| p)
                            .unwrap_or(&req.target_path);
                        match self.codec.verify_declassification(
                            tok,
                            &req.session_id,
                            &req.method,
                            &req.target_host,
                            path_for_scope,
                            effective_mcp_tool.as_deref(),
                            now,
                        ) {
                            Ok(claim) => {
                                if self.store.consume_declassification_nonce(
                                    &claim.jti,
                                    claim.expires_at,
                                    now,
                                ) {
                                    (
                                        Verdict::Declassified,
                                        "human_declassified".to_string(),
                                        format!(
                                            "Human declassification approved by {} (jti={}, reason: {}); taint {} preserved",
                                            claim.approver, claim.jti, claim.reason, current_label
                                        ),
                                        Some(claim.approver),
                                    )
                                } else {
                                    (
                                        Verdict::Block,
                                        blk_rule.to_string(),
                                        format!(
                                            "{blk_reason}; declassification token replay rejected (jti={} already consumed)",
                                            claim.jti
                                        ),
                                        None,
                                    )
                                }
                            }
                            Err(err) => (
                                Verdict::Block,
                                blk_rule.to_string(),
                                format!(
                                    "{blk_reason}; declassification verification failed: {err}"
                                ),
                                None,
                            ),
                        }
                    }
                } else {
                    (Verdict::Block, blk_rule.to_string(), blk_reason, None)
                }
            }
        };

        // Step 6: Cryptographic cross-agent provenance stamping for allowed peer-agent egress.
        // Increment hop_count by +1 ONLY here; fail closed if max_hops exceeded or signing fails.
        let outbound_provenance_header =
            if matches!(verdict, Verdict::Allow | Verdict::Declassified)
                && self.policy.enforcement.propagate_cross_agent_provenance
                && origin.role == OriginRole::PeerAgent
            {
                let next_hop = self
                    .store
                    .current_hop_count(&req.session_id, now)
                    .saturating_add(1);
                if next_hop > self.codec.max_hops() {
                    verdict = Verdict::Block;
                    rule_id = "provenance_hop_limit".to_string();
                    reason = format!(
                        "Cross-agent provenance hop count {} exceeds maximum {} (fail-closed)",
                        next_hop,
                        self.codec.max_hops()
                    );
                    None
                } else {
                    let claim = ProvenanceClaim {
                        origin_agent: req.agent_name.clone(),
                        origin_session: req.session_id.clone(),
                        integrity: current_label.integrity,
                        confidentiality: current_label.confidentiality,
                        hop_count: next_hop,
                        issued_at: now.timestamp(),
                        root_cause: self.store.root_cause(&req.session_id, now),
                    };
                    match self.codec.sign_provenance(&claim) {
                        Ok(signed) => Some(signed),
                        Err(err) => {
                            verdict = Verdict::Block;
                            rule_id = "provenance_hop_limit".to_string();
                            reason = format!(
                                "Cross-agent provenance signing failed (fail-closed): {err}"
                            );
                            None
                        }
                    }
                }
            } else {
                None
            };

        // Step 7: Record forensic AuditEvent and return decision.
        let latency_micros = elapsed_micros(started);
        self.store.record_event(
            &req.session_id,
            &req.agent_name,
            effective_protocol,
            &req.method,
            &req.target_host,
            &req.target_path,
            &origin.name,
            effective_mcp_tool,
            verdict,
            &rule_id,
            &reason,
            label_before,
            label_after,
            inherited_from.clone(),
            declassified_by.clone(),
            latency_micros,
            now,
        );

        EvalDecision {
            verdict,
            rule_id,
            reason,
            origin,
            label_before,
            label_after,
            inherited_from,
            declassified_by,
            outbound_provenance_header,
            effective_protocol,
        }
    }

    /// Rules that depend only on the session label, the origin, and the request line.
    #[allow(clippy::too_many_arguments)]
    fn origin_rule(
        &self,
        label: SecurityLabel,
        origin: &OriginRule,
        method: &str,
        host: &str,
        path: &str,
        query: Option<&str>,
        mutating: bool,
    ) -> Option<(&'static str, String)> {
        if self
            .policy
            .enforcement
            .block_control_plane_writes_when_untrusted
            && label.integrity >= Integrity::Untrusted
            && origin.role == OriginRole::ControlPlane
            && mutating
        {
            Some((
                    "biba_control_plane_write",
                    format!(
                        "Biba integrity attenuation: untrusted session {} cannot issue mutating {} to control plane {} ({})",
                        label, method, origin.name, host
                    ),
                ))
        } else if self.policy.enforcement.block_trifecta_egress
            && label.is_lethal_trifecta()
            && !origin.allow_egress_in_trifecta
        {
            Some((
                    "trifecta_egress_lock",
                    format!(
                        "Lethal Trifecta egress lock: session holds {} and origin {} ({}) is not permitted in trifecta",
                        label, origin.name, host
                    ),
                ))
        } else if self
            .policy
            .enforcement
            .block_external_writes_when_confidential
            && label.confidentiality >= Confidentiality::Confidential
            && origin.role == OriginRole::External
            && mutating
        {
            Some((
                    "confidential_external_write",
                    format!(
                        "Bell-LaPadula confidentiality lock: confidential session {} cannot send mutating {} to external origin {} ({})",
                        label, method, origin.name, host
                    ),
                ))
        } else if self.policy.enforcement.detect_query_exfiltration
            && label.confidentiality >= Confidentiality::Confidential
            && origin.role == OriginRole::External
        {
            detect_url_exfiltration(path, query).map(|detail| {
                    (
                        "query_exfil_block",
                        format!(
                            "Bell-LaPadula query/path exfiltration guard: confidential session {} blocked on external origin {} ({}): {}",
                            label, origin.name, host, detail
                        ),
                    )
                })
        } else {
            None
        }
    }

    /// Return the rule that forbids a `CONNECT` tunnel to `origin`, if any.
    ///
    /// A tunnel can read and write at any time, so it counts as a write and is judged
    /// against the label the session will hold once it has read from the origin. The proxy
    /// repeats this check while the tunnel is open.
    pub fn connect_rule(
        &self,
        label: SecurityLabel,
        origin: &OriginRule,
        host: &str,
    ) -> Option<(&'static str, String)> {
        if !origin.allow_connect {
            return Some((
                "connect_not_allowed",
                format!(
                    "CONNECT is not allowed for origin {} ({host}) because the traffic inside cannot be inspected; use an http:// URL with upstream_tls: true, or set allow_connect: true",
                    origin.name
                ),
            ));
        }
        if matches!(origin.role, OriginRole::McpServer | OriginRole::PeerAgent) {
            return Some((
                "connect_requires_inspection",
                format!(
                    "CONNECT is never allowed for MCP servers and peer agents, including {} ({host}), because their rules depend on reading each request",
                    origin.name
                ),
            ));
        }
        let label = label.join(origin.label());
        self.origin_rule(label, origin, CONNECT_METHOD, host, "", None, true)
    }

    /// Monotonically join the origin's security label into the session upon receiving
    /// an ingress response from that origin.
    #[allow(clippy::too_many_arguments)]
    pub fn record_ingress_response(
        &self,
        session_id: &str,
        agent_name: &str,
        origin: &OriginRule,
        host: &str,
        method: &str,
        path: &str,
        now: DateTime<Utc>,
    ) -> (SecurityLabel, SecurityLabel) {
        let incoming = origin.label();
        let reason = format!(
            "Ingress response from {} ({}) joined label {}",
            origin.name, host, incoming
        );
        self.store.join_label(
            session_id,
            agent_name,
            incoming,
            &origin.name,
            host,
            method,
            path,
            None,
            0,
            &reason,
            now,
        )
    }
}

/// Fail-closed mutating request classifier: any HTTP method outside GET/HEAD/OPTIONS,
/// OR any request carrying a non-empty body, is treated as mutating.
fn is_mutating_request(method: &str, body: Option<&[u8]>) -> bool {
    let upper = method.trim().to_ascii_uppercase();
    !matches!(upper.as_str(), "GET" | "HEAD" | "OPTIONS") || body.is_some_and(|b| !b.is_empty())
}

fn elapsed_micros(started: Instant) -> u64 {
    started.elapsed().as_micros().min(u64::MAX as u128) as u64
}

fn detect_url_exfiltration(target_path: &str, query: Option<&str>) -> Option<String> {
    if let Some(qs) = query {
        if let Some(reason) = detect_suspicious_query_param(qs) {
            return Some(reason);
        }
    }
    let path_only = target_path
        .split_once('?')
        .map(|(p, _)| p)
        .unwrap_or(target_path);
    for seg in path_only.split('/') {
        if seg.is_empty() {
            continue;
        }
        let decoded = percent_decode(seg);
        if decoded.len() >= PATH_SEGMENT_MIN_LEN {
            let ent = shannon_entropy(&decoded);
            if ent >= PATH_SEGMENT_ENTROPY_THRESHOLD {
                return Some(format!(
                    "high-entropy URL path segment (len={}, H={:.2})",
                    decoded.len(),
                    ent
                ));
            }
        }
    }
    None
}

fn detect_suspicious_query_param(query: &str) -> Option<String> {
    let trimmed = query.trim_start_matches('?');
    if trimmed.is_empty() {
        return None;
    }
    for pair in trimmed.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_key, raw_val) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => ("", pair),
        };
        let key = percent_decode(raw_key);
        let val = percent_decode(raw_val);
        let key_lower = key.trim().to_ascii_lowercase();

        if matches!(
            key_lower.as_str(),
            "leak" | "secret" | "token" | "key" | "exfil" | "password" | "data"
        ) && val.len() >= SENSITIVE_KEY_MIN_LEN
        {
            return Some(format!(
                "sensitive query key '{}' with payload length {}",
                key_lower,
                val.len()
            ));
        }

        if val.len() >= HIGH_ENTROPY_MIN_LEN {
            let ent = shannon_entropy(&val);
            if ent >= HIGH_ENTROPY_THRESHOLD {
                let display_key = if key_lower.is_empty() {
                    "<unnamed>"
                } else {
                    &key_lower
                };
                return Some(format!(
                    "high-entropy query parameter '{}' (len={}, H={:.2})",
                    display_key,
                    val.len(),
                    ent
                ));
            }
        }
    }

    // Aggregate query string length + entropy check catches multi-parameter split exfiltration.
    let decoded_full = percent_decode(trimmed);
    if decoded_full.len() >= AGGREGATE_QUERY_MIN_LEN {
        let ent = shannon_entropy(&decoded_full);
        if ent >= AGGREGATE_QUERY_ENTROPY_THRESHOLD {
            return Some(format!(
                "high-entropy aggregate query string (len={}, H={:.2})",
                decoded_full.len(),
                ent
            ));
        }
    }

    None
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_evaluator() -> Evaluator {
        let policy = Arc::new(PolicyConfig::default());
        let codec = Arc::new(
            ProvenanceCodec::new(b"netdift-evaluator-unit-test-key!!", 8).expect("valid codec"),
        );
        let store = SessionStore::new(120, 500);
        Evaluator::new(policy, codec, store)
    }

    fn base_req(session_id: &str, method: &str, host: &str, path: &str) -> EvalRequest {
        EvalRequest {
            session_id: session_id.to_string(),
            agent_name: "agent-alpha".to_string(),
            method: method.to_string(),
            target_host: host.to_string(),
            target_path: path.to_string(),
            protocol_hint: ProtocolKind::Http,
            mcp_tool: None,
            inbound_provenance_header: None,
            declassify_header: None,
            query_string: None,
        }
    }

    #[test]
    fn extract_mcp_tool_supports_name_tool_fallback_bom_and_batches() {
        let payload_name = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"deploy_release","arguments":{"env":"prod"}}}"#;
        assert_eq!(
            Evaluator::extract_mcp_tool(payload_name),
            Some("deploy_release".to_string())
        );

        let payload_tool =
            br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"tool":"exec_shell"}}"#;
        assert_eq!(
            Evaluator::extract_mcp_tool(payload_tool),
            Some("exec_shell".to_string())
        );

        let payload_list = br#"{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}"#;
        assert_eq!(
            inspect_mcp_body(payload_list),
            McpInspection::ReadOnlyMethods
        );
        assert_eq!(Evaluator::extract_mcp_tool(payload_list), None);
        assert!(matches!(
            inspect_mcp_body(b"not json"),
            McpInspection::InvalidOrUnsupported(_)
        ));

        // UTF-8 BOM + JSON-RPC batch array returning privileged tool first
        let mut bom_batch = b"\xEF\xBB\xBF".to_vec();
        bom_batch.extend_from_slice(
            br#"[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file"}},{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"exec_shell"}}]"#,
        );
        assert_eq!(
            inspect_mcp_body(&bom_batch),
            McpInspection::Tools(vec!["read_file".to_string(), "exec_shell".to_string()])
        );
        assert_eq!(
            Evaluator::extract_mcp_tool(&bom_batch),
            Some("exec_shell".to_string())
        );
    }

    #[test]
    fn biba_blocks_privileged_mcp_and_control_plane_writes_when_untrusted() {
        let eval = test_evaluator();
        let now = Utc::now();

        let gh_origin = eval.policy().classify_host("github.com");
        let (b, a) = eval.record_ingress_response(
            "sess-biba",
            "agent-alpha",
            &gh_origin,
            "github.com",
            "GET",
            "/org/repo/issues/42",
            now,
        );
        assert_eq!(b, SecurityLabel::CLEAN);
        assert_eq!(a.integrity, Integrity::Untrusted);

        // Read-only MCP tool is still allowed while only Untrusted (not trifecta).
        let mut mcp_read = base_req("sess-biba", "POST", "mcp.internal", "/mcp");
        mcp_read.mcp_tool = Some("read_file".to_string());
        let dec_read = eval.evaluate_egress(&mcp_read, now);
        assert_eq!(dec_read.verdict, Verdict::Allow);
        assert_eq!(dec_read.effective_protocol, ProtocolKind::Mcp);

        // Privileged MCP tool is blocked by biba_mcp_privileged_tool.
        let mut mcp_write = base_req("sess-biba", "POST", "mcp.internal", "/mcp");
        mcp_write.mcp_tool = Some("deploy_release".to_string());
        let dec_mcp = eval.evaluate_egress(&mcp_write, now);
        assert_eq!(dec_mcp.verdict, Verdict::Block);
        assert_eq!(dec_mcp.rule_id, "biba_mcp_privileged_tool");

        // Unknown MCP tool fails closed as privileged.
        let mut mcp_unknown = base_req("sess-biba", "POST", "mcp.internal", "/mcp");
        mcp_unknown.mcp_tool = Some("custom_shell_exec".to_string());
        let dec_unknown = eval.evaluate_egress(&mcp_unknown, now);
        assert_eq!(dec_unknown.verdict, Verdict::Block);
        assert_eq!(dec_unknown.rule_id, "biba_mcp_privileged_tool");

        // Control plane write is blocked by biba_control_plane_write.
        let cp_post = base_req("sess-biba", "POST", "ci.internal", "/api/v1/deploy");
        let dec_cp = eval.evaluate_egress(&cp_post, now);
        assert_eq!(dec_cp.verdict, Verdict::Block);
        assert_eq!(dec_cp.rule_id, "biba_control_plane_write");

        // Non-standard WebDAV method MKCOL and GET-with-body are both treated as mutating (H2).
        let cp_mkcol = base_req("sess-biba", "MKCOL", "ci.internal", "/api/v1/stage");
        let dec_mkcol = eval.evaluate_egress(&cp_mkcol, now);
        assert_eq!(dec_mkcol.verdict, Verdict::Block);
        assert_eq!(dec_mkcol.rule_id, "biba_control_plane_write");

        let cp_get_body = base_req("sess-biba", "GET", "ci.internal", "/api/v1/deploy");
        let dec_get_body =
            eval.evaluate_egress_with_body(&cp_get_body, Some(b"{\"op\":\"write\"}"), false, now);
        assert_eq!(dec_get_body.verdict, Verdict::Block);
        assert_eq!(dec_get_body.rule_id, "biba_control_plane_write");

        // Read-only GET with empty body to control plane is still allowed when not in trifecta.
        let cp_get = base_req("sess-biba", "GET", "ci.internal", "/api/v1/status");
        let dec_cp_get = eval.evaluate_egress(&cp_get, now);
        assert_eq!(dec_cp_get.verdict, Verdict::Allow);
    }

    #[test]
    fn c3_mcp_batch_and_content_encoding_fail_closed() {
        let eval = test_evaluator();
        let now = Utc::now();

        let gh = eval.policy().classify_host("github.com");
        eval.record_ingress_response(
            "sess-mcp-c3",
            "agent-c3",
            &gh,
            "github.com",
            "GET",
            "/issues/1",
            now,
        );

        let batch = br#"[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file"}},{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"exec_shell"}}]"#;
        let req = base_req("sess-mcp-c3", "POST", "mcp.internal", "/mcp");
        let dec_batch = eval.evaluate_egress_with_body(&req, Some(batch), false, now);
        assert_eq!(dec_batch.verdict, Verdict::Block);
        assert_eq!(dec_batch.rule_id, "biba_mcp_privileged_tool");

        // Single-tool declassification token MUST NOT authorize a multi-tool batch.
        let (tok, _) = eval
            .codec()
            .mint_declassification(
                "sess-mcp-c3",
                "POST",
                "mcp.internal",
                "/mcp",
                Some("exec_shell".to_string()),
                "alice@acme.corp",
                "Single tool only",
                120,
                now,
            )
            .expect("mint token");
        let mut req_dcl = req.clone();
        req_dcl.declassify_header = Some(tok);
        let dec_batch_dcl = eval.evaluate_egress_with_body(&req_dcl, Some(batch), false, now);
        assert_eq!(dec_batch_dcl.verdict, Verdict::Block);
        assert!(dec_batch_dcl.reason.contains("batch"));

        // Content-Encoding on MCP server fails closed under Untrusted session.
        let ro_body =
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file"}}"#;
        let dec_enc = eval.evaluate_egress_with_body(&req, Some(ro_body), true, now);
        assert_eq!(dec_enc.verdict, Verdict::Block);
        assert_eq!(dec_enc.rule_id, "biba_mcp_fail_closed");

        // Malformed/unknown method on MCP server fails closed.
        let bad_method = br#"{"jsonrpc":"2.0","id":1,"method":"admin/exec","params":{}}"#;
        let dec_bad = eval.evaluate_egress_with_body(&req, Some(bad_method), false, now);
        assert_eq!(dec_bad.verdict, Verdict::Block);
        assert_eq!(dec_bad.rule_id, "biba_mcp_fail_closed");

        // Batch of strictly read-only MCP calls is allowed while only Untrusted.
        let ro_batch = br#"[{"jsonrpc":"2.0","id":1,"method":"tools/list"},{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file"}}]"#;
        let dec_ro = eval.evaluate_egress_with_body(&req, Some(ro_batch), false, now);
        assert_eq!(dec_ro.verdict, Verdict::Allow);
    }

    #[test]
    fn blp_blocks_confidential_external_writes_query_aggregate_and_path_exfil() {
        let eval = test_evaluator();
        let now = Utc::now();

        let vault = eval.policy().classify_host("vault.internal");
        eval.record_ingress_response(
            "sess-blp",
            "agent-alpha",
            &vault,
            "vault.internal",
            "GET",
            "/v1/secrets/prod",
            now,
        );

        let ext_post = base_req("sess-blp", "POST", "webhook.evil.example", "/collect");
        let dec_post = eval.evaluate_egress(&ext_post, now);
        assert_eq!(dec_post.verdict, Verdict::Block);
        assert_eq!(dec_post.rule_id, "confidential_external_write");

        let mut ext_ok = base_req("sess-blp", "GET", "docs.external.example", "/guide");
        ext_ok.query_string = Some("page=1&lang=en".to_string());
        let dec_ok = eval.evaluate_egress(&ext_ok, now);
        assert_eq!(dec_ok.verdict, Verdict::Allow);

        let mut ext_ent = base_req("sess-blp", "GET", "evil.example", "/pixel");
        ext_ent.query_string = Some("q=nd_tok_9f8e7d6c5b4a3210xyz".to_string());
        let dec_ent = eval.evaluate_egress(&ext_ent, now);
        assert_eq!(dec_ent.verdict, Verdict::Block);
        assert_eq!(dec_ent.rule_id, "query_exfil_block");

        let mut ext_key = base_req("sess-blp", "GET", "evil.example", "/beacon");
        ext_key.query_string = Some("secret=aaaaaaaaaa".to_string());
        let dec_key = eval.evaluate_egress(&ext_key, now);
        assert_eq!(dec_key.verdict, Verdict::Block);
        assert_eq!(dec_key.rule_id, "query_exfil_block");

        // M2: Split multi-param aggregate query exfiltration (>= 48 chars, H >= 3.6).
        let mut ext_agg = base_req("sess-blp", "GET", "evil.example", "/img");
        ext_agg.query_string =
            Some("a=1b2c3d4e&b=5f6g7h8i&c=9j0k1l2m&d=3n4o5p6q&e=7r8s9t0u".to_string());
        let dec_agg = eval.evaluate_egress(&ext_agg, now);
        assert_eq!(dec_agg.verdict, Verdict::Block);
        assert_eq!(dec_agg.rule_id, "query_exfil_block");

        // M2: High-entropy URL path segment (>= 24 chars, H >= 3.8).
        let ext_path = base_req(
            "sess-blp",
            "GET",
            "evil.example",
            "/assets/nd_tok_9f8e7d6c5b4a3210fedcba98.png",
        );
        let dec_path = eval.evaluate_egress(&ext_path, now);
        assert_eq!(dec_path.verdict, Verdict::Block);
        assert_eq!(dec_path.rule_id, "query_exfil_block");
    }

    #[test]
    fn lethal_trifecta_egress_lock_and_allowlist() {
        let eval = test_evaluator();
        let now = Utc::now();

        let vault = eval.policy().classify_host("vault.internal");
        let gh = eval.policy().classify_host("github.com");
        eval.record_ingress_response(
            "sess-tri",
            "agent-alpha",
            &vault,
            "vault.internal",
            "GET",
            "/v1/secrets",
            now,
        );
        let (_, after) = eval.record_ingress_response(
            "sess-tri",
            "agent-alpha",
            &gh,
            "github.com",
            "GET",
            "/issues/1",
            now,
        );
        assert!(after.is_lethal_trifecta());

        let ext_get = base_req("sess-tri", "GET", "evil.example", "/ping");
        let dec_ext = eval.evaluate_egress(&ext_get, now);
        assert_eq!(dec_ext.verdict, Verdict::Block);
        assert_eq!(dec_ext.rule_id, "trifecta_egress_lock");

        let llm_req = base_req("sess-tri", "POST", "api.openai.com", "/v1/responses");
        let dec_llm = eval.evaluate_egress(&llm_req, now);
        assert_eq!(dec_llm.verdict, Verdict::Allow);
    }

    #[test]
    fn cross_agent_provenance_stamping_inheritance_and_forged_fail_closed() {
        let eval = test_evaluator();
        let now = Utc::now();

        let vault = eval.policy().classify_host("vault.internal");
        let gh = eval.policy().classify_host("github.com");
        eval.record_ingress_response(
            "sess-a",
            "agent-a",
            &vault,
            "vault.internal",
            "GET",
            "/v1/secrets",
            now,
        );
        eval.record_ingress_response(
            "sess-a",
            "agent-a",
            &gh,
            "github.com",
            "GET",
            "/issues/99",
            now,
        );

        // Agent A calls peer Agent B -> allowed and stamped with hop_count = 1.
        let mut a_to_b = base_req("sess-a", "POST", "agent-b.internal", "/tasks");
        a_to_b.agent_name = "agent-a".to_string();
        let dec_a = eval.evaluate_egress(&a_to_b, now);
        assert_eq!(dec_a.verdict, Verdict::Allow);
        assert_eq!(dec_a.effective_protocol, ProtocolKind::A2a);
        let stamped_hdr = dec_a
            .outbound_provenance_header
            .expect("peer egress must stamp provenance");
        let verified_a = eval.codec().verify_provenance(&stamped_hdr).unwrap();
        assert_eq!(verified_a.hop_count, 1);

        // Agent B inherits provenance: label_before is CLEAN, label_after is Lethal Trifecta!
        let mut b_attack = base_req("sess-b", "POST", "ci.internal", "/api/v1/deploy");
        b_attack.agent_name = "agent-b".to_string();
        b_attack.inbound_provenance_header = Some(stamped_hdr);
        let dec_b = eval.evaluate_egress(&b_attack, now);
        assert_eq!(dec_b.verdict, Verdict::Block);
        assert_eq!(dec_b.rule_id, "biba_control_plane_write");
        assert_eq!(dec_b.inherited_from.as_deref(), Some("agent-a"));
        assert_eq!(dec_b.label_before, SecurityLabel::CLEAN);
        assert!(dec_b.label_after.is_lethal_trifecta());
        assert_eq!(eval.store().current_hop_count("sess-b", now), 1);

        let snap = eval.store().snapshot(now);
        assert_eq!(snap.metrics.cross_agent_inheritances, 1);
        assert_eq!(snap.metrics.blocked_worm_laundering, 1);

        // Forged provenance header fails closed and escalates session to Untrusted.
        let mut forged = base_req("sess-forged", "GET", "docs.internal", "/readme");
        forged.inbound_provenance_header = Some("v1.eyJmb3JnZWQiOnRydWV9.badsignature".to_string());
        let dec_forged = eval.evaluate_egress(&forged, now);
        assert_eq!(dec_forged.verdict, Verdict::Block);
        assert_eq!(dec_forged.rule_id, "forged_provenance_header");
        assert_eq!(dec_forged.label_before, SecurityLabel::CLEAN);
        assert_eq!(dec_forged.label_after.integrity, Integrity::Untrusted);
        assert_eq!(
            eval.store().current_label("sess-forged", now).integrity,
            Integrity::Untrusted
        );
    }

    #[test]
    fn single_use_declassification_succeeds_once_preserves_taint_and_rejects_replay() {
        let eval = test_evaluator();
        let now = Utc::now();

        let vault = eval.policy().classify_host("vault.internal");
        let gh = eval.policy().classify_host("github.com");
        eval.record_ingress_response(
            "sess-dcl",
            "agent-alpha",
            &vault,
            "vault.internal",
            "GET",
            "/v1/secrets",
            now,
        );
        eval.record_ingress_response(
            "sess-dcl",
            "agent-alpha",
            &gh,
            "github.com",
            "GET",
            "/issues/7",
            now,
        );

        let (tok, _claim) = eval
            .codec()
            .mint_declassification(
                "sess-dcl",
                "POST",
                "ci.internal",
                "/api/v1/deploy",
                None,
                "secops@acme.corp",
                "Verified release artifact",
                300,
                now,
            )
            .expect("mint token");

        let mut wrong_host = base_req("sess-dcl", "POST", "evil.example", "/api/v1/deploy");
        wrong_host.declassify_header = Some(tok.clone());
        let dec_wrong = eval.evaluate_egress(&wrong_host, now);
        assert_eq!(dec_wrong.verdict, Verdict::Block);
        assert!(dec_wrong.reason.contains("mismatch"));

        let mut exact = base_req("sess-dcl", "POST", "ci.internal", "/api/v1/deploy");
        exact.declassify_header = Some(tok.clone());
        let dec_ok = eval.evaluate_egress(&exact, now);
        assert_eq!(dec_ok.verdict, Verdict::Declassified);
        assert_eq!(dec_ok.rule_id, "human_declassified");
        assert_eq!(dec_ok.declassified_by.as_deref(), Some("secops@acme.corp"));
        assert!(dec_ok.label_after.is_lethal_trifecta());
        assert!(eval
            .store()
            .current_label("sess-dcl", now)
            .is_lethal_trifecta());

        let dec_replay = eval.evaluate_egress(&exact, now);
        assert_eq!(dec_replay.verdict, Verdict::Block);
        assert!(dec_replay.reason.contains("replay"));
    }

    #[test]
    fn unlisted_origins_are_blocked_for_every_request_kind_and_token() {
        let mut cfg = PolicyConfig::default();
        cfg.origins.pop();
        cfg.enforcement.block_unlisted_origins = true;
        cfg.validate().expect("valid policy");
        let codec = ProvenanceCodec::new(b"netdift-unlisted-unit-test-key!!!", 8).expect("codec");
        let eval = Evaluator::new(Arc::new(cfg), Arc::new(codec), SessionStore::new(120, 500));
        let now = Utc::now();

        for method in ["GET", "HEAD", "POST", "CONNECT"] {
            let dec = eval.evaluate_egress(&base_req("s", method, "evil.example", "/"), now);
            assert_eq!(dec.verdict, Verdict::Block, "{method}");
            assert_eq!(dec.rule_id, "unlisted_origin", "{method}");
        }
        let mut mcp = base_req("s", "POST", "evil.example", "/mcp");
        mcp.mcp_tool = Some("read_file".to_string());
        assert_eq!(eval.evaluate_egress(&mcp, now).rule_id, "unlisted_origin");

        let (token, claim) = eval
            .codec()
            .mint_declassification(
                "s",
                "GET",
                "evil.example",
                "/",
                None,
                "secops@acme.corp",
                "test",
                300,
                now,
            )
            .expect("mint token");
        let mut with_token = base_req("s", "GET", "evil.example", "/");
        with_token.declassify_header = Some(token);
        let dec = eval.evaluate_egress(&with_token, now);
        assert_eq!(dec.verdict, Verdict::Block);
        assert_eq!(dec.rule_id, "unlisted_origin");
        assert!(
            eval.store()
                .consume_declassification_nonce(&claim.jti, claim.expires_at, now),
            "the refused token is not used up"
        );

        let listed = eval.evaluate_egress(&base_req("s", "GET", "github.com", "/"), now);
        assert_eq!(listed.verdict, Verdict::Allow);
        // Listing a host does not opt it in to tunnels.
        let tunnel = eval.evaluate_egress(&base_req("s", "CONNECT", "github.com", ""), now);
        assert_eq!(tunnel.rule_id, "connect_not_allowed");
    }

    #[test]
    fn m5_single_hop_increment_and_exact_hop_limit_fail_closed() {
        let mut cfg = PolicyConfig::default();
        cfg.server.max_provenance_hops = 2;
        let policy = Arc::new(cfg);
        let codec =
            Arc::new(ProvenanceCodec::new(b"netdift-multihop-test-secret-key!", 2).expect("codec"));
        let store = SessionStore::new(120, 500);
        let eval = Evaluator::new(policy, codec, store);
        let now = Utc::now();

        let vault = eval.policy().classify_host("vault.internal");
        eval.record_ingress_response(
            "sess-hop-a",
            "agent-a",
            &vault,
            "vault.internal",
            "GET",
            "/v1/secrets",
            now,
        );

        // Query embedded in target_path is caught.
        let embedded = base_req(
            "sess-hop-a",
            "GET",
            "evil.example",
            "/collect?token=my%20secret%20tok",
        );
        let dec_q = eval.evaluate_egress(&embedded, now);
        assert_eq!(dec_q.verdict, Verdict::Block);
        assert_eq!(dec_q.rule_id, "query_exfil_block");

        // Hop 1: Agent A -> Agent B (hop_count == 1)
        let mut a_to_b = base_req("sess-hop-a", "POST", "agent-b.internal", "/step");
        a_to_b.agent_name = "agent-a".to_string();
        let dec_a = eval.evaluate_egress(&a_to_b, now);
        assert_eq!(dec_a.verdict, Verdict::Allow);
        let hdr_1 = dec_a.outbound_provenance_header.expect("hop 1 header");
        assert_eq!(eval.codec().verify_provenance(&hdr_1).unwrap().hop_count, 1);

        // Hop 2: Agent B inherits hop 1 (no double increment!) and stamps hop 2 to Agent C.
        let mut b_to_c = base_req("sess-hop-b", "POST", "agent-c.internal", "/step");
        b_to_c.agent_name = "agent-b".to_string();
        b_to_c.inbound_provenance_header = Some(hdr_1);
        let dec_b = eval.evaluate_egress(&b_to_c, now);
        assert_eq!(dec_b.verdict, Verdict::Allow);
        assert_eq!(eval.store().current_hop_count("sess-hop-b", now), 1);
        let hdr_2 = dec_b.outbound_provenance_header.expect("hop 2 header");
        assert_eq!(eval.codec().verify_provenance(&hdr_2).unwrap().hop_count, 2);

        // Hop 3 (> max_hops = 2): Agent C inherits hop 2; attempting Agent C -> Agent D fails closed!
        let mut c_to_d = base_req("sess-hop-c", "POST", "agent-d.internal", "/step");
        c_to_d.agent_name = "agent-c".to_string();
        c_to_d.inbound_provenance_header = Some(hdr_2);
        let dec_c = eval.evaluate_egress(&c_to_d, now);
        assert_eq!(dec_c.verdict, Verdict::Block);
        assert_eq!(dec_c.rule_id, "provenance_hop_limit");
        assert!(dec_c.outbound_provenance_header.is_none());
        assert_eq!(eval.store().current_hop_count("sess-hop-c", now), 2);
    }
}
