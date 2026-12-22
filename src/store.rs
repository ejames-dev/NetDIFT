//! Thread-safe, memory-bounded session lattice store, single-use declassification
//! nonce replay guard, forensic audit log, and live metrics aggregator.
//!
//! Enforcement state (labels, hop counts, client floors, nonces) lives in a
//! [`StateBackend`]; this module keeps the node-local forensic view on top of it.

use crate::backend::{LabelRecord, MemoryBackend, RecordKind, StateBackend, MAX_ACTIVE_SESSIONS};
use crate::lattice::{ProvenanceEdge, SecurityLabel};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

pub const MAX_SESSION_ID_LEN: usize = 128;
/// Audit rule for the end of a `CONNECT` tunnel. It reports byte counts for a request that was
/// already counted when the tunnel opened, so it does not change request metrics.
pub const CONNECT_CLOSED_RULE: &str = "connect_closed";
const MAX_CLIENT_KEY_LEN: usize = 128;
const MAX_EDGES_PER_SESSION: usize = 128;
const MAX_STORED_STR_LEN: usize = 256;
const MAX_SESSION_TTL_MINUTES: u64 = 43_200; // 30 days

/// Enforcement verdict returned for each intercepted HTTP, MCP, A2A, or DNS event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Allow,
    Block,
    Declassified,
}

/// Wire protocol inspected by NetDIFT.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolKind {
    Http,
    Mcp,
    A2a,
    Dns,
}

/// Active AI agent session tracked in NetDIFT's lattice store.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSession {
    pub session_id: String,
    pub agent_name: String,
    pub label: SecurityLabel,
    pub posture: String,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub total_requests: u64,
    pub allowed_requests: u64,
    pub blocked_requests: u64,
    pub declassified_requests: u64,
    pub inherited_taint_count: u64,
    pub max_hop_seen: u8,
    pub provenance_chain: Vec<ProvenanceEdge>,
    /// Client key (see [`client_key_for`]) whose taint floor this session is bound to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
}

impl AgentSession {
    fn new(session_id: String, agent_name: &str, now: DateTime<Utc>) -> Self {
        Self {
            session_id,
            agent_name: truncate_str(agent_name, 128),
            label: SecurityLabel::CLEAN,
            posture: SecurityLabel::CLEAN.posture_badge().to_string(),
            first_seen: now,
            last_seen: now,
            total_requests: 0,
            allowed_requests: 0,
            blocked_requests: 0,
            declassified_requests: 0,
            inherited_taint_count: 0,
            max_hop_seen: 0,
            provenance_chain: Vec::new(),
            client: None,
        }
    }

    fn apply(&mut self, record: LabelRecord) {
        self.label = record.label;
        self.max_hop_seen = record.max_hop;
        self.posture = record.label.posture_badge().to_string();
    }
}

/// Structured audit event for every evaluated egress/DNS/A2A decision.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub event_id: String,
    pub timestamp: DateTime<Utc>,
    pub session_id: String,
    pub agent_name: String,
    pub protocol: ProtocolKind,
    pub method: String,
    pub target_host: String,
    pub target_path: String,
    pub origin_name: String,
    pub mcp_tool: Option<String>,
    pub verdict: Verdict,
    pub rule_id: String,
    pub reason: String,
    pub label_before: SecurityLabel,
    pub label_after: SecurityLabel,
    pub inherited_from: Option<String>,
    pub declassified_by: Option<String>,
    pub latency_micros: u64,
}

/// Aggregate operational metrics across all sessions.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MetricsSummary {
    pub total_evaluated: u64,
    pub total_allowed: u64,
    pub total_blocked: u64,
    pub total_declassified: u64,
    pub blocked_http_exfil: u64,
    pub blocked_control_plane_pivot: u64,
    pub blocked_mcp_write: u64,
    pub blocked_dns_exfil: u64,
    pub blocked_worm_laundering: u64,
    pub cross_agent_inheritances: u64,
    pub active_sessions: usize,
    pub trifecta_sessions: usize,
    pub mean_latency_micros: f64,
}

/// Immutable state snapshot served to the live console, HTML report, and ECS exporter.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub generated_at: DateTime<Utc>,
    pub metrics: MetricsSummary,
    pub sessions: Vec<AgentSession>,
    pub recent_events: Vec<AuditEvent>,
}

type EventHook = Arc<dyn Fn(&AuditEvent) + Send + Sync>;

struct Inner {
    session_ttl: Duration,
    max_events: usize,
    sessions: HashMap<String, AgentSession>,
    events: VecDeque<AuditEvent>,
    event_seq: u64,
    total_latency_micros: u64,
    metrics: MetricsSummary,
    hooks: Vec<EventHook>,
}

impl Inner {
    /// Return the live forensic record for `sid`, creating it if absent or expired.
    fn session_mut(
        &mut self,
        sid: &str,
        agent_name: &str,
        now: DateTime<Utc>,
    ) -> &mut AgentSession {
        let ttl = self.session_ttl;
        if self
            .sessions
            .get(sid)
            .is_some_and(|s| now.signed_duration_since(s.last_seen) > ttl)
        {
            self.sessions.remove(sid);
        }
        if !self.sessions.contains_key(sid) {
            evict_clean_or_expired_sessions(&mut self.sessions, ttl, now);
        }
        let sess = self
            .sessions
            .entry(sid.to_string())
            .or_insert_with(|| AgentSession::new(sid.to_string(), agent_name, now));
        sess.last_seen = now;
        sess
    }

    fn live_session(&self, sid: &str, now: DateTime<Utc>) -> Option<&AgentSession> {
        self.sessions
            .get(sid)
            .filter(|s| now.signed_duration_since(s.last_seen) <= self.session_ttl)
    }
}

/// Map a client socket address to the key its taint floor is tracked under.
///
/// Every loopback address collapses to one key because any local process can bind
/// arbitrary `127.0.0.0/8` sources, and IPv6 clients are keyed by their `/64` prefix
/// because hosts can mint fresh interface identifiers at will. Either would otherwise
/// let a tainted agent rotate source addresses to obtain a clean floor.
pub fn client_key_for(ip: IpAddr) -> String {
    let ip = match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    };
    if ip.is_loopback() {
        return "loopback".to_string();
    }
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
    }
}

/// Canonicalize a session identifier consistently across every read and write.
pub fn normalize_session_id(session_id: &str) -> String {
    truncate_str(session_id.trim(), MAX_SESSION_ID_LEN)
}

fn normalize_client_key(client_key: &str) -> String {
    truncate_str(client_key.trim(), MAX_CLIENT_KEY_LEN)
}

/// Convert a configured session TTL in minutes into the clamped duration NetDIFT uses
/// (0 means the 2-hour default; values above 30 days are capped).
pub fn session_ttl(session_ttl_minutes: u64) -> Duration {
    let clamped_mins = if session_ttl_minutes == 0 {
        120
    } else {
        session_ttl_minutes.min(MAX_SESSION_TTL_MINUTES)
    };
    Duration::try_minutes(clamped_mins as i64).unwrap_or(Duration::hours(2))
}

/// Thread-safe, memory-bounded store shared across HTTP, MCP, DNS, and Admin threads.
#[derive(Clone)]
pub struct SessionStore {
    inner: Arc<RwLock<Inner>>,
    backend: Arc<dyn StateBackend>,
}

impl SessionStore {
    /// Create a store backed by the default in-memory [`MemoryBackend`].
    pub fn new(session_ttl_minutes: u64, max_events: usize) -> Self {
        let backend = Arc::new(MemoryBackend::new(session_ttl(session_ttl_minutes)));
        Self::with_backend(backend, session_ttl_minutes, max_events)
    }

    /// Create a store whose enforcement state lives in `backend`. Several stores (for
    /// example, one per gateway node) can share one backend; each keeps its own
    /// forensic records, events, and metrics.
    pub fn with_backend(
        backend: Arc<dyn StateBackend>,
        session_ttl_minutes: u64,
        max_events: usize,
    ) -> Self {
        Self {
            inner: Arc::new(RwLock::new(Inner {
                session_ttl: session_ttl(session_ttl_minutes),
                max_events: max_events.clamp(50, 20_000),
                sessions: HashMap::new(),
                events: VecDeque::new(),
                event_seq: 0,
                total_latency_micros: 0,
                metrics: MetricsSummary::default(),
                hooks: Vec::new(),
            })),
            backend,
        }
    }

    /// The backend holding this store's enforcement state.
    pub fn backend(&self) -> &Arc<dyn StateBackend> {
        &self.backend
    }

    /// Register a callback invoked for every recorded `AuditEvent` (e.g., ECS JSONL writer).
    pub fn on_event<F>(&self, f: F)
    where
        F: Fn(&AuditEvent) + Send + Sync + 'static,
    {
        let mut g = self.inner.write().expect("store rwlock poisoned");
        g.hooks.push(Arc::new(f));
    }

    /// Return `true` if `session_id` already exists (non-expired) or capacity
    /// permits tracking a new session without evicting active tainted sessions.
    pub fn can_accept_session(&self, session_id: &str, now: DateTime<Utc>) -> bool {
        self.backend
            .can_admit(RecordKind::Session, &normalize_session_id(session_id), now)
    }

    /// Return the current session's `SecurityLabel` (or `SecurityLabel::CLEAN` if new/expired).
    pub fn current_label(&self, session_id: &str, now: DateTime<Utc>) -> SecurityLabel {
        self.backend
            .get(RecordKind::Session, &normalize_session_id(session_id), now)
            .map(|r| r.label)
            .unwrap_or(SecurityLabel::CLEAN)
    }

    /// Return the lattice join across ALL non-expired active sessions (fail-closed
    /// high-water mark for protocols like UDP DNS that lack per-request session headers).
    pub fn high_water_label(&self, now: DateTime<Utc>) -> SecurityLabel {
        self.backend.high_water(RecordKind::Session, now)
    }

    /// Bind `session_id` to `client_key`'s monotonic taint floor.
    ///
    /// The session label is joined with the client floor (recording a provenance edge if
    /// it escalates), and the floor is joined with the session label. Later escalations of
    /// the session also raise the floor, so a client cannot shed taint by switching to a
    /// fresh session ID. Returns `false` (fail closed) when the client table is saturated
    /// with active tainted clients and `client_key` is new.
    pub fn bind_client(
        &self,
        session_id: &str,
        agent_name: &str,
        client_key: &str,
        now: DateTime<Utc>,
    ) -> bool {
        let key = normalize_client_key(client_key);
        let sid = normalize_session_id(session_id);
        let b = &self.backend;

        if !b.can_admit(RecordKind::Client, &key, now) {
            return false;
        }
        if !b.can_admit(RecordKind::Session, &sid, now) {
            // The evaluator rejects this request with `session_table_saturated`, but
            // the client floor itself must still be tracked.
            b.join(RecordKind::Client, &key, SecurityLabel::CLEAN, 0, now);
            return true;
        }
        let floor = b
            .get(RecordKind::Client, &key, now)
            .map(|r| r.label)
            .unwrap_or(SecurityLabel::CLEAN);
        let (prior, after) = b.join(RecordKind::Session, &sid, floor, 0, now);
        b.join(RecordKind::Client, &key, after.label, 0, now);

        let mut g = self.inner.write().expect("store rwlock poisoned");
        let sess = g.session_mut(&sid, agent_name, now);
        sess.client = Some(key.clone());
        sess.apply(after);
        if after.label != prior.label && sess.provenance_chain.len() < MAX_EDGES_PER_SESSION {
            sess.provenance_chain.push(ProvenanceEdge {
                timestamp: now,
                origin_name: "client-taint-floor".to_string(),
                host: key.clone(),
                method: "BIND".to_string(),
                target: String::new(),
                prior_label: prior.label,
                new_label: after.label,
                inherited_from_agent: None,
                hop_count: 0,
                reason: truncate_str(
                    &format!("Inherited taint floor of client {key}"),
                    MAX_STORED_STR_LEN,
                ),
            });
        }
        true
    }

    /// Return the taint floor of a known, non-expired client.
    pub fn client_label(&self, client_key: &str, now: DateTime<Utc>) -> Option<SecurityLabel> {
        self.backend
            .get(RecordKind::Client, &normalize_client_key(client_key), now)
            .map(|r| r.label)
    }

    /// Return the current highest hop count observed for a session.
    pub fn current_hop_count(&self, session_id: &str, now: DateTime<Utc>) -> u8 {
        self.backend
            .get(RecordKind::Session, &normalize_session_id(session_id), now)
            .map(|r| r.max_hop)
            .unwrap_or(0)
    }

    /// Return a summary of the most recent escalation root cause for provenance headers.
    pub fn root_cause(&self, session_id: &str, now: DateTime<Utc>) -> String {
        let sid = normalize_session_id(session_id);
        let g = self.inner.read().expect("store rwlock poisoned");
        g.live_session(&sid, now)
            .and_then(|s| s.provenance_chain.last())
            .map(|edge| format!("{}:{}", edge.origin_name, truncate_str(&edge.target, 80)))
            .unwrap_or_else(|| "clean-origin".to_string())
    }

    /// Ensure a session exists and monotonically join `incoming_label`, recording a
    /// `ProvenanceEdge` whenever the label escalates or taint is inherited from a peer agent.
    #[allow(clippy::too_many_arguments)]
    pub fn join_label(
        &self,
        session_id: &str,
        agent_name: &str,
        incoming_label: SecurityLabel,
        origin_name: &str,
        host: &str,
        method: &str,
        target: &str,
        inherited_from: Option<String>,
        hop_count: u8,
        reason: &str,
        now: DateTime<Utc>,
    ) -> (SecurityLabel, SecurityLabel) {
        let sid = normalize_session_id(session_id);
        let (prior, after) =
            self.backend
                .join(RecordKind::Session, &sid, incoming_label, hop_count, now);
        let escalated = after.label != prior.label;
        let is_inherited = inherited_from.is_some();

        let client = {
            let mut g = self.inner.write().expect("store rwlock poisoned");
            let sess = g.session_mut(&sid, agent_name, now);
            sess.apply(after);
            if is_inherited {
                sess.inherited_taint_count += 1;
            }
            if (escalated || is_inherited) && sess.provenance_chain.len() < MAX_EDGES_PER_SESSION {
                sess.provenance_chain.push(ProvenanceEdge {
                    timestamp: now,
                    origin_name: truncate_str(origin_name, 128),
                    host: truncate_str(host, 128),
                    method: truncate_str(method, 16),
                    target: truncate_str(target, MAX_STORED_STR_LEN),
                    prior_label: prior.label,
                    new_label: after.label,
                    inherited_from_agent: inherited_from.map(|s| truncate_str(&s, 128)),
                    hop_count,
                    reason: truncate_str(reason, MAX_STORED_STR_LEN),
                });
            }
            let client = sess.client.clone();
            if is_inherited {
                g.metrics.cross_agent_inheritances += 1;
            }
            client
        };
        self.raise_client_floor(client.as_deref(), after.label, now);
        (prior.label, after.label)
    }

    /// Atomically consume a single-use declassification `jti` nonce.
    /// Returns `true` iff the nonce had NOT been used and fits within bounded capacity;
    /// fails closed (`false`) on replay or nonce-table saturation.
    pub fn consume_declassification_nonce(
        &self,
        jti: &str,
        expires_at: i64,
        now: DateTime<Utc>,
    ) -> bool {
        self.backend.consume_nonce(jti, expires_at, now)
    }

    /// Record an evaluated request/query decision, updating metrics and firing hooks.
    #[allow(clippy::too_many_arguments)]
    pub fn record_event(
        &self,
        session_id: &str,
        agent_name: &str,
        protocol: ProtocolKind,
        method: &str,
        target_host: &str,
        target_path: &str,
        origin_name: &str,
        mcp_tool: Option<String>,
        verdict: Verdict,
        rule_id: &str,
        reason: &str,
        label_before: SecurityLabel,
        label_after: SecurityLabel,
        inherited_from: Option<String>,
        declassified_by: Option<String>,
        latency_micros: u64,
        now: DateTime<Utc>,
    ) -> AuditEvent {
        let sid = normalize_session_id(session_id);
        let (_, record) = self
            .backend
            .join(RecordKind::Session, &sid, label_after, 0, now);

        let (event, hooks, client) = {
            let mut g = self.inner.write().expect("store rwlock poisoned");
            let sess = g.session_mut(&sid, agent_name, now);
            sess.apply(record);
            let counted = rule_id != CONNECT_CLOSED_RULE;
            if counted {
                sess.total_requests += 1;
                match verdict {
                    Verdict::Allow => sess.allowed_requests += 1,
                    Verdict::Block => sess.blocked_requests += 1,
                    Verdict::Declassified => sess.declassified_requests += 1,
                }
            }
            let inherited_worm = sess.inherited_taint_count > 0;
            let client = sess.client.clone();

            g.event_seq += 1;
            if counted {
                g.total_latency_micros += latency_micros;
                g.metrics.total_evaluated += 1;
            }
            match verdict {
                Verdict::Allow => g.metrics.total_allowed += u64::from(counted),
                Verdict::Block => {
                    g.metrics.total_blocked += 1;
                    match rule_id {
                        "trifecta_egress_lock"
                        | "confidential_external_write"
                        | "query_exfil_block" => {
                            g.metrics.blocked_http_exfil += 1;
                        }
                        "biba_control_plane_write" => {
                            g.metrics.blocked_control_plane_pivot += 1;
                        }
                        "biba_mcp_privileged_tool" | "biba_mcp_fail_closed" => {
                            g.metrics.blocked_mcp_write += 1;
                        }
                        "dns_entropy_exfil" | "dns_trifecta_egress" => {
                            g.metrics.blocked_dns_exfil += 1;
                        }
                        _ => {}
                    }
                    if inherited_worm {
                        g.metrics.blocked_worm_laundering += 1;
                    }
                }
                Verdict::Declassified => g.metrics.total_declassified += 1,
            }

            let ev = AuditEvent {
                event_id: format!("nd-{:05}", g.event_seq),
                timestamp: now,
                session_id: sid,
                agent_name: truncate_str(agent_name, 128),
                protocol,
                method: truncate_str(method, 16),
                target_host: truncate_str(target_host, 128),
                target_path: truncate_str(target_path, MAX_STORED_STR_LEN),
                origin_name: truncate_str(origin_name, 128),
                mcp_tool: mcp_tool.map(|s| truncate_str(&s, 128)),
                verdict,
                rule_id: rule_id.to_string(),
                reason: truncate_str(reason, MAX_STORED_STR_LEN),
                label_before,
                label_after,
                inherited_from: inherited_from.map(|s| truncate_str(&s, 128)),
                declassified_by: declassified_by.map(|s| truncate_str(&s, 128)),
                latency_micros,
            };

            if g.events.len() >= g.max_events {
                g.events.pop_front();
            }
            g.events.push_back(ev.clone());
            (ev, g.hooks.clone(), client)
        };
        self.raise_client_floor(client.as_deref(), record.label, now);

        for hook in hooks {
            hook(&event);
        }
        event
    }

    /// Produce a point-in-time snapshot of all non-expired sessions and recent events.
    pub fn snapshot(&self, now: DateTime<Utc>) -> Snapshot {
        self.snapshot_bounded(now, MAX_ACTIVE_SESSIONS, MAX_EDGES_PER_SESSION, 20_000)
    }

    /// Produce a strictly memory-bounded snapshot filtering expired sessions and
    /// capping cloned sessions, provenance edges, and recent events under the lock.
    /// Session labels are refreshed from the backend, so they include escalations
    /// applied by other stores sharing it.
    pub fn snapshot_bounded(
        &self,
        now: DateTime<Utc>,
        max_sessions: usize,
        max_edges_per_session: usize,
        max_events: usize,
    ) -> Snapshot {
        let g = self.inner.read().expect("store rwlock poisoned");
        let mut active_refs: Vec<&AgentSession> = g
            .sessions
            .values()
            .filter(|s| now.signed_duration_since(s.last_seen) <= g.session_ttl)
            .collect();
        active_refs.sort_by_key(|a| std::cmp::Reverse(a.last_seen));

        let mut metrics = g.metrics.clone();
        metrics.active_sessions = active_refs.len();
        if metrics.total_evaluated > 0 {
            metrics.mean_latency_micros =
                (g.total_latency_micros as f64) / (metrics.total_evaluated as f64);
        }

        let sessions: Vec<AgentSession> = active_refs
            .into_iter()
            .take(max_sessions)
            .map(|s| {
                let mut cloned = s.clone();
                if let Some(record) = self.backend.get(RecordKind::Session, &s.session_id, now) {
                    cloned.apply(record);
                }
                if cloned.provenance_chain.len() > max_edges_per_session {
                    let start = cloned.provenance_chain.len() - max_edges_per_session;
                    cloned.provenance_chain.drain(0..start);
                }
                cloned
            })
            .collect();
        metrics.trifecta_sessions = sessions
            .iter()
            .filter(|s| s.label.is_lethal_trifecta())
            .count();

        let ev_len = g.events.len();
        let skip = ev_len.saturating_sub(max_events);
        let recent_events: Vec<AuditEvent> = g.events.iter().skip(skip).cloned().collect();

        Snapshot {
            generated_at: now,
            metrics,
            sessions,
            recent_events,
        }
    }

    fn raise_client_floor(&self, client: Option<&str>, label: SecurityLabel, now: DateTime<Utc>) {
        if let Some(key) = client {
            self.backend.join(RecordKind::Client, key, label, 0, now);
        }
    }
}

/// Evict expired forensic records first, then oldest CLEAN ones only, so the
/// forensic history of active tainted sessions is kept.
fn evict_clean_or_expired_sessions(
    sessions: &mut HashMap<String, AgentSession>,
    ttl: Duration,
    now: DateTime<Utc>,
) {
    if sessions.len() < MAX_ACTIVE_SESSIONS {
        return;
    }
    sessions.retain(|_, s| now.signed_duration_since(s.last_seen) <= ttl);
    if sessions.len() < MAX_ACTIVE_SESSIONS {
        return;
    }
    let mut clean_oldest: Vec<(String, DateTime<Utc>)> = sessions
        .iter()
        .filter(|(_, v)| v.label == SecurityLabel::CLEAN)
        .map(|(k, v)| (k.clone(), v.last_seen))
        .collect();
    clean_oldest.sort_by_key(|(_, ts)| *ts);
    let drop_count = (clean_oldest.len() / 10).max(1);
    for (k, _) in clean_oldest.into_iter().take(drop_count) {
        sessions.remove(&k);
    }
}

/// UTF-8 safe rune truncation.
pub fn truncate_str(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut chars = s.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() && max_chars > 1 {
        let mut trimmed: String = collected.chars().take(max_chars - 1).collect();
        trimmed.push('…');
        trimmed
    } else {
        collected
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::lattice::{Confidentiality, Integrity};

    #[test]
    fn store_tracks_monotonic_lattice_long_session_ids_and_nonces() {
        let store = SessionStore::new(120, 500);
        let now = Utc::now();

        // >128 char session ID must normalize identically across join_label and current_label!
        let long_sid = "s".repeat(200);
        let (b1, a1) = store.join_label(
            &long_sid,
            "agent-a",
            SecurityLabel::new(Integrity::Trusted, Confidentiality::Confidential),
            "internal-vault",
            "vault.internal",
            "GET",
            "/v1/secrets/db",
            None,
            0,
            "Read confidential DB secret",
            now,
        );
        assert_eq!(b1, SecurityLabel::CLEAN);
        assert_eq!(a1.confidentiality, Confidentiality::Confidential);
        assert_eq!(
            store.current_label(&long_sid, now).confidentiality,
            Confidentiality::Confidential
        );
        assert_eq!(
            store.high_water_label(now).confidentiality,
            Confidentiality::Confidential
        );

        // Nonce replay protection
        assert!(store.consume_declassification_nonce("nonce-1", now.timestamp() + 60, now));
        assert!(!store.consume_declassification_nonce("nonce-1", now.timestamp() + 60, now));

        let snap = store.snapshot_bounded(now, 10, 5, 50);
        assert_eq!(snap.sessions.len(), 1);
        assert_eq!(snap.sessions[0].provenance_chain.len(), 1);
    }

    #[test]
    fn client_key_collapses_loopback_mapped_v4_and_v6_interface_ids() {
        let k = |s: &str| client_key_for(s.parse().unwrap());
        assert_eq!(k("127.0.0.1"), "loopback");
        assert_eq!(k("127.9.8.7"), "loopback");
        assert_eq!(k("::1"), "loopback");
        assert_eq!(k("::ffff:127.0.0.2"), "loopback");
        assert_eq!(k("::ffff:10.0.0.5"), "10.0.0.5");
        assert_eq!(k("10.0.0.5"), "10.0.0.5");
        assert_eq!(k("2001:db8:1:2::1"), "2001:db8:1:2::/64");
        assert_eq!(k("2001:db8:1:2:aaaa:bbbb:cccc:dddd"), "2001:db8:1:2::/64");
        assert_ne!(k("2001:db8:1:3::1"), k("2001:db8:1:2::1"));
    }

    #[test]
    fn client_floor_prevents_shedding_taint_by_rotating_session_ids() {
        let store = SessionStore::new(120, 500);
        let now = Utc::now();
        let trifecta = SecurityLabel::new(Integrity::Untrusted, Confidentiality::Confidential);

        // A clean session bound before the client became tainted.
        assert!(store.bind_client("sess-old", "agent", "loopback", now));
        assert!(store.bind_client("sess-a", "agent", "loopback", now));
        store.join_label(
            "sess-a",
            "agent",
            trifecta,
            "public-github",
            "github.com",
            "GET",
            "/issues/1",
            None,
            0,
            "poisoned issue",
            now,
        );
        assert_eq!(store.client_label("loopback", now), Some(trifecta));

        // A brand-new session from the same client inherits the floor.
        assert_eq!(store.current_label("sess-fresh", now), SecurityLabel::CLEAN);
        assert!(store.bind_client("sess-fresh", "agent", "loopback", now));
        assert_eq!(store.current_label("sess-fresh", now), trifecta);
        let snap = store.snapshot(now);
        let fresh = snap
            .sessions
            .iter()
            .find(|s| s.session_id == "sess-fresh")
            .unwrap();
        assert_eq!(fresh.client.as_deref(), Some("loopback"));
        assert_eq!(fresh.provenance_chain[0].origin_name, "client-taint-floor");

        // A pre-existing clean session picks up the floor on its next request.
        assert!(store.bind_client("sess-old", "agent", "loopback", now));
        assert_eq!(store.current_label("sess-old", now), trifecta);

        // Other clients are unaffected; unknown clients have no floor.
        assert!(store.bind_client("sess-other", "agent", "10.0.0.6", now));
        assert_eq!(store.current_label("sess-other", now), SecurityLabel::CLEAN);
        assert_eq!(store.client_label("10.0.0.7", now), None);

        // Taint recorded via record_event also raises the floor.
        let semi = SecurityLabel::new(Integrity::SemiTrusted, Confidentiality::Public);
        store.record_event(
            "sess-other",
            "agent",
            ProtocolKind::Http,
            "GET",
            "x",
            "/",
            "o",
            None,
            Verdict::Allow,
            "allow",
            "r",
            SecurityLabel::CLEAN,
            semi,
            None,
            None,
            1,
            now,
        );
        assert_eq!(store.client_label("10.0.0.6", now), Some(semi));
    }

    #[test]
    fn stores_sharing_a_backend_share_enforcement_state_but_not_forensics() {
        let backend: Arc<dyn StateBackend> = Arc::new(MemoryBackend::new(session_ttl(120)));
        let node_a = SessionStore::with_backend(Arc::clone(&backend), 120, 100);
        let node_b = SessionStore::with_backend(Arc::clone(&backend), 120, 100);
        let now = Utc::now();
        let trifecta = SecurityLabel::new(Integrity::Untrusted, Confidentiality::Confidential);

        // Taint and hop count recorded on node A are enforced on node B.
        node_a.join_label(
            "sess",
            "agent",
            trifecta,
            "github",
            "github.com",
            "GET",
            "/",
            None,
            3,
            "poisoned",
            now,
        );
        assert_eq!(node_b.current_label("sess", now), trifecta);
        assert_eq!(node_b.current_hop_count("sess", now), 3);
        assert!(node_b.high_water_label(now).is_lethal_trifecta());

        // A client floor raised through node A applies to a fresh session on node B.
        assert!(node_a.bind_client("sess", "agent", "10.0.0.9", now));
        assert!(node_b.bind_client("sess-rotated", "agent", "10.0.0.9", now));
        assert_eq!(node_b.current_label("sess-rotated", now), trifecta);

        // A declassification nonce consumed on node A cannot be replayed on node B.
        assert!(node_a.consume_declassification_nonce("jti", now.timestamp() + 60, now));
        assert!(!node_b.consume_declassification_nonce("jti", now.timestamp() + 60, now));

        // Forensics stay per node, but node B's snapshot reflects the shared label.
        let snap_a = node_a.snapshot(now);
        assert!(snap_a
            .sessions
            .iter()
            .all(|s| s.session_id != "sess-rotated"));
        let snap_b = node_b.snapshot(now);
        let rotated = snap_b
            .sessions
            .iter()
            .find(|s| s.session_id == "sess-rotated")
            .unwrap();
        assert!(rotated.label.is_lethal_trifecta());
        assert_eq!(snap_b.metrics.trifecta_sessions, 1);
    }
}
