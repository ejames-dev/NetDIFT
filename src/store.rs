//! Thread-safe, memory-bounded session lattice store, single-use declassification
//! nonce replay guard, forensic audit log, and live metrics aggregator.

use crate::lattice::{ProvenanceEdge, SecurityLabel};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, RwLock};

pub const MAX_SESSION_ID_LEN: usize = 128;
const MAX_ACTIVE_SESSIONS: usize = 4096;
const MAX_EDGES_PER_SESSION: usize = 128;
const MAX_NONCE_CACHE: usize = 8192;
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
    consumed_nonces: HashMap<String, i64>,
    event_seq: u64,
    total_latency_micros: u64,
    metrics: MetricsSummary,
    hooks: Vec<EventHook>,
}

/// Canonicalize a session identifier consistently across every read and write.
pub fn normalize_session_id(session_id: &str) -> String {
    truncate_str(session_id.trim(), MAX_SESSION_ID_LEN)
}

/// Thread-safe, memory-bounded store shared across HTTP, MCP, DNS, and Admin threads.
#[derive(Clone)]
pub struct SessionStore {
    inner: Arc<RwLock<Inner>>,
}

impl SessionStore {
    pub fn new(session_ttl_minutes: u64, max_events: usize) -> Self {
        let clamped_mins = if session_ttl_minutes == 0 {
            120
        } else {
            session_ttl_minutes.min(MAX_SESSION_TTL_MINUTES)
        };
        let ttl = Duration::try_minutes(clamped_mins as i64).unwrap_or(Duration::hours(2));
        Self {
            inner: Arc::new(RwLock::new(Inner {
                session_ttl: ttl,
                max_events: max_events.clamp(50, 20_000),
                sessions: HashMap::new(),
                events: VecDeque::new(),
                consumed_nonces: HashMap::new(),
                event_seq: 0,
                total_latency_micros: 0,
                metrics: MetricsSummary::default(),
                hooks: Vec::new(),
            })),
        }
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
        let sid = normalize_session_id(session_id);
        let g = self.inner.read().expect("store rwlock poisoned");
        if let Some(s) = g.sessions.get(&sid) {
            if now.signed_duration_since(s.last_seen) <= g.session_ttl {
                return true;
            }
        }
        if g.sessions.len() < MAX_ACTIVE_SESSIONS {
            return true;
        }
        g.sessions.values().any(|s| {
            now.signed_duration_since(s.last_seen) > g.session_ttl
                || s.label == SecurityLabel::CLEAN
        })
    }

    /// Return the current session's `SecurityLabel` (or `SecurityLabel::CLEAN` if new/expired).
    pub fn current_label(&self, session_id: &str, now: DateTime<Utc>) -> SecurityLabel {
        let sid = normalize_session_id(session_id);
        let g = self.inner.read().expect("store rwlock poisoned");
        match g.sessions.get(&sid) {
            Some(s) if now.signed_duration_since(s.last_seen) <= g.session_ttl => s.label,
            _ => SecurityLabel::CLEAN,
        }
    }

    /// Return the lattice join across ALL non-expired active sessions (fail-closed
    /// high-water mark for protocols like UDP DNS that lack per-request session headers).
    pub fn high_water_label(&self, now: DateTime<Utc>) -> SecurityLabel {
        let g = self.inner.read().expect("store rwlock poisoned");
        let mut combined = SecurityLabel::CLEAN;
        for s in g.sessions.values() {
            if now.signed_duration_since(s.last_seen) <= g.session_ttl {
                combined = combined.join(s.label);
            }
        }
        combined
    }

    /// Return the current highest hop count observed for a session.
    pub fn current_hop_count(&self, session_id: &str, now: DateTime<Utc>) -> u8 {
        let sid = normalize_session_id(session_id);
        let g = self.inner.read().expect("store rwlock poisoned");
        match g.sessions.get(&sid) {
            Some(s) if now.signed_duration_since(s.last_seen) <= g.session_ttl => s.max_hop_seen,
            _ => 0,
        }
    }

    /// Return a summary of the most recent escalation root cause for provenance headers.
    pub fn root_cause(&self, session_id: &str, now: DateTime<Utc>) -> String {
        let sid = normalize_session_id(session_id);
        let g = self.inner.read().expect("store rwlock poisoned");
        if let Some(s) = g.sessions.get(&sid) {
            if now.signed_duration_since(s.last_seen) <= g.session_ttl {
                if let Some(edge) = s.provenance_chain.last() {
                    return format!("{}:{}", edge.origin_name, truncate_str(&edge.target, 80));
                }
            }
        }
        "clean-origin".to_string()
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
        let mut g = self.inner.write().expect("store rwlock poisoned");
        let sid = normalize_session_id(session_id);
        let ttl = g.session_ttl;

        let is_expired = g
            .sessions
            .get(&sid)
            .map(|s| now.signed_duration_since(s.last_seen) > ttl)
            .unwrap_or(false);
        if is_expired {
            g.sessions.remove(&sid);
        }
        if !g.sessions.contains_key(&sid) {
            evict_clean_or_expired_sessions(&mut g.sessions, ttl, now);
        }

        let is_inherited = inherited_from.is_some();
        let sess = g
            .sessions
            .entry(sid.clone())
            .or_insert_with(|| AgentSession {
                session_id: sid.clone(),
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
            });

        sess.last_seen = now;
        if hop_count > sess.max_hop_seen {
            sess.max_hop_seen = hop_count;
        }
        let prior = sess.label;
        let escalated = sess.label.join_in_place(incoming_label);
        sess.posture = sess.label.posture_badge().to_string();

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
                prior_label: prior,
                new_label: sess.label,
                inherited_from_agent: inherited_from.map(|s| truncate_str(&s, 128)),
                hop_count,
                reason: truncate_str(reason, MAX_STORED_STR_LEN),
            });
        }
        let after = sess.label;
        if is_inherited {
            g.metrics.cross_agent_inheritances += 1;
        }
        (prior, after)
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
        let mut g = self.inner.write().expect("store rwlock poisoned");
        let now_ts = now.timestamp();
        if g.consumed_nonces.contains_key(jti) {
            return false;
        }
        if g.consumed_nonces.len() >= MAX_NONCE_CACHE {
            g.consumed_nonces.retain(|_, &mut exp| exp >= now_ts);
        }
        if g.consumed_nonces.len() >= MAX_NONCE_CACHE {
            // Fail closed rather than growing unboundedly or evicting unexpired nonces.
            return false;
        }
        g.consumed_nonces.insert(jti.to_string(), expires_at);
        true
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
        let (event, hooks) = {
            let mut g = self.inner.write().expect("store rwlock poisoned");
            let sid = normalize_session_id(session_id);
            let ttl = g.session_ttl;

            let is_expired = g
                .sessions
                .get(&sid)
                .map(|s| now.signed_duration_since(s.last_seen) > ttl)
                .unwrap_or(false);
            if is_expired {
                g.sessions.remove(&sid);
            }
            if !g.sessions.contains_key(&sid) {
                evict_clean_or_expired_sessions(&mut g.sessions, ttl, now);
            }

            let sess = g
                .sessions
                .entry(sid.clone())
                .or_insert_with(|| AgentSession {
                    session_id: sid.clone(),
                    agent_name: truncate_str(agent_name, 128),
                    label: label_after,
                    posture: label_after.posture_badge().to_string(),
                    first_seen: now,
                    last_seen: now,
                    total_requests: 0,
                    allowed_requests: 0,
                    blocked_requests: 0,
                    declassified_requests: 0,
                    inherited_taint_count: 0,
                    max_hop_seen: 0,
                    provenance_chain: Vec::new(),
                });
            sess.last_seen = now;
            sess.total_requests += 1;
            sess.label.join_in_place(label_after);
            sess.posture = sess.label.posture_badge().to_string();

            match verdict {
                Verdict::Allow => sess.allowed_requests += 1,
                Verdict::Block => sess.blocked_requests += 1,
                Verdict::Declassified => sess.declassified_requests += 1,
            }

            let inherited_worm = sess.inherited_taint_count > 0;

            g.event_seq += 1;
            g.total_latency_micros += latency_micros;
            g.metrics.total_evaluated += 1;
            match verdict {
                Verdict::Allow => g.metrics.total_allowed += 1,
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
            (ev, g.hooks.clone())
        };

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
        metrics.trifecta_sessions = active_refs
            .iter()
            .filter(|s| s.label.is_lethal_trifecta())
            .count();
        if metrics.total_evaluated > 0 {
            metrics.mean_latency_micros =
                (g.total_latency_micros as f64) / (metrics.total_evaluated as f64);
        }

        let sessions: Vec<AgentSession> = active_refs
            .into_iter()
            .take(max_sessions)
            .map(|s| {
                let mut cloned = s.clone();
                if cloned.provenance_chain.len() > max_edges_per_session {
                    let start = cloned.provenance_chain.len() - max_edges_per_session;
                    cloned.provenance_chain.drain(0..start);
                }
                cloned
            })
            .collect();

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
}

/// Evict expired sessions first, then oldest CLEAN sessions only.
/// Active tainted sessions are NEVER silently evicted to prevent taint-reset attacks.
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
}
