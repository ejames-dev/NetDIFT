//! Pluggable storage for NetDIFT's security-critical shared state.
//!
//! [`StateBackend`] holds only the state that every gateway node must agree on to
//! enforce the lattice: session labels and hop counts, client taint floors, and
//! consumed declassification nonces. Every operation is a monotonic join, a read,
//! or a set-if-absent, so a networked backend (SQLite, Redis) can implement each
//! one atomically. Forensic detail (request counters, provenance chains, audit
//! events, metrics) stays node-local in [`crate::store::SessionStore`].

use crate::lattice::SecurityLabel;
use chrono::{DateTime, Duration, Utc};
use std::collections::HashMap;
use std::sync::RwLock;

pub(crate) const MAX_ACTIVE_SESSIONS: usize = 4096;
pub(crate) const MAX_ACTIVE_CLIENTS: usize = 4096;
pub(crate) const MAX_NONCE_CACHE: usize = 8192;

/// Which table a label record lives in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecordKind {
    /// Keyed by normalized session ID.
    Session,
    /// Keyed by client key (see [`crate::store::client_key_for`]).
    Client,
}

/// Shared lattice state for one session or client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LabelRecord {
    pub label: SecurityLabel,
    pub max_hop: u8,
}

/// Storage for lattice state shared across gateway nodes.
///
/// Implementations must keep these invariants:
/// - Labels and hop counts never decrease while a record is live; [`StateBackend::join`]
///   is a per-axis maximum.
/// - A record expires once it has not been joined for the backend's TTL. Reads treat
///   expired records as absent, and the next join starts again from `CLEAN`.
/// - Records whose label is not `CLEAN` are never evicted before they expire.
/// - [`StateBackend::consume_nonce`] returns `true` at most once per `jti` until
///   `expires_at`, and fails closed (`false`) when it cannot record the nonce.
pub trait StateBackend: Send + Sync {
    /// Return the live record for `key`, if any.
    fn get(&self, kind: RecordKind, key: &str, now: DateTime<Utc>) -> Option<LabelRecord>;

    /// Atomically join `label` and `hop` into `key`'s record, creating it if absent or
    /// expired and refreshing its TTL. Returns the records before and after the join.
    fn join(
        &self,
        kind: RecordKind,
        key: &str,
        label: SecurityLabel,
        hop: u8,
        now: DateTime<Utc>,
    ) -> (LabelRecord, LabelRecord);

    /// Whether `key` is live or a new record can be admitted without evicting a live
    /// tainted record.
    fn can_admit(&self, kind: RecordKind, key: &str, now: DateTime<Utc>) -> bool;

    /// Join of every live record of `kind`.
    fn high_water(&self, kind: RecordKind, now: DateTime<Utc>) -> SecurityLabel;

    /// Record `jti` as consumed until `expires_at` (Unix seconds). Returns `true` only
    /// if it had not been consumed before.
    fn consume_nonce(&self, jti: &str, expires_at: i64, now: DateTime<Utc>) -> bool;
}

struct Entry {
    record: LabelRecord,
    last_seen: DateTime<Utc>,
}

struct Table {
    capacity: usize,
    entries: HashMap<String, Entry>,
}

impl Table {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: HashMap::new(),
        }
    }

    fn live(&self, key: &str, ttl: Duration, now: DateTime<Utc>) -> Option<&Entry> {
        self.entries
            .get(key)
            .filter(|e| now.signed_duration_since(e.last_seen) <= ttl)
    }

    /// Evict expired entries first, then the oldest tenth of `CLEAN` entries.
    fn make_room(&mut self, ttl: Duration, now: DateTime<Utc>) {
        if self.entries.len() < self.capacity {
            return;
        }
        self.entries
            .retain(|_, e| now.signed_duration_since(e.last_seen) <= ttl);
        if self.entries.len() < self.capacity {
            return;
        }
        let mut clean_oldest: Vec<(String, DateTime<Utc>)> = self
            .entries
            .iter()
            .filter(|(_, e)| e.record.label == SecurityLabel::CLEAN)
            .map(|(k, e)| (k.clone(), e.last_seen))
            .collect();
        clean_oldest.sort_by_key(|(_, ts)| *ts);
        let drop_count = (clean_oldest.len() / 10).max(1);
        for (k, _) in clean_oldest.into_iter().take(drop_count) {
            self.entries.remove(&k);
        }
    }
}

struct MemoryState {
    sessions: Table,
    clients: Table,
    nonces: HashMap<String, i64>,
}

impl MemoryState {
    fn table(&self, kind: RecordKind) -> &Table {
        match kind {
            RecordKind::Session => &self.sessions,
            RecordKind::Client => &self.clients,
        }
    }

    fn table_mut(&mut self, kind: RecordKind) -> &mut Table {
        match kind {
            RecordKind::Session => &mut self.sessions,
            RecordKind::Client => &mut self.clients,
        }
    }
}

/// Default single-process [`StateBackend`] backed by bounded in-memory tables.
pub struct MemoryBackend {
    ttl: Duration,
    state: RwLock<MemoryState>,
}

impl MemoryBackend {
    /// Create an in-memory backend whose records expire after `ttl`.
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            state: RwLock::new(MemoryState {
                sessions: Table::new(MAX_ACTIVE_SESSIONS),
                clients: Table::new(MAX_ACTIVE_CLIENTS),
                nonces: HashMap::new(),
            }),
        }
    }
}

impl StateBackend for MemoryBackend {
    fn get(&self, kind: RecordKind, key: &str, now: DateTime<Utc>) -> Option<LabelRecord> {
        let s = self.state.read().expect("backend rwlock poisoned");
        s.table(kind).live(key, self.ttl, now).map(|e| e.record)
    }

    fn join(
        &self,
        kind: RecordKind,
        key: &str,
        label: SecurityLabel,
        hop: u8,
        now: DateTime<Utc>,
    ) -> (LabelRecord, LabelRecord) {
        let mut s = self.state.write().expect("backend rwlock poisoned");
        let ttl = self.ttl;
        let table = s.table_mut(kind);
        if table
            .entries
            .get(key)
            .is_some_and(|e| now.signed_duration_since(e.last_seen) > ttl)
        {
            table.entries.remove(key);
        }
        if !table.entries.contains_key(key) {
            table.make_room(ttl, now);
        }
        let entry = table.entries.entry(key.to_string()).or_insert(Entry {
            record: LabelRecord::default(),
            last_seen: now,
        });
        let prior = entry.record;
        entry.record.label.join_in_place(label);
        entry.record.max_hop = entry.record.max_hop.max(hop);
        entry.last_seen = now;
        (prior, entry.record)
    }

    fn can_admit(&self, kind: RecordKind, key: &str, now: DateTime<Utc>) -> bool {
        let s = self.state.read().expect("backend rwlock poisoned");
        let table = s.table(kind);
        if table.live(key, self.ttl, now).is_some() || table.entries.len() < table.capacity {
            return true;
        }
        table.entries.values().any(|e| {
            now.signed_duration_since(e.last_seen) > self.ttl
                || e.record.label == SecurityLabel::CLEAN
        })
    }

    fn high_water(&self, kind: RecordKind, now: DateTime<Utc>) -> SecurityLabel {
        let s = self.state.read().expect("backend rwlock poisoned");
        s.table(kind)
            .entries
            .values()
            .filter(|e| now.signed_duration_since(e.last_seen) <= self.ttl)
            .fold(SecurityLabel::CLEAN, |acc, e| acc.join(e.record.label))
    }

    fn consume_nonce(&self, jti: &str, expires_at: i64, now: DateTime<Utc>) -> bool {
        let mut s = self.state.write().expect("backend rwlock poisoned");
        let now_ts = now.timestamp();
        if s.nonces.contains_key(jti) {
            return false;
        }
        if s.nonces.len() >= MAX_NONCE_CACHE {
            s.nonces.retain(|_, &mut exp| exp >= now_ts);
        }
        if s.nonces.len() >= MAX_NONCE_CACHE {
            // Fail closed rather than growing unboundedly or evicting unexpired nonces.
            return false;
        }
        s.nonces.insert(jti.to_string(), expires_at);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lattice::{Confidentiality, Integrity};

    #[test]
    fn memory_backend_joins_monotonically_and_expires_records() {
        let b = MemoryBackend::new(Duration::minutes(10));
        let now = Utc::now();
        let conf = SecurityLabel::new(Integrity::Trusted, Confidentiality::Confidential);
        let untrusted = SecurityLabel::new(Integrity::Untrusted, Confidentiality::Public);

        assert_eq!(b.get(RecordKind::Session, "s", now), None);
        let (prior, after) = b.join(RecordKind::Session, "s", conf, 2, now);
        assert_eq!(prior, LabelRecord::default());
        assert_eq!(after.label, conf);
        assert_eq!(after.max_hop, 2);

        // Joining a lower label or hop never lowers the record.
        let (_, after) = b.join(RecordKind::Session, "s", untrusted, 1, now);
        assert!(after.label.is_lethal_trifecta());
        assert_eq!(after.max_hop, 2);

        // Session and client tables are independent.
        assert_eq!(b.get(RecordKind::Client, "s", now), None);
        assert!(b.high_water(RecordKind::Session, now).is_lethal_trifecta());
        assert_eq!(b.high_water(RecordKind::Client, now), SecurityLabel::CLEAN);

        // Expired records read as absent and restart from CLEAN on the next join.
        let later = now + Duration::minutes(11);
        assert_eq!(b.get(RecordKind::Session, "s", later), None);
        assert_eq!(
            b.high_water(RecordKind::Session, later),
            SecurityLabel::CLEAN
        );
        let (prior, _) = b.join(RecordKind::Session, "s", SecurityLabel::CLEAN, 0, later);
        assert_eq!(prior, LabelRecord::default());
    }

    #[test]
    fn memory_backend_never_evicts_live_tainted_records_and_guards_nonces() {
        let b = MemoryBackend::new(Duration::minutes(10));
        let now = Utc::now();
        let tainted = SecurityLabel::new(Integrity::Untrusted, Confidentiality::Public);
        for i in 0..MAX_ACTIVE_CLIENTS {
            b.join(RecordKind::Client, &format!("c{i}"), tainted, 0, now);
        }
        assert!(b.can_admit(RecordKind::Client, "c0", now));
        assert!(!b.can_admit(RecordKind::Client, "new", now));
        assert!(b.can_admit(RecordKind::Session, "new", now));

        assert!(b.consume_nonce("jti-1", now.timestamp() + 60, now));
        assert!(!b.consume_nonce("jti-1", now.timestamp() + 60, now));
    }
}
