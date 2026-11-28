//! Formal 2D Epistemic Security Lattice (`L = Integrity × Confidentiality`)
//! enforcing Biba integrity (untrusted input taint) and Bell-LaPadula
//! confidentiality (data sensitivity) with strict monotonic join (`⊔`).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Biba Integrity axis representing exposure to untrusted external inputs.
/// Ordered strictly from cleanest (`Trusted`) to most tainted (`Untrusted`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum Integrity {
    #[default]
    Trusted = 0,
    SemiTrusted = 1,
    Untrusted = 2,
}

impl Integrity {
    /// Least upper bound (`⊔`) on the Integrity axis.
    #[inline]
    pub const fn join(self, other: Self) -> Self {
        if (self as u8) >= (other as u8) {
            self
        } else {
            other
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Integrity::Trusted => "trusted",
            Integrity::SemiTrusted => "semi_trusted",
            Integrity::Untrusted => "untrusted",
        }
    }
}

impl fmt::Display for Integrity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Bell-LaPadula Confidentiality axis representing exposure to sensitive data.
/// Ordered strictly from lowest (`Public`) to highest (`Confidential`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum Confidentiality {
    #[default]
    Public = 0,
    Internal = 1,
    Confidential = 2,
}

impl Confidentiality {
    /// Least upper bound (`⊔`) on the Confidentiality axis.
    #[inline]
    pub const fn join(self, other: Self) -> Self {
        if (self as u8) >= (other as u8) {
            self
        } else {
            other
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Confidentiality::Public => "public",
            Confidentiality::Internal => "internal",
            Confidentiality::Confidential => "confidential",
        }
    }
}

impl fmt::Display for Confidentiality {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Element of the 2D Epistemic Security Lattice `L = Integrity × Confidentiality`.
///
/// By construction, `join` only permits monotonic upward transitions; there is
/// intentionally no method to lower or clear taint on a session label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub struct SecurityLabel {
    pub integrity: Integrity,
    pub confidentiality: Confidentiality,
}

impl SecurityLabel {
    pub const CLEAN: Self = Self {
        integrity: Integrity::Trusted,
        confidentiality: Confidentiality::Public,
    };

    pub const fn new(integrity: Integrity, confidentiality: Confidentiality) -> Self {
        Self {
            integrity,
            confidentiality,
        }
    }

    /// Monotonic lattice join: `(I1, C1) ⊔ (I2, C2) = (max(I1, I2), max(C1, C2))`.
    #[inline]
    pub const fn join(self, other: Self) -> Self {
        Self {
            integrity: self.integrity.join(other.integrity),
            confidentiality: self.confidentiality.join(other.confidentiality),
        }
    }

    /// Join `other` into `self` in place, returning `true` iff the label escalated.
    #[inline]
    pub fn join_in_place(&mut self, other: Self) -> bool {
        let next = self.join(other);
        let changed = next != *self;
        *self = next;
        changed
    }

    /// Returns `true` when the session has touched both `Untrusted` external
    /// inputs and `Confidential` sensitive data ("Lethal Trifecta").
    #[inline]
    pub const fn is_lethal_trifecta(self) -> bool {
        matches!(
            (self.integrity, self.confidentiality),
            (Integrity::Untrusted, Confidentiality::Confidential)
        )
    }

    /// Returns a human-readable posture badge for UI/CLI rendering.
    pub const fn posture_badge(self) -> &'static str {
        if self.is_lethal_trifecta() {
            "LETHAL_TRIFECTA"
        } else if matches!(self.integrity, Integrity::Untrusted) {
            "UNTRUSTED"
        } else if matches!(self.confidentiality, Confidentiality::Confidential) {
            "CONFIDENTIAL"
        } else if matches!(self.integrity, Integrity::SemiTrusted)
            || matches!(self.confidentiality, Confidentiality::Internal)
        {
            "ELEVATED"
        } else {
            "CLEAN"
        }
    }
}

impl fmt::Display for SecurityLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "({}, {})", self.integrity, self.confidentiality)
    }
}

/// A recorded causal transition edge in a session's epistemic provenance chain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvenanceEdge {
    pub timestamp: DateTime<Utc>,
    pub origin_name: String,
    pub host: String,
    pub method: String,
    pub target: String,
    pub prior_label: SecurityLabel,
    pub new_label: SecurityLabel,
    pub inherited_from_agent: Option<String>,
    pub hop_count: u8,
    pub reason: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lattice_laws_hold_exhaustively() {
        let integrities = [
            Integrity::Trusted,
            Integrity::SemiTrusted,
            Integrity::Untrusted,
        ];
        let confs = [
            Confidentiality::Public,
            Confidentiality::Internal,
            Confidentiality::Confidential,
        ];
        let mut all = Vec::new();
        for i in integrities {
            for c in confs {
                all.push(SecurityLabel::new(i, c));
            }
        }

        for &a in &all {
            // Idempotence & bottom element
            assert_eq!(a.join(a), a);
            assert_eq!(a.join(SecurityLabel::CLEAN), a);
            for &b in &all {
                // Commutativity
                assert_eq!(a.join(b), b.join(a));
                // Monotonicity (never decreases either axis)
                let ab = a.join(b);
                assert!(ab.integrity >= a.integrity && ab.integrity >= b.integrity);
                assert!(
                    ab.confidentiality >= a.confidentiality
                        && ab.confidentiality >= b.confidentiality
                );
                for &c in &all {
                    // Associativity
                    assert_eq!(a.join(b).join(c), a.join(b.join(c)));
                }
            }
        }
    }

    #[test]
    fn lethal_trifecta_detection() {
        let mut label = SecurityLabel::CLEAN;
        assert!(!label.is_lethal_trifecta());
        assert!(label.join_in_place(SecurityLabel::new(
            Integrity::Trusted,
            Confidentiality::Confidential
        )));
        assert!(!label.is_lethal_trifecta());
        assert_eq!(label.posture_badge(), "CONFIDENTIAL");

        assert!(label.join_in_place(SecurityLabel::new(
            Integrity::Untrusted,
            Confidentiality::Public
        )));
        assert!(label.is_lethal_trifecta());
        assert_eq!(label.posture_badge(), "LETHAL_TRIFECTA");

        // Joining CLEAN afterwards NEVER lowers taint!
        assert!(!label.join_in_place(SecurityLabel::CLEAN));
        assert!(label.is_lethal_trifecta());
    }
}
