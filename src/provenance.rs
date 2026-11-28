//! Cryptographic Cross-Agent Provenance (`X-NetDIFT-Provenance`) and
//! Single-Use Scoped Human Declassification Checkpoints (`X-NetDIFT-Declassify`)
//! built with domain-separated HMAC-SHA256 and constant-time MAC verification.

use crate::lattice::{Confidentiality, Integrity, SecurityLabel};
use crate::policy::normalize_host;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

pub const PROVENANCE_HEADER: &str = "X-NetDIFT-Provenance";
pub const DECLASSIFY_HEADER: &str = "X-NetDIFT-Declassify";
pub const SESSION_HEADER: &str = "X-NetDIFT-Session";
pub const AGENT_HEADER: &str = "X-NetDIFT-Agent";

const PROVENANCE_VERSION: &str = "v1";
const DECLASSIFY_VERSION: &str = "dcl1";
const MIN_SECRET_LEN: usize = 16;
const MAX_HEADER_LEN: usize = 2048;
const MAX_PROVENANCE_HOPS_CAP: u8 = 64;
const MAX_DECLASS_TTL_SECONDS: u64 = 86_400;

/// Payload carried inside a signed `X-NetDIFT-Provenance` cross-agent header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceClaim {
    pub origin_agent: String,
    pub origin_session: String,
    pub integrity: Integrity,
    pub confidentiality: Confidentiality,
    pub hop_count: u8,
    pub issued_at: i64,
    pub root_cause: String,
}

impl ProvenanceClaim {
    pub fn label(&self) -> SecurityLabel {
        SecurityLabel::new(self.integrity, self.confidentiality)
    }
}

/// Payload carried inside a signed, single-use, strictly scoped human
/// declassification checkpoint (`X-NetDIFT-Declassify`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclassificationClaim {
    pub jti: String,
    pub session_id: String,
    pub method: String,
    pub target_host: String,
    pub path_prefix: String,
    pub mcp_tool: Option<String>,
    pub approver: String,
    pub reason: String,
    pub issued_at: i64,
    pub expires_at: i64,
}

/// Domain-separated HMAC-SHA256 codec for cross-agent provenance and human
/// declassification tokens.
#[derive(Clone)]
pub struct ProvenanceCodec {
    k_provenance: Vec<u8>,
    k_declassify: Vec<u8>,
    max_hops: u8,
}

impl ProvenanceCodec {
    /// Construct a new codec deriving isolated subkeys from `master_secret`.
    pub fn new(master_secret: &[u8], max_hops: u8) -> Result<Self, String> {
        if master_secret.len() < MIN_SECRET_LEN {
            return Err(format!(
                "provenance: master secret must be at least {} bytes",
                MIN_SECRET_LEN
            ));
        }
        let hops = if max_hops == 0 {
            8
        } else {
            max_hops.min(MAX_PROVENANCE_HOPS_CAP)
        };
        Ok(Self {
            k_provenance: derive_subkey(master_secret, b"netdift:v1:provenance"),
            k_declassify: derive_subkey(master_secret, b"netdift:v1:declassify"),
            max_hops: hops,
        })
    }

    pub fn max_hops(&self) -> u8 {
        self.max_hops
    }

    /// Sign a `ProvenanceClaim` into `v1.<b64url(payload)>.<b64url(mac)>`.
    pub fn sign_provenance(&self, claim: &ProvenanceClaim) -> Result<String, String> {
        if claim.hop_count > self.max_hops {
            return Err(format!(
                "provenance hop count {} exceeds maximum {}",
                claim.hop_count, self.max_hops
            ));
        }
        let bounded = ProvenanceClaim {
            origin_agent: clamp_chars(&claim.origin_agent, 128),
            origin_session: clamp_chars(&claim.origin_session, 128),
            integrity: claim.integrity,
            confidentiality: claim.confidentiality,
            hop_count: claim.hop_count,
            issued_at: claim.issued_at,
            root_cause: clamp_chars(&claim.root_cause, 256),
        };
        let json = serde_json::to_vec(&bounded).map_err(|e| format!("encode provenance: {e}"))?;
        let payload_b64 = URL_SAFE_NO_PAD.encode(json);
        let signing_input = format!("{PROVENANCE_VERSION}.{payload_b64}");
        let tag = compute_mac(&self.k_provenance, signing_input.as_bytes());
        let header = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(tag));
        if header.len() > MAX_HEADER_LEN {
            return Err("signed provenance header exceeds maximum length".to_string());
        }
        Ok(header)
    }

    /// Verify a `X-NetDIFT-Provenance` header in constant time and enforce max hops.
    pub fn verify_provenance(&self, raw: &str) -> Result<ProvenanceClaim, String> {
        let s = raw.trim();
        if s.is_empty() || s.len() > MAX_HEADER_LEN {
            return Err("provenance header empty or oversized".to_string());
        }
        let mut parts = s.split('.');
        let ver = parts.next().ok_or("malformed provenance header")?;
        let payload_b64 = parts.next().ok_or("malformed provenance header")?;
        let sig_b64 = parts.next().ok_or("malformed provenance header")?;
        if parts.next().is_some() || ver != PROVENANCE_VERSION {
            return Err("unsupported provenance version or segment count".to_string());
        }

        let sig = URL_SAFE_NO_PAD
            .decode(sig_b64)
            .map_err(|_| "invalid provenance signature encoding".to_string())?;
        let signing_input = format!("{ver}.{payload_b64}");
        let expected = compute_mac(&self.k_provenance, signing_input.as_bytes());
        if sig.len() != expected.len() || !bool::from(sig.ct_eq(&expected)) {
            return Err("provenance HMAC signature mismatch".to_string());
        }

        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|_| "invalid provenance payload encoding".to_string())?;
        let claim: ProvenanceClaim = serde_json::from_slice(&payload_bytes)
            .map_err(|e| format!("invalid provenance claim json: {e}"))?;
        if claim.hop_count > self.max_hops {
            return Err(format!(
                "provenance hop count {} exceeds maximum {}",
                claim.hop_count, self.max_hops
            ));
        }
        Ok(claim)
    }

    /// Mint a single-use, strictly scoped human `DeclassificationToken`.
    #[allow(clippy::too_many_arguments)]
    pub fn mint_declassification(
        &self,
        session_id: &str,
        method: &str,
        target_host: &str,
        path_prefix: &str,
        mcp_tool: Option<String>,
        approver: &str,
        reason: &str,
        ttl_seconds: u64,
        now: DateTime<Utc>,
    ) -> Result<(String, DeclassificationClaim), String> {
        let sid = session_id.trim();
        if sid.is_empty() || sid.len() > 128 {
            return Err("declassification session_id must be 1..=128 bytes".to_string());
        }
        let normalized_prefix = validate_declassification_path_prefix(path_prefix)?;
        let ttl = if ttl_seconds == 0 {
            300
        } else {
            ttl_seconds.min(MAX_DECLASS_TTL_SECONDS)
        };
        let dur = Duration::try_seconds(ttl as i64)
            .ok_or_else(|| "invalid declassification ttl".to_string())?;
        let expires = now
            .checked_add_signed(dur)
            .ok_or_else(|| "declassification expiry timestamp overflow".to_string())?;

        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        let claim = DeclassificationClaim {
            jti: hex::encode(nonce),
            session_id: sid.to_string(),
            method: method.trim().to_ascii_uppercase(),
            target_host: normalize_host(target_host),
            path_prefix: normalized_prefix,
            mcp_tool: mcp_tool
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            approver: clamp_chars(approver.trim(), 128),
            reason: clamp_chars(reason.trim(), 256),
            issued_at: now.timestamp(),
            expires_at: expires.timestamp(),
        };
        let json =
            serde_json::to_vec(&claim).map_err(|e| format!("encode declassification: {e}"))?;
        let payload_b64 = URL_SAFE_NO_PAD.encode(json);
        let signing_input = format!("{DECLASSIFY_VERSION}.{payload_b64}");
        let tag = compute_mac(&self.k_declassify, signing_input.as_bytes());
        let token = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(tag));
        if token.len() > MAX_HEADER_LEN {
            return Err("declassification token exceeds maximum length".to_string());
        }
        Ok((token, claim))
    }

    /// Verify a `X-NetDIFT-Declassify` token's signature, expiration, and exact
    /// request scope (session, HTTP method, host, segment-bounded path prefix,
    /// and strict MCP tool binding).
    #[allow(clippy::too_many_arguments)]
    pub fn verify_declassification(
        &self,
        raw: &str,
        session_id: &str,
        method: &str,
        target_host: &str,
        path: &str,
        mcp_tool: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<DeclassificationClaim, String> {
        let s = raw.trim();
        if s.is_empty() || s.len() > MAX_HEADER_LEN {
            return Err("declassification token empty or oversized".to_string());
        }
        let mut parts = s.split('.');
        let ver = parts.next().ok_or("malformed declassification token")?;
        let payload_b64 = parts.next().ok_or("malformed declassification token")?;
        let sig_b64 = parts.next().ok_or("malformed declassification token")?;
        if parts.next().is_some() || ver != DECLASSIFY_VERSION {
            return Err("unsupported declassification token version".to_string());
        }

        let sig = URL_SAFE_NO_PAD
            .decode(sig_b64)
            .map_err(|_| "invalid declassification signature encoding".to_string())?;
        let signing_input = format!("{ver}.{payload_b64}");
        let expected = compute_mac(&self.k_declassify, signing_input.as_bytes());
        if sig.len() != expected.len() || !bool::from(sig.ct_eq(&expected)) {
            return Err("declassification HMAC signature mismatch".to_string());
        }

        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|_| "invalid declassification payload encoding".to_string())?;
        let claim: DeclassificationClaim = serde_json::from_slice(&payload_bytes)
            .map_err(|e| format!("invalid declassification claim: {e}"))?;

        let now_ts = now.timestamp();
        if now_ts > claim.expires_at {
            return Err("declassification token expired".to_string());
        }
        if claim.session_id != session_id {
            return Err("declassification token session mismatch".to_string());
        }
        if !claim.method.eq_ignore_ascii_case(method) {
            return Err("declassification token HTTP method mismatch".to_string());
        }
        if claim.target_host != normalize_host(target_host) {
            return Err("declassification token target host mismatch".to_string());
        }

        // Strict path validation: strip query string if present, reject raw or
        // percent-encoded traversal/separators/semicolons, and enforce segment boundaries.
        let clean_path = path.split('?').next().unwrap_or(path);
        if !is_safe_path(clean_path) || !path_matches_segment_prefix(clean_path, &claim.path_prefix)
        {
            return Err("declassification token path scope mismatch".to_string());
        }

        // Strict MCP tool binding: a token without mcp_tool MUST NOT authorize MCP tool calls.
        match (&claim.mcp_tool, mcp_tool) {
            (Some(allowed_tool), Some(actual)) if actual.eq_ignore_ascii_case(allowed_tool) => {}
            (None, None) => {}
            _ => return Err("declassification token MCP tool mismatch".to_string()),
        }

        Ok(claim)
    }
}

fn validate_declassification_path_prefix(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let p = if trimmed.is_empty() { "/" } else { trimmed };
    if !p.starts_with('/') || !is_safe_path(p) || p.contains('?') {
        return Err(format!("invalid declassification path_prefix {raw:?}"));
    }
    Ok(p.to_string())
}

fn is_safe_path(p: &str) -> bool {
    if !p.starts_with('/') || p.len() > 1024 {
        return false;
    }
    if p.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    if p.contains('\\') || p.contains('#') || p.contains(';') || p.contains("//") {
        return false;
    }
    // Reject encoded traversal/slashes/backslashes/NUL/semicolon/hash/double-encoding.
    let lower = p.to_ascii_lowercase();
    for forbidden in ["%2e", "%2f", "%5c", "%00", "%23", "%3b", "%25"] {
        if lower.contains(forbidden) {
            return false;
        }
    }
    for seg in p.split('/') {
        if seg == "." || seg == ".." {
            return false;
        }
    }
    true
}

fn path_matches_segment_prefix(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return path.starts_with('/');
    }
    if path == prefix {
        return true;
    }
    if prefix.ends_with('/') {
        return path.starts_with(prefix);
    }
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn clamp_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

fn derive_subkey(master: &[u8], label: &[u8]) -> Vec<u8> {
    compute_mac(master, label)
}

fn compute_mac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provenance_roundtrip_and_tamper_rejection() {
        let codec = ProvenanceCodec::new(b"netdift-test-secret-32-bytes-key!", 8).unwrap();
        let other = ProvenanceCodec::new(b"other-different-secret-32-bytes!!", 8).unwrap();

        let claim = ProvenanceClaim {
            origin_agent: "agent-a".to_string(),
            origin_session: "sess-001".to_string(),
            integrity: Integrity::Untrusted,
            confidentiality: Confidentiality::Confidential,
            hop_count: 1,
            issued_at: Utc::now().timestamp(),
            root_cause: "public-github:/org/repo/issues/42".to_string(),
        };
        let header = codec.sign_provenance(&claim).unwrap();
        let verified = codec.verify_provenance(&header).unwrap();
        assert_eq!(verified, claim);

        assert!(other.verify_provenance(&header).is_err());

        let mut tampered = header.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'A' { 'B' } else { 'A' });
        assert!(codec.verify_provenance(&tampered).is_err());

        let mut too_deep = claim;
        too_deep.hop_count = 9;
        assert!(codec.sign_provenance(&too_deep).is_err());
    }

    #[test]
    fn declassification_scope_boundary_traversal_and_mcp_binding_enforced() {
        let codec = ProvenanceCodec::new(b"netdift-declass-secret-32-bytes!!", 8).unwrap();
        let now = Utc::now();
        let (tok, claim) = codec
            .mint_declassification(
                "sess-a",
                "POST",
                "ci.internal",
                "/api/v1/deploy",
                None,
                "alice@acme.corp",
                "Reviewed release diff",
                120,
                now,
            )
            .unwrap();
        assert!(!claim.jti.is_empty());

        // Exact and sub-segment matches succeed
        assert!(codec
            .verify_declassification(
                &tok,
                "sess-a",
                "POST",
                "ci.internal",
                "/api/v1/deploy",
                None,
                now
            )
            .is_ok());
        assert!(codec
            .verify_declassification(
                &tok,
                "sess-a",
                "POST",
                "ci.internal",
                "/api/v1/deploy/prod",
                None,
                now
            )
            .is_ok());

        // Sibling prefix bypass MUST fail
        assert!(codec
            .verify_declassification(
                &tok,
                "sess-a",
                "POST",
                "ci.internal",
                "/api/v1/deploy-evil",
                None,
                now
            )
            .is_err());

        // Percent-encoded traversal and semicolon params MUST fail
        assert!(codec
            .verify_declassification(
                &tok,
                "sess-a",
                "POST",
                "ci.internal",
                "/api/v1/deploy/%2e%2e/admin",
                None,
                now
            )
            .is_err());
        assert!(codec
            .verify_declassification(
                &tok,
                "sess-a",
                "POST",
                "ci.internal",
                "/api/v1/deploy;admin=1",
                None,
                now
            )
            .is_err());

        // Token without mcp_tool MUST NOT authorize MCP tool calls
        assert!(codec
            .verify_declassification(
                &tok,
                "sess-a",
                "POST",
                "ci.internal",
                "/api/v1/deploy",
                Some("exec_shell"),
                now
            )
            .is_err());

        // Wrong host & expired token fail
        assert!(codec
            .verify_declassification(
                &tok,
                "sess-a",
                "POST",
                "evil.example",
                "/api/v1/deploy",
                None,
                now
            )
            .is_err());
        let later = now + Duration::seconds(121);
        assert!(codec
            .verify_declassification(
                &tok,
                "sess-a",
                "POST",
                "ci.internal",
                "/api/v1/deploy",
                None,
                later
            )
            .is_err());
    }
}
