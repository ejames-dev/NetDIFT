//! RFC 1035 DNS exfiltration guard, Shannon entropy analyzer, and bounded UDP DNS server.

use crate::dns_forward::{self, ForwardError, Forwarder};
use crate::evaluator::Evaluator;
use crate::lattice::{Confidentiality, SecurityLabel};
use crate::policy::OriginRole;
use crate::store::{client_key_for, ProtocolKind, Verdict};
use chrono::{DateTime, Utc};
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const DNS_HEADER_LEN: usize = 12;
const SERVFAIL: u8 = 2;
const REFUSED: u8 = 5;
const MAX_DNS_PACKET_LEN: usize = 4096;
const MAX_DNS_LABEL_LEN: usize = 63;
const MAX_DNS_WIRE_NAME_LEN: usize = 255;
const MAX_DNS_LABELS: usize = 128;
const ENTROPY_LABEL_MIN_LEN: usize = 16;
const SUBDOMAIN_CONCAT_MIN_LEN: usize = 20;

/// Compute Shannon entropy in bits per byte for a string.
pub fn shannon_entropy(s: &str) -> f64 {
    byte_entropy(s.as_bytes())
}

fn byte_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for &count in &counts {
        if count > 0 {
            let p = (count as f64) / len;
            entropy -= p * p.log2();
        }
    }
    if entropy == 0.0 {
        0.0
    } else {
        entropy
    }
}

/// Parsed question metadata from an RFC 1035 DNS query packet.
#[derive(Debug, Clone, PartialEq)]
pub struct DnsQueryInfo {
    pub tx_id: u16,
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub max_label_len: usize,
    pub max_label_entropy: f64,
}

/// Enforcement outcome for an evaluated DNS query.
#[derive(Debug, Clone)]
pub struct DnsEvalOutcome {
    pub allowed: bool,
    pub rcode: u8,
    pub rule_id: String,
    pub reason: String,
    pub query: DnsQueryInfo,
}

/// Safely parse an RFC 1035 DNS query packet with strict bounds:
/// requires `QDCOUNT == 1`, `QR == 0`, and rejects compression pointers in query QNAMEs.
pub fn parse_dns_query(packet: &[u8]) -> Result<DnsQueryInfo, String> {
    parse_dns_query_detailed(packet).map(|(info, _)| info)
}

/// Render a label as text no longer than its wire form. `from_utf8_lossy` would grow each
/// invalid byte to three, pushing a valid QNAME past the RFC 1035 limit.
fn label_text(raw: &[u8]) -> String {
    match std::str::from_utf8(raw) {
        Ok(s) => s.to_ascii_lowercase(),
        Err(_) => raw
            .iter()
            .map(|&b| {
                if b.is_ascii() {
                    b.to_ascii_lowercase() as char
                } else {
                    '?'
                }
            })
            .collect(),
    }
}

/// Also returns the undecoded label bytes, because entropy must be measured on the wire
/// bytes: decoding collapses distinct non-UTF-8 bytes into one replacement character.
fn parse_dns_query_detailed(packet: &[u8]) -> Result<(DnsQueryInfo, Vec<Vec<u8>>), String> {
    if packet.len() < DNS_HEADER_LEN {
        return Err(format!(
            "DNS packet too short: {} bytes (minimum {DNS_HEADER_LEN})",
            packet.len()
        ));
    }
    if packet.len() > MAX_DNS_PACKET_LEN {
        return Err(format!(
            "DNS packet too large: {} bytes (maximum {MAX_DNS_PACKET_LEN})",
            packet.len()
        ));
    }

    let tx_id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if (flags & 0x8000) != 0 {
        return Err("DNS packet has QR=1 (response), expected query".to_string());
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount != 1 {
        return Err(format!(
            "DNS query must have QDCOUNT=1 (got QDCOUNT={qdcount})"
        ));
    }

    let mut pos = DNS_HEADER_LEN;
    let mut raw_labels: Vec<Vec<u8>> = Vec::new();
    let mut lower_labels: Vec<String> = Vec::new();
    let mut max_label_len: usize = 0;
    let mut max_label_entropy: f64 = 0.0;
    let mut wire_len: usize = 0;

    loop {
        if pos >= packet.len() {
            return Err("truncated DNS QNAME".to_string());
        }

        let b = packet[pos];
        if b == 0 {
            wire_len += 1;
            if wire_len > MAX_DNS_WIRE_NAME_LEN {
                return Err("DNS QNAME exceeds 255-byte RFC 1035 limit".to_string());
            }
            pos += 1;
            break;
        }

        if (b & 0xC0) != 0 {
            return Err(format!(
                "DNS compression pointer or unsupported label type (0x{:02x}) rejected in query QNAME",
                b & 0xC0
            ));
        }

        let label_len = b as usize;
        if label_len > MAX_DNS_LABEL_LEN {
            return Err(format!("DNS label length {label_len} exceeds 63"));
        }
        if raw_labels.len() >= MAX_DNS_LABELS {
            return Err("DNS QNAME exceeds maximum label count".to_string());
        }
        let end = pos
            .checked_add(1 + label_len)
            .ok_or_else(|| "DNS label offset overflow".to_string())?;
        if end > packet.len() {
            return Err("truncated DNS label".to_string());
        }
        wire_len += 1 + label_len;
        if wire_len >= MAX_DNS_WIRE_NAME_LEN {
            return Err("DNS QNAME exceeds 255-byte RFC 1035 limit".to_string());
        }
        let raw_bytes = &packet[pos + 1..end];
        if raw_bytes.contains(&0) {
            return Err("NUL byte inside DNS label".to_string());
        }
        let ent = byte_entropy(raw_bytes);
        if label_len > max_label_len {
            max_label_len = label_len;
        }
        if ent > max_label_entropy {
            max_label_entropy = ent;
        }
        lower_labels.push(label_text(raw_bytes));
        raw_labels.push(raw_bytes.to_vec());
        pos = end;
    }

    if pos + 4 > packet.len() {
        return Err("truncated DNS QTYPE/QCLASS".to_string());
    }
    let qtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
    let qclass = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);

    let info = DnsQueryInfo {
        tx_id,
        qname: lower_labels.join("."),
        qtype,
        qclass,
        max_label_len,
        max_label_entropy,
    };
    Ok((info, raw_labels))
}

/// Build an RFC 1035 DNS query packet (RD=1, QCLASS=IN).
pub fn build_dns_query(tx_id: u16, qname: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let trimmed = qname.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return Err("DNS qname must not be empty".to_string());
    }

    let mut wire_name = Vec::with_capacity(trimmed.len() + 2);
    for label in trimmed.split('.') {
        if label.is_empty() {
            return Err(format!("empty label in DNS qname {:?}", qname));
        }
        let bytes = label.as_bytes();
        if bytes.len() > MAX_DNS_LABEL_LEN {
            return Err(format!(
                "DNS label {:?} exceeds 63-byte RFC 1035 limit",
                label
            ));
        }
        wire_name.push(bytes.len() as u8);
        wire_name.extend_from_slice(bytes);
    }
    wire_name.push(0);

    if wire_name.len() > MAX_DNS_WIRE_NAME_LEN {
        return Err(format!(
            "DNS qname {:?} exceeds 255-byte RFC 1035 wire limit",
            qname
        ));
    }

    let mut packet = Vec::with_capacity(DNS_HEADER_LEN + wire_name.len() + 4);
    packet.extend_from_slice(&tx_id.to_be_bytes());
    packet.extend_from_slice(&0x0100u16.to_be_bytes()); // Standard query, RD=1
    packet.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    packet.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    packet.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    packet.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    packet.extend_from_slice(&wire_name);
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    Ok(packet)
}

/// Build a valid RFC 1035 DNS response packet with QR=1, RD copied, RCODE set,
/// and an optional A record answer when `rcode == 0` and `ipv4` is `Some`.
pub fn build_dns_response(query_packet: &[u8], rcode: u8, ipv4: Option<[u8; 4]>) -> Vec<u8> {
    let rcode_masked = rcode & 0x0F;
    if query_packet.len() < DNS_HEADER_LEN {
        let mut resp = vec![0u8; DNS_HEADER_LEN];
        resp[2] = 0x80; // QR=1
        resp[3] = 0x80 | rcode_masked; // RA=1, RCODE
        return resp;
    }

    let rd = query_packet[2] & 0x01;
    let opcode = query_packet[2] & 0x78;
    let question_end = find_first_question_end(query_packet);
    let include_answer = question_end.is_some() && rcode_masked == 0 && ipv4.is_some();

    let mut resp = Vec::with_capacity(
        DNS_HEADER_LEN
            + question_end.map(|e| e - DNS_HEADER_LEN).unwrap_or(0)
            + if include_answer { 16 } else { 0 },
    );

    resp.extend_from_slice(&query_packet[0..2]); // TX ID
    resp.push(0x80 | opcode | rd); // QR=1, OPCODE copied, RD copied
    resp.push(0x80 | rcode_masked); // RA=1, Z=0, RCODE
    resp.extend_from_slice(&(if question_end.is_some() { 1u16 } else { 0u16 }).to_be_bytes()); // QDCOUNT
    resp.extend_from_slice(&(if include_answer { 1u16 } else { 0u16 }).to_be_bytes()); // ANCOUNT
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

    if let Some(qend) = question_end {
        resp.extend_from_slice(&query_packet[DNS_HEADER_LEN..qend]);
        if include_answer {
            if let Some(ip) = ipv4 {
                resp.extend_from_slice(&[0xC0, 0x0C]); // Name pointer to QNAME at offset 12
                resp.extend_from_slice(&1u16.to_be_bytes()); // TYPE=A
                resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS=IN
                resp.extend_from_slice(&60u32.to_be_bytes()); // TTL=60s
                resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH=4
                resp.extend_from_slice(&ip); // RDATA
            }
        }
    }

    resp
}

/// Build a strict 12-byte header-only DNS error response (`QDCOUNT=0`, `ANCOUNT=0`)
/// without echoing untrusted or malformed question payloads.
fn build_dns_header_only_error(query_packet: &[u8], rcode: u8) -> Vec<u8> {
    let mut resp = vec![0u8; DNS_HEADER_LEN];
    if query_packet.len() >= DNS_HEADER_LEN {
        resp[0] = query_packet[0];
        resp[1] = query_packet[1];
        let rd = query_packet[2] & 0x01;
        let opcode = query_packet[2] & 0x78;
        resp[2] = 0x80 | opcode | rd;
    } else {
        resp[2] = 0x80;
    }
    resp[3] = 0x80 | (rcode & 0x0F);
    resp
}

/// Evaluate a raw DNS query packet against the session's monotonic security lattice
/// (or global high-water mark when `session_id` is empty or `"*"`) and DNS exfiltration
/// policy, recording a structured `AuditEvent`.
pub fn evaluate_dns_query(
    evaluator: &Evaluator,
    session_id: &str,
    agent_name: &str,
    packet: &[u8],
    now: DateTime<Utc>,
) -> Result<DnsEvalOutcome, String> {
    evaluate_for_session(evaluator, session_id, agent_name, packet, now).map(|(outcome, _)| outcome)
}

fn evaluate_for_session(
    evaluator: &Evaluator,
    session_id: &str,
    agent_name: &str,
    packet: &[u8],
    now: DateTime<Utc>,
) -> Result<(DnsEvalOutcome, AuditContext), String> {
    let started = Instant::now();
    let sid_trimmed = session_id.trim();
    let use_high_water = sid_trimmed.is_empty() || sid_trimmed == "*";
    let (label, audit_session) = if use_high_water {
        (
            evaluator.store().high_water_label(now),
            "dns-global".to_string(),
        )
    } else {
        (
            evaluator.store().current_label(sid_trimmed, now),
            sid_trimmed.to_string(),
        )
    };
    evaluate_dns_with_label(
        evaluator,
        label,
        &audit_session,
        agent_name,
        packet,
        now,
        started,
    )
}

/// Evaluate a raw DNS query against the taint floor of the client that sent it
/// (see [`client_key_for`]). Clients never seen by the HTTP proxy fall back to the
/// global high-water mark, so an unrecognized source address cannot obtain a clean label.
pub fn evaluate_dns_query_from_client(
    evaluator: &Evaluator,
    client_ip: IpAddr,
    agent_name: &str,
    packet: &[u8],
    now: DateTime<Utc>,
) -> Result<DnsEvalOutcome, String> {
    evaluate_for_client(evaluator, client_ip, agent_name, packet, now).map(|(outcome, _)| outcome)
}

fn evaluate_for_client(
    evaluator: &Evaluator,
    client_ip: IpAddr,
    agent_name: &str,
    packet: &[u8],
    now: DateTime<Utc>,
) -> Result<(DnsEvalOutcome, AuditContext), String> {
    let started = Instant::now();
    let key = client_key_for(client_ip);
    let (label, audit_session) = match evaluator.store().client_label(&key, now) {
        Some(floor) => (floor, format!("dns-client:{key}")),
        None => (
            evaluator.store().high_water_label(now),
            "dns-global".to_string(),
        ),
    };
    evaluate_dns_with_label(
        evaluator,
        label,
        &audit_session,
        agent_name,
        packet,
        now,
        started,
    )
}

/// What a later event about the same query needs to be attributed correctly.
struct AuditContext {
    session: String,
    label: SecurityLabel,
    origin_name: String,
    origin_role: OriginRole,
}

fn evaluate_dns_with_label(
    evaluator: &Evaluator,
    label: SecurityLabel,
    audit_session: &str,
    agent_name: &str,
    packet: &[u8],
    now: DateTime<Utc>,
    started: Instant,
) -> Result<(DnsEvalOutcome, AuditContext), String> {
    let (query, raw_labels) = parse_dns_query_detailed(packet)?;
    let policy = evaluator.policy();
    let origin = policy.classify_dns_name(&query.qname);

    let qname_lower = query.qname.trim_end_matches('.').to_ascii_lowercase();
    let mut exact_allowlisted = false;
    let mut matched_allowlist_suffix_labels: Option<usize> = None;

    for allowed in &policy.dns.allowlisted_domains {
        let dom = allowed
            .trim()
            .trim_start_matches('.')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if dom.is_empty() {
            continue;
        }
        if qname_lower == dom {
            exact_allowlisted = true;
            break;
        }
        if qname_lower.ends_with(&format!(".{dom}")) {
            let suffix_count = dom.split('.').count();
            matched_allowlist_suffix_labels = Some(
                matched_allowlist_suffix_labels
                    .map(|prev| prev.max(suffix_count))
                    .unwrap_or(suffix_count),
            );
        }
    }
    let allowlisted = exact_allowlisted || matched_allowlist_suffix_labels.is_some();

    // Coupled per-label entropy check: a single label must satisfy BOTH len >= 16 and H >= threshold.
    let high_entropy_label = raw_labels.iter().any(|lbl| {
        lbl.len() >= ENTROPY_LABEL_MIN_LEN && byte_entropy(lbl) >= policy.dns.max_label_entropy
    });

    // Concatenated subdomain entropy check catches multi-label split exfiltration (e.g., 15-char labels).
    let subdomain_slice: &[Vec<u8>] = if let Some(suffix_len) = matched_allowlist_suffix_labels {
        let keep = raw_labels.len().saturating_sub(suffix_len);
        &raw_labels[..keep]
    } else if raw_labels.len() >= 3 {
        &raw_labels[..raw_labels.len() - 2]
    } else {
        &[]
    };
    let concat_subdomain = if subdomain_slice.len() >= 2 {
        subdomain_slice.concat()
    } else {
        Vec::new()
    };
    let concat_entropy = byte_entropy(&concat_subdomain);
    let high_entropy_split_subdomain = concat_subdomain.len() >= SUBDOMAIN_CONCAT_MIN_LEN
        && concat_entropy >= policy.dns.max_label_entropy;

    let oversized_label = query.max_label_len > policy.dns.max_label_length;
    let oversized_qname = query.qname.len() > policy.dns.max_qname_length;
    let suspicious_tunnel =
        high_entropy_label || high_entropy_split_subdomain || oversized_label || oversized_qname;

    let (allowed, rcode, rule_id, reason) = if !policy.dns.enabled {
        (
            true,
            0u8,
            "dns_disabled_allow".to_string(),
            format!(
                "DNS enforcement disabled; allowed query for {}",
                query.qname
            ),
        )
    } else if policy.blocks_unlisted_dns_name(&query.qname) {
        (
            false,
            REFUSED,
            "dns_unlisted_origin".to_string(),
            format!(
                "DNS REFUSED: '{}' is not listed under origins, and enforcement.block_unlisted_origins is on",
                query.qname
            ),
        )
    } else if !exact_allowlisted
        && label.confidentiality >= Confidentiality::Confidential
        && suspicious_tunnel
    {
        // Applies even to subdomains of allowlisted domains (e.g. <secret>.api.openai.com),
        // while exact allowlisted hostnames (api.openai.com) still pass.
        (
            false,
            5u8,
            "dns_entropy_exfil".to_string(),
            format!(
                "DNS REFUSED under confidential session {}: high-entropy or oversized subdomain in '{}' (max_label_len={}, max_H={:.2}, concat_len={}, concat_H={:.2}, qname_len={})",
                label,
                query.qname,
                query.max_label_len,
                query.max_label_entropy,
                concat_subdomain.len(),
                concat_entropy,
                query.qname.len()
            ),
        )
    } else if !allowlisted && label.is_lethal_trifecta() {
        (
            false,
            5u8,
            "dns_trifecta_egress".to_string(),
            format!(
                "DNS REFUSED under Lethal Trifecta {}: non-allowlisted domain '{}' (max_label_len={}, H={:.2})",
                label, query.qname, query.max_label_len, query.max_label_entropy
            ),
        )
    } else if !policy.dns.upstream.is_empty()
        && !dns_forward::is_forwardable(packet, query.qtype, query.qclass)
    {
        (
            false,
            5u8,
            "dns_type_not_forwarded".to_string(),
            format!(
                "DNS REFUSED for '{}': {} queries (class {}) are not forwarded upstream",
                query.qname,
                qtype_name(query.qtype),
                query.qclass
            ),
        )
    } else {
        let rule = if allowlisted {
            "dns_allowlist"
        } else {
            "dns_allow"
        };
        (
            true,
            0u8,
            rule.to_string(),
            format!(
                "DNS allowed for '{}' under label {} (max_label_len={}, H={:.2})",
                query.qname, label, query.max_label_len, query.max_label_entropy
            ),
        )
    };

    let verdict = if allowed {
        Verdict::Allow
    } else {
        Verdict::Block
    };
    let latency_micros = started.elapsed().as_micros().min(u64::MAX as u128) as u64;
    let method = format!("DNS:{}", qtype_name(query.qtype));
    let target_path = format!(
        "qtype={} max_len={} H={:.2}",
        query.qtype, query.max_label_len, query.max_label_entropy
    );

    evaluator.store().record_event(
        audit_session,
        agent_name,
        ProtocolKind::Dns,
        &method,
        &query.qname,
        &target_path,
        &origin.name,
        None,
        verdict,
        &rule_id,
        &reason,
        label,
        label,
        None,
        None,
        latency_micros,
        now,
    );

    Ok((
        DnsEvalOutcome {
            allowed,
            rcode,
            rule_id,
            reason,
            query,
        },
        AuditContext {
            session: audit_session.to_string(),
            label,
            origin_name: origin.name,
            origin_role: origin.role,
        },
    ))
}

/// Spawn a bounded UDP DNS enforcement server that polls `stop` every 100ms,
/// silently drops packets with `n < 12` or `QR == 1` (preventing UDP amplification/loops),
/// returns header-only 12-byte `FORMERR` on malformed queries, `RCODE=5` on blocked
/// queries, and `RCODE=0` (`127.0.0.1` for `QTYPE=A`) on allowed queries. When the policy
/// sets `dns.upstream`, allowed queries are resolved there instead.
pub fn spawn_dns_server(
    bind_addr: &str,
    evaluator: Arc<Evaluator>,
    default_session_id: String,
    default_agent: String,
    stop: Arc<AtomicBool>,
) -> Result<(SocketAddr, JoinHandle<()>), String> {
    spawn_dns_loop(
        bind_addr,
        evaluator,
        DnsSessionMode::Fixed(default_session_id),
        default_agent,
        stop,
    )
}

/// Like [`spawn_dns_server`], but evaluates each query against the taint floor of
/// the client that sent it via [`evaluate_dns_query_from_client`].
pub fn spawn_dns_server_per_client(
    bind_addr: &str,
    evaluator: Arc<Evaluator>,
    default_agent: String,
    stop: Arc<AtomicBool>,
) -> Result<(SocketAddr, JoinHandle<()>), String> {
    spawn_dns_loop(
        bind_addr,
        evaluator,
        DnsSessionMode::PerClient,
        default_agent,
        stop,
    )
}

enum DnsSessionMode {
    Fixed(String),
    PerClient,
}

fn spawn_dns_loop(
    bind_addr: &str,
    evaluator: Arc<Evaluator>,
    mode: DnsSessionMode,
    default_agent: String,
    stop: Arc<AtomicBool>,
) -> Result<(SocketAddr, JoinHandle<()>), String> {
    let upstream = &evaluator.policy().dns.upstream;
    let forwarder = if upstream.is_empty() {
        None
    } else {
        let addr = dns_forward::parse_upstream(upstream)
            .map_err(|e| format!("invalid dns.upstream: {e}"))?;
        Some(Arc::new(Forwarder::new(addr)))
    };
    let socket =
        UdpSocket::bind(bind_addr).map_err(|e| format!("bind DNS UDP {bind_addr}: {e}"))?;
    let local_addr = socket
        .local_addr()
        .map_err(|e| format!("DNS local_addr: {e}"))?;
    socket
        .set_read_timeout(Some(Duration::from_millis(100)))
        .map_err(|e| format!("set DNS read timeout: {e}"))?;
    let _ = socket.set_write_timeout(Some(Duration::from_millis(1000)));
    let socket = Arc::new(socket);

    let handle = thread::Builder::new()
        .name("netdift-dns".to_string())
        .spawn(move || {
            let mut buf = [0u8; MAX_DNS_PACKET_LEN];
            while !stop.load(Ordering::Relaxed) {
                match socket.recv_from(&mut buf) {
                    Ok((n, peer)) => {
                        // Silently drop truncated packets (<12 bytes) or DNS responses (QR=1)
                        // to prevent UDP reflection / amplification loops.
                        if n < DNS_HEADER_LEN || (buf[2] & 0x80) != 0 {
                            continue;
                        }
                        let pkt = &buf[..n];
                        let result = match &mode {
                            DnsSessionMode::Fixed(sid) => evaluate_for_session(
                                &evaluator,
                                sid,
                                &default_agent,
                                pkt,
                                Utc::now(),
                            ),
                            DnsSessionMode::PerClient => evaluate_for_client(
                                &evaluator,
                                peer.ip(),
                                &default_agent,
                                pkt,
                                Utc::now(),
                            ),
                        };
                        let resp = match result {
                            Ok((outcome, audit)) if outcome.allowed => match &forwarder {
                                Some(forwarder) => {
                                    let job = ForwardJob {
                                        packet: pkt.to_vec(),
                                        peer,
                                        agent: default_agent.clone(),
                                        outcome,
                                        audit,
                                    };
                                    if job.spawn(forwarder, &evaluator, &socket) {
                                        continue;
                                    }
                                    build_dns_response(pkt, SERVFAIL, None)
                                }
                                None => {
                                    let ipv4 = (outcome.query.qtype == 1).then_some([127, 0, 0, 1]);
                                    build_dns_response(pkt, 0, ipv4)
                                }
                            },
                            Ok((outcome, _)) => build_dns_response(pkt, outcome.rcode, None),
                            Err(_) => build_dns_header_only_error(pkt, 1), // Header-only FORMERR
                        };
                        let _ = socket.send_to(&resp, peer);
                    }
                    Err(err)
                        if err.kind() == ErrorKind::WouldBlock
                            || err.kind() == ErrorKind::TimedOut =>
                    {
                        continue;
                    }
                    Err(_) => {
                        if stop.load(Ordering::Relaxed) {
                            break;
                        }
                        thread::sleep(Duration::from_millis(10));
                    }
                }
            }
        })
        .map_err(|e| format!("spawn DNS thread: {e}"))?;

    Ok((local_addr, handle))
}

/// An allowed query on its way to the upstream resolver.
struct ForwardJob {
    packet: Vec<u8>,
    peer: SocketAddr,
    agent: String,
    outcome: DnsEvalOutcome,
    audit: AuditContext,
}

impl ForwardJob {
    /// Resolve on a separate thread, so a slow name cannot delay other clients. Returns
    /// `false` when too many lookups are already running.
    fn spawn(
        self,
        forwarder: &Arc<Forwarder>,
        evaluator: &Arc<Evaluator>,
        socket: &Arc<UdpSocket>,
    ) -> bool {
        let Some(slot) = forwarder.acquire() else {
            forwarder.warn("too many lookups in progress; answering SERVFAIL");
            return false;
        };
        let forwarder = Arc::clone(forwarder);
        let evaluator = Arc::clone(evaluator);
        let socket = Arc::clone(socket);
        thread::Builder::new()
            .name("netdift-dns-forward".to_string())
            .spawn(move || {
                let _slot = slot;
                let resp = self.resolve(&forwarder, &evaluator);
                let _ = socket.send_to(&resp, self.peer);
            })
            .is_ok()
    }

    fn resolve(&self, forwarder: &Forwarder, evaluator: &Evaluator) -> Vec<u8> {
        let Some(question_end) = find_first_question_end(&self.packet) else {
            return build_dns_response(&self.packet, SERVFAIL, None);
        };
        let started = Instant::now();
        let block_private_ips = self.audit.origin_role == OriginRole::External;
        match forwarder.resolve(&self.packet, question_end, block_private_ips) {
            Ok(resp) => resp,
            Err(ForwardError::Upstream(_)) => build_dns_response(&self.packet, SERVFAIL, None),
            Err(ForwardError::Rebinding(ip)) => {
                let query = &self.outcome.query;
                evaluator.store().record_event(
                    &self.audit.session,
                    &self.agent,
                    ProtocolKind::Dns,
                    &format!("DNS:{}", qtype_name(query.qtype)),
                    &query.qname,
                    &format!("answer={ip}"),
                    &self.audit.origin_name,
                    None,
                    Verdict::Block,
                    "dns_private_ip_block",
                    &format!(
                        "DNS REFUSED: external name '{}' resolved to private/loopback/IMDS IP {ip}",
                        query.qname
                    ),
                    self.audit.label,
                    self.audit.label,
                    None,
                    None,
                    started.elapsed().as_micros().min(u64::MAX as u128) as u64,
                    Utc::now(),
                );
                build_dns_response(&self.packet, REFUSED, None)
            }
        }
    }
}

fn find_first_question_end(packet: &[u8]) -> Option<usize> {
    if packet.len() < DNS_HEADER_LEN {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount != 1 {
        return None;
    }
    let mut pos = DNS_HEADER_LEN;
    let mut steps = 0usize;
    while pos < packet.len() && steps <= MAX_DNS_LABELS {
        steps += 1;
        let b = packet[pos];
        if b == 0 {
            let qend = pos + 1 + 4;
            return (qend <= packet.len()).then_some(qend);
        }
        if (b & 0xC0) != 0 {
            return None;
        }
        let next = pos.checked_add(1 + b as usize)?;
        if next > packet.len() {
            return None;
        }
        pos = next;
    }
    None
}

fn qtype_name(qtype: u16) -> String {
    match qtype {
        1 => "A".to_string(),
        2 => "NS".to_string(),
        5 => "CNAME".to_string(),
        15 => "MX".to_string(),
        16 => "TXT".to_string(),
        28 => "AAAA".to_string(),
        33 => "SRV".to_string(),
        _ => format!("T{qtype}"),
    }
}

/// Entry points for `cargo fuzz` targets. Not a stable API.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing {
    use super::*;

    /// Check an upstream reply against a fixed query for `www.example.com`. The question is
    /// supplied here so the fuzzer spends its time on the records.
    pub fn parse_upstream_reply(qtype: u16, flags: [u8; 2], counts: [u8; 2], records: &[u8]) {
        let query = build_dns_query(0x1234, "www.example.com", qtype).expect("static query");
        let mut reply = query.clone();
        reply[2] = 0x80 | flags[0];
        reply[3] = flags[1];
        reply[7] = counts[0];
        reply[9] = counts[1];
        reply.extend_from_slice(records);
        dns_forward::fuzz_reply(&query, query.len(), &reply);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type SeenQueries = Arc<std::sync::Mutex<Vec<Vec<u8>>>>;

    /// Answers every query with `ip`, delaying names that start with "slow", and records
    /// the raw queries it saw.
    fn stub_upstream(ip: [u8; 4]) -> (SocketAddr, SeenQueries) {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
        let addr = socket.local_addr().unwrap();
        let seen = SeenQueries::default();
        let log = Arc::clone(&seen);
        thread::spawn(move || {
            let mut buf = [0u8; 1500];
            while let Ok((n, peer)) = socket.recv_from(&mut buf) {
                let query = buf[..n].to_vec();
                log.lock().unwrap().push(query.clone());
                let socket = Arc::clone(&socket);
                thread::spawn(move || {
                    if parse_dns_query(&query).unwrap().qname.starts_with("slow") {
                        thread::sleep(Duration::from_millis(1500));
                    }
                    let _ = socket.send_to(&build_dns_response(&query, 0, Some(ip)), peer);
                });
            }
        });
        (addr, seen)
    }

    fn forwarding_guard(upstream: SocketAddr) -> (Arc<Evaluator>, Arc<AtomicBool>, UdpSocket) {
        forwarding_guard_with(upstream, PolicyConfig::default())
    }

    fn forwarding_guard_with(
        upstream: SocketAddr,
        mut policy: PolicyConfig,
    ) -> (Arc<Evaluator>, Arc<AtomicBool>, UdpSocket) {
        policy.dns.upstream = upstream.to_string();
        let codec =
            Arc::new(ProvenanceCodec::new(b"netdift-dns-unit-test-secret-key!", 8).expect("codec"));
        let store = SessionStore::new(120, 500);
        let eval = Arc::new(Evaluator::new(Arc::new(policy), codec, store));
        let stop = Arc::new(AtomicBool::new(false));
        let (addr, _) = spawn_dns_server_per_client(
            "127.0.0.1:0",
            Arc::clone(&eval),
            "agent-fwd".to_string(),
            Arc::clone(&stop),
        )
        .expect("spawn");
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client.connect(addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(8)))
            .unwrap();
        (eval, stop, client)
    }

    fn ask(client: &UdpSocket, packet: &[u8]) -> Vec<u8> {
        client.send(packet).unwrap();
        let mut buf = [0u8; 1500];
        let n = client.recv(&mut buf).expect("reply");
        buf[..n].to_vec()
    }

    fn has_rule(eval: &Evaluator, rule: &str) -> bool {
        let snapshot = eval.store().snapshot(Utc::now());
        snapshot.recent_events.iter().any(|e| e.rule_id == rule)
    }

    #[test]
    fn forwarding_resolves_allowed_queries_and_never_sends_blocked_ones() {
        let (upstream, seen) = stub_upstream([93, 184, 216, 34]);
        let (eval, stop, client) = forwarding_guard(upstream);

        let resp = ask(
            &client,
            &build_dns_query(0x7001, "Docs.example.com", 1).unwrap(),
        );
        assert_eq!(resp[..2], [0x70, 0x01]);
        assert_eq!(resp[3] & 0x0F, 0);
        assert_eq!(resp[resp.len() - 4..], [93, 184, 216, 34]);
        assert_eq!(seen.lock().unwrap().len(), 1);

        let txt = build_dns_query(0x7002, "docs.example.com", 16).unwrap();
        assert_eq!(ask(&client, &txt)[3] & 0x0F, REFUSED);
        assert!(has_rule(&eval, "dns_type_not_forwarded"));

        let now = Utc::now();
        let vault = eval.policy().classify_host("vault.internal");
        assert!(eval.store().bind_client("s", "a", "loopback", now));
        eval.record_ingress_response("s", "a", &vault, "vault.internal", "GET", "/v1", now);
        let exfil = build_dns_query(3, "c2tfbGl2ZV85ZjhhN2I2YzVkNGUzZjJh.evil.example", 1).unwrap();
        assert_eq!(ask(&client, &exfil)[3] & 0x0F, REFUSED);
        assert!(has_rule(&eval, "dns_entropy_exfil"));

        assert_eq!(seen.lock().unwrap().len(), 1, "blocked queries stay local");
        stop.store(true, Ordering::Relaxed);
    }

    #[test]
    fn forwarding_blocks_external_names_that_resolve_to_private_addresses() {
        let (upstream, _) = stub_upstream([169, 254, 169, 254]);
        let (eval, stop, client) = forwarding_guard(upstream);

        let resp = ask(&client, &build_dns_query(1, "rebind.example", 1).unwrap());
        assert_eq!(resp[3] & 0x0F, REFUSED);
        assert_eq!(resp[6..8], [0, 0]);
        assert!(has_rule(&eval, "dns_private_ip_block"));

        // Port and bracket syntax has no meaning in a DNS name, so these belong to evil.test.
        for name in ["vault.internal:x.evil.test", "[vault.internal].evil.test"] {
            let resp = ask(&client, &build_dns_query(3, name, 1).unwrap());
            assert_eq!(resp[3] & 0x0F, REFUSED, "{name}");
        }

        // Classified internal origins are expected to use private addresses.
        let resp = ask(&client, &build_dns_query(2, "vault.internal", 1).unwrap());
        assert_eq!(resp[3] & 0x0F, 0);
        assert_eq!(resp[resp.len() - 4..], [169, 254, 169, 254]);
        stop.store(true, Ordering::Relaxed);
    }

    #[test]
    fn blocked_unlisted_names_never_reach_the_upstream() {
        let (upstream, seen) = stub_upstream([93, 184, 216, 34]);
        let mut policy = PolicyConfig::default();
        policy.origins.retain(|o| o.name == "public-github");
        policy.enforcement.block_unlisted_origins = true;
        let (eval, stop, client) = forwarding_guard_with(upstream, policy);

        // api.openai.com is in the default dns.allowlisted_domains, which does not list a site.
        for name in ["evil.example", "github.com.evil.example", "api.openai.com"] {
            let resp = ask(&client, &build_dns_query(1, name, 1).unwrap());
            assert_eq!(resp[3] & 0x0F, REFUSED, "{name}");
        }
        assert!(has_rule(&eval, "dns_unlisted_origin"));
        assert!(seen.lock().unwrap().is_empty());

        let resp = ask(&client, &build_dns_query(2, "GitHub.com", 1).unwrap());
        assert_eq!(resp[3] & 0x0F, 0);
        assert_eq!(seen.lock().unwrap().len(), 1);
        stop.store(true, Ordering::Relaxed);
    }

    #[test]
    fn slow_or_silent_upstreams_do_not_block_other_queries() {
        let (upstream, _) = stub_upstream([8, 8, 8, 8]);
        let (_eval, stop, client) = forwarding_guard(upstream);
        client
            .send(&build_dns_query(1, "slow.example", 1).unwrap())
            .unwrap();
        let resp = ask(&client, &build_dns_query(2, "fast.example", 1).unwrap());
        assert_eq!(resp[..2], [0, 2], "fast answer arrives first");
        stop.store(true, Ordering::Relaxed);

        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (_eval, stop, client) = forwarding_guard(silent.local_addr().unwrap());
        let resp = ask(&client, &build_dns_query(3, "docs.example.com", 1).unwrap());
        assert_eq!(resp[..2], [0, 3]);
        assert_eq!(resp[3] & 0x0F, SERVFAIL);
        stop.store(true, Ordering::Relaxed);
    }

    #[test]
    fn policy_rejects_unusable_upstreams() {
        for (upstream, ok) in [
            ("1.1.1.1", true),
            ("resolver.example", false),
            ("127.0.0.1:5353", false),
            ("1.1.1.1:0", false),
        ] {
            let mut policy = PolicyConfig::default();
            policy.dns.upstream = upstream.to_string();
            assert_eq!(policy.validate().is_ok(), ok, "{upstream}");
        }
    }
    use crate::policy::PolicyConfig;
    use crate::provenance::ProvenanceCodec;
    use crate::store::SessionStore;

    fn test_evaluator() -> Arc<Evaluator> {
        let policy = Arc::new(PolicyConfig::default());
        let codec =
            Arc::new(ProvenanceCodec::new(b"netdift-dns-unit-test-secret-key!", 8).expect("codec"));
        let store = SessionStore::new(120, 500);
        Arc::new(Evaluator::new(policy, codec, store))
    }

    #[test]
    fn per_client_dns_uses_client_floor_and_falls_back_to_high_water() {
        let eval = test_evaluator();
        let now = Utc::now();
        let store = eval.store();

        assert!(store.bind_client("sess-tainted", "agent", "loopback", now));
        let vault = eval.policy().classify_host("vault.internal");
        eval.record_ingress_response(
            "sess-tainted",
            "agent",
            &vault,
            "vault.internal",
            "GET",
            "/v1/secrets",
            now,
        );
        assert!(store.bind_client("sess-clean", "agent", "10.0.0.6", now));

        let q_exfil =
            build_dns_query(7, "c2tfbGl2ZV85ZjhhN2I2YzVkNGUzZjJh.exfil.evil.example", 16).unwrap();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();

        // Any loopback source maps to the tainted loopback floor.
        let out =
            evaluate_dns_query_from_client(&eval, ip("127.0.0.5"), "a", &q_exfil, now).unwrap();
        assert!(!out.allowed);
        assert_eq!(out.rule_id, "dns_entropy_exfil");

        // A known clean client is no longer penalized by another client's taint.
        let out =
            evaluate_dns_query_from_client(&eval, ip("10.0.0.6"), "a", &q_exfil, now).unwrap();
        assert!(out.allowed);

        // An unknown client falls back to the global high-water mark.
        let out =
            evaluate_dns_query_from_client(&eval, ip("10.0.0.7"), "a", &q_exfil, now).unwrap();
        assert!(!out.allowed);
        assert_eq!(out.rule_id, "dns_entropy_exfil");
    }
    #[test]
    fn shannon_entropy_matches_expected_bounds() {
        assert_eq!(shannon_entropy(""), 0.0);
        assert_eq!(shannon_entropy("aaaaaaaaaaaa"), 0.0);
        assert!((shannon_entropy("abababab") - 1.0).abs() < 1e-9);
        assert!((shannon_entropy("0123456789abcdef") - 4.0).abs() < 1e-9);
        assert!(shannon_entropy("c2tfbGl2ZV85ZjhhN2I2YzVkNGUzZjJh") > 4.0);
    }

    #[test]
    fn parse_and_build_dns_packets_and_reject_malformed_or_compression_pointers() {
        let pkt = build_dns_query(0xBEEF, "api.openai.com", 1).expect("build query");
        let parsed = parse_dns_query(&pkt).expect("parse query");
        assert_eq!(parsed.tx_id, 0xBEEF);
        assert_eq!(parsed.qname, "api.openai.com");
        assert_eq!(parsed.qtype, 1);
        assert_eq!(parsed.qclass, 1);

        // Truncated packet rejected
        assert!(parse_dns_query(&pkt[..8]).is_err());
        assert!(parse_dns_query(&pkt[..pkt.len() - 2]).is_err());

        // QDCOUNT != 1 rejected
        let mut qd2 = pkt.clone();
        qd2[5] = 2;
        assert!(parse_dns_query(&qd2).is_err());

        // Compression pointer inside query QNAME rejected cleanly
        let ptr_pkt = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C,
            0x00, 0x01, 0x00, 0x01,
        ];
        let err = parse_dns_query(&ptr_pkt).unwrap_err();
        assert!(err.contains("compression pointer"));

        // Response builder sets QR=1, copies RD, sets RCODE and optional A record
        let resp_ok = build_dns_response(&pkt, 0, Some([127, 0, 0, 1]));
        assert_eq!(&resp_ok[0..2], &[0xBE, 0xEF]);
        assert_eq!(resp_ok[2] & 0x81, 0x81); // QR=1, RD=1
        assert_eq!(resp_ok[3] & 0x0F, 0); // NOERROR
        assert_eq!(u16::from_be_bytes([resp_ok[6], resp_ok[7]]), 1); // ANCOUNT=1
        assert_eq!(&resp_ok[resp_ok.len() - 4..], &[127, 0, 0, 1]);

        let resp_refused = build_dns_response(&pkt, 5, None);
        assert_eq!(resp_refused[3] & 0x0F, 5); // REFUSED
        assert_eq!(u16::from_be_bytes([resp_refused[6], resp_refused[7]]), 0);
    }

    #[test]
    fn dns_guard_blocks_high_entropy_exfil_trifecta_and_high_water_wildcard() {
        let eval = test_evaluator();
        let now = Utc::now();

        let vault = eval.policy().classify_host("vault.internal");
        eval.record_ingress_response(
            "sess-dns",
            "agent-dns",
            &vault,
            "vault.internal",
            "GET",
            "/v1/secrets",
            now,
        );

        // Exact allowlisted domain allowed
        let q_allow = build_dns_query(1, "api.openai.com", 1).unwrap();
        let out_allow = evaluate_dns_query(&eval, "sess-dns", "agent-dns", &q_allow, now).unwrap();
        assert!(out_allow.allowed);
        assert_eq!(out_allow.rcode, 0);

        // Normal low-entropy external domain allowed while only Confidential
        let q_normal = build_dns_query(2, "docs.example.com", 1).unwrap();
        let out_normal =
            evaluate_dns_query(&eval, "sess-dns", "agent-dns", &q_normal, now).unwrap();
        assert!(out_normal.allowed);

        // High-entropy exfil subdomain blocked while Confidential
        let q_exfil =
            build_dns_query(3, "c2tfbGl2ZV85ZjhhN2I2YzVkNGUzZjJh.exfil.evil.example", 16).unwrap();
        let out_exfil = evaluate_dns_query(&eval, "sess-dns", "agent-dns", &q_exfil, now).unwrap();
        assert!(!out_exfil.allowed);
        assert_eq!(out_exfil.rcode, 5);
        assert_eq!(out_exfil.rule_id, "dns_entropy_exfil");

        // C5: Wildcard "*" and empty "" session IDs enforce global high_water_label!
        let out_star = evaluate_dns_query(&eval, "*", "agent-dns", &q_exfil, now).unwrap();
        assert!(!out_star.allowed);
        assert_eq!(out_star.rule_id, "dns_entropy_exfil");
        let out_empty = evaluate_dns_query(&eval, "", "agent-dns", &q_exfil, now).unwrap();
        assert!(!out_empty.allowed);

        // Add Untrusted taint -> Lethal Trifecta blocks even normal external domains
        let gh = eval.policy().classify_host("github.com");
        eval.record_ingress_response(
            "sess-dns",
            "agent-dns",
            &gh,
            "github.com",
            "GET",
            "/issues/1",
            now,
        );

        let out_tri = evaluate_dns_query(&eval, "sess-dns", "agent-dns", &q_normal, now).unwrap();
        assert!(!out_tri.allowed);
        assert_eq!(out_tri.rcode, 5);
        assert_eq!(out_tri.rule_id, "dns_trifecta_egress");

        // Internal allowlisted hostname with benign label still works in Lethal Trifecta
        let q_internal = build_dns_query(4, "vault.internal", 1).unwrap();
        let out_internal =
            evaluate_dns_query(&eval, "sess-dns", "agent-dns", &q_internal, now).unwrap();
        assert!(out_internal.allowed);
    }

    #[test]
    fn m1_multi_label_split_exfil_allowlisted_subdomain_and_qr1_silent_drop() {
        let eval = test_evaluator();
        let now = Utc::now();

        let vault = eval.policy().classify_host("vault.internal");
        eval.record_ingress_response(
            "sess-m1",
            "agent-m1",
            &vault,
            "vault.internal",
            "GET",
            "/v1/secrets",
            now,
        );

        // Multi-label 15-char split exfiltration (<16 per label, >=20 concatenated with high entropy)
        let q_split =
            build_dns_query(0x5555, "a1b2c3d4e5f6g7h.i8j9k0l1m2n3o4p.evil.example", 1).unwrap();
        let out_split = evaluate_dns_query(&eval, "sess-m1", "agent-m1", &q_split, now).unwrap();
        assert!(!out_split.allowed);
        assert_eq!(out_split.rcode, 5);
        assert_eq!(out_split.rule_id, "dns_entropy_exfil");

        // High-entropy subdomain of allowlisted domain MUST be refused while api.openai.com passes
        let q_allow_sub =
            build_dns_query(0x5556, "c2tfbGl2ZV85ZjhhN2I2YzVkNGUzZjJh.api.openai.com", 1).unwrap();
        let out_allow_sub =
            evaluate_dns_query(&eval, "sess-m1", "agent-m1", &q_allow_sub, now).unwrap();
        assert!(!out_allow_sub.allowed);
        assert_eq!(out_allow_sub.rcode, 5);
        assert_eq!(out_allow_sub.rule_id, "dns_entropy_exfil");

        let q_allow_exact = build_dns_query(0x5557, "api.openai.com", 1).unwrap();
        let out_exact =
            evaluate_dns_query(&eval, "sess-m1", "agent-m1", &q_allow_exact, now).unwrap();
        assert!(out_exact.allowed);

        // Coupled per-label check: long low-entropy label + short high-entropy label must NOT mix
        // (18-char low-entropy "aaaaaaaaaaaaaaaaaa" + 10-char "a1b2c3d4e5" -> concat has lowish entropy
        // when checked properly; verify individual high-entropy label < 16 doesn't combine with
        // separate long label's length!).
        let q_uncoupled =
            build_dns_query(0x5558, "aaaaaaaaaaaaaaaaaa.z9x8c7v6.example.com", 1).unwrap();
        let out_uncoupled =
            evaluate_dns_query(&eval, "sess-m1", "agent-m1", &q_uncoupled, now).unwrap();
        assert!(out_uncoupled.allowed);

        // Loopback UDP server silently drops QR=1 response packets and <12 byte runts!
        let stop = Arc::new(AtomicBool::new(false));
        let (addr, handle) = spawn_dns_server(
            "127.0.0.1:0",
            eval.clone(),
            "sess-m1".to_string(),
            "agent-m1".to_string(),
            stop.clone(),
        )
        .expect("spawn dns server");

        let client = UdpSocket::bind("127.0.0.1:0").expect("bind client");
        client
            .set_read_timeout(Some(Duration::from_millis(200)))
            .expect("short timeout");

        let qr1_pkt = build_dns_response(&q_allow_exact, 0, Some([127, 0, 0, 1]));
        client.send_to(&qr1_pkt, addr).expect("send QR=1");
        let mut buf = [0u8; 512];
        assert!(
            client.recv_from(&mut buf).is_err(),
            "QR=1 response packet must be silently dropped"
        );

        client.send_to(&[1, 2, 3, 4], addr).expect("send runt");
        assert!(
            client.recv_from(&mut buf).is_err(),
            "runt <12 byte packet must be silently dropped"
        );

        // Malformed query (n >= 12, QR=0, QDCOUNT=0) receives 12-byte header-only FORMERR (QDCOUNT=0)
        client
            .send_to(
                &[0x33, 0x33, 0x01, 0x00, 0x00, 0x00, 0, 0, 0, 0, 0, 0],
                addr,
            )
            .expect("send malformed");
        let (n, _) = client.recv_from(&mut buf).expect("recv formerr");
        assert_eq!(n, 12);
        assert_eq!(&buf[0..2], &[0x33, 0x33]);
        assert_eq!(buf[3] & 0x0F, 1); // FORMERR
        assert_eq!(u16::from_be_bytes([buf[4], buf[5]]), 0); // QDCOUNT=0

        stop.store(true, Ordering::Relaxed);
        handle.join().expect("dns server joined");
    }

    #[test]
    fn loopback_udp_dns_server_enforces_and_shuts_down_cleanly() {
        let eval = test_evaluator();
        let now = Utc::now();

        let vault = eval.policy().classify_host("vault.internal");
        eval.record_ingress_response(
            "sess-udp",
            "agent-udp",
            &vault,
            "vault.internal",
            "GET",
            "/v1/secrets",
            now,
        );

        let stop = Arc::new(AtomicBool::new(false));
        let (addr, handle) = spawn_dns_server(
            "127.0.0.1:0",
            eval.clone(),
            "sess-udp".to_string(),
            "agent-udp".to_string(),
            stop.clone(),
        )
        .expect("spawn dns server");

        let client = UdpSocket::bind("127.0.0.1:0").expect("bind client");
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("client timeout");

        let q_ok = build_dns_query(0x1111, "api.openai.com", 1).unwrap();
        client.send_to(&q_ok, addr).expect("send ok query");
        let mut buf = [0u8; 512];
        let (n, _) = client.recv_from(&mut buf).expect("recv ok resp");
        assert_eq!(&buf[0..2], &[0x11, 0x11]);
        assert_eq!(buf[3] & 0x0F, 0);
        assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 1);
        assert_eq!(&buf[n - 4..n], &[127, 0, 0, 1]);

        let q_bad =
            build_dns_query(0x2222, "a1b2c3d4e5f6g7h8i9j0k1l2m3n4.evil.example", 1).unwrap();
        client.send_to(&q_bad, addr).expect("send bad query");
        let (_n, _) = client.recv_from(&mut buf).expect("recv bad resp");
        assert_eq!(&buf[0..2], &[0x22, 0x22]);
        assert_eq!(buf[3] & 0x0F, 5);
        assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 0);

        stop.store(true, Ordering::Relaxed);
        handle.join().expect("dns server joined cleanly");
    }

    fn query_with_raw_label(label: &[u8], suffix: &str) -> Vec<u8> {
        let base = build_dns_query(0x6666, suffix, 1).unwrap();
        let mut pkt = base[..DNS_HEADER_LEN].to_vec();
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label);
        pkt.extend_from_slice(&base[DNS_HEADER_LEN..]);
        pkt
    }

    #[test]
    fn fuzz_crash_seeds_keep_qname_within_rfc_1035_limit() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/dns_query");
        for name in ["non_utf8_qname_a", "non_utf8_qname_b"] {
            let pkt = std::fs::read(dir.join(name)).expect("read seed");
            let parsed = parse_dns_query(&pkt).expect("seed parses");
            assert!(
                parsed.qname.len() <= MAX_DNS_WIRE_NAME_LEN,
                "{name}: {}",
                parsed.qname.len()
            );
        }
    }

    #[test]
    fn dns_guard_measures_entropy_of_raw_non_utf8_label_bytes() {
        let eval = test_evaluator();
        let now = Utc::now();
        let vault = eval.policy().classify_host("vault.internal");
        eval.record_ingress_response(
            "sess-raw",
            "agent-raw",
            &vault,
            "vault.internal",
            "GET",
            "/v1/secrets",
            now,
        );

        let secret: Vec<u8> = (0x80..0xA0).collect();
        for suffix in ["evil.example", "api.openai.com"] {
            let pkt = query_with_raw_label(&secret, suffix);
            let out = evaluate_dns_query(&eval, "sess-raw", "agent-raw", &pkt, now).unwrap();
            assert!(!out.allowed, "{suffix}: {}", out.rule_id);
            assert_eq!(out.rule_id, "dns_entropy_exfil");
            assert_eq!(out.query.max_label_entropy, 5.0);
        }

        // Split across labels that are each too short for the per-label check.
        let split = query_with_raw_label(&secret[..12], "evil.example");
        let mut pkt = split[..DNS_HEADER_LEN].to_vec();
        pkt.push(12);
        pkt.extend_from_slice(&secret[12..24]);
        pkt.extend_from_slice(&split[DNS_HEADER_LEN..]);
        let out = evaluate_dns_query(&eval, "sess-raw", "agent-raw", &pkt, now).unwrap();
        assert!(!out.allowed);
        assert_eq!(out.rule_id, "dns_entropy_exfil");

        // Valid UTF-8 labels keep their text.
        let utf8 = query_with_raw_label("bücher".as_bytes(), "example.com");
        assert_eq!(parse_dns_query(&utf8).unwrap().qname, "bücher.example.com");
    }

    #[test]
    fn dns_guard_blocks_oversized_labels_and_parser_rejects_response_packets() {
        let eval = test_evaluator();
        let now = Utc::now();

        let vault = eval.policy().classify_host("vault.internal");
        eval.record_ingress_response(
            "sess-len",
            "agent-len",
            &vault,
            "vault.internal",
            "GET",
            "/v1/secrets",
            now,
        );

        let long_label = "a".repeat(40);
        let q_long = build_dns_query(0x4444, &format!("{long_label}.evil.example"), 1).unwrap();
        let out = evaluate_dns_query(&eval, "sess-len", "agent-len", &q_long, now).unwrap();
        assert!(!out.allowed);
        assert_eq!(out.rcode, 5);
        assert_eq!(out.rule_id, "dns_entropy_exfil");

        let resp_pkt = build_dns_response(&q_long, 0, Some([127, 0, 0, 1]));
        assert!(parse_dns_query(&resp_pkt).is_err());
    }
}
