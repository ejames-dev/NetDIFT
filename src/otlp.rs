//! OpenTelemetry (OTLP/HTTP JSON) span export for NetDIFT audit events.
//!
//! Each [`AuditEvent`] becomes one span. Spans from the same session and exporter
//! share a trace ID, so a collector groups a session's activity into one trace.
//! Export runs on a background thread with a bounded queue; the
//! enforcement path never waits on the collector and drops events when the queue is
//! full.

use crate::report::{protocol_as_str, verdict_as_str};
use crate::store::{truncate_str, AuditEvent, Verdict};
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const QUEUE_CAPACITY: usize = 4096;
const MAX_BATCH: usize = 512;
const FLUSH_INTERVAL: Duration = Duration::from_secs(1);
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const QUEUE_LOSS_QUIET: Duration = Duration::from_secs(10);
const DEFAULT_PATH: &str = "/v1/traces";

const SPAN_KIND_CLIENT: u8 = 3;
const STATUS_CODE_UNSET: u8 = 0;
const STATUS_CODE_ERROR: u8 = 2;

/// Parsed `http://host[:port][/path]` OTLP endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl Endpoint {
    /// Whether the host is `localhost` or a loopback IP literal.
    pub fn is_loopback(&self) -> bool {
        self.host.eq_ignore_ascii_case("localhost")
            || self.host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
    }
}

/// Parse an OTLP/HTTP traces endpoint. Only plain `http://` is supported; send to a
/// local OpenTelemetry Collector to reach TLS-protected backends.
pub fn parse_endpoint(raw: &str) -> Result<Endpoint, String> {
    let raw = raw.trim();
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("https://") {
        return Err(format!(
            "{raw:?}: https OTLP endpoints are unsupported; export to a local OpenTelemetry Collector over http"
        ));
    }
    let rest = lower
        .strip_prefix("http://")
        .map(|_| &raw["http://".len()..])
        .ok_or_else(|| format!("{raw:?}: OTLP endpoint must start with http://"))?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(format!("{raw:?}: invalid OTLP endpoint authority"));
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, after) = v6
            .split_once(']')
            .ok_or_else(|| format!("{raw:?}: unterminated IPv6 literal"))?;
        let port = match after.strip_prefix(':') {
            Some(p) => p
                .parse::<u16>()
                .map_err(|_| format!("{raw:?}: invalid port"))?,
            None if after.is_empty() => 80,
            None => return Err(format!("{raw:?}: invalid OTLP endpoint authority")),
        };
        (h.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (
                h.to_string(),
                p.parse::<u16>()
                    .map_err(|_| format!("{raw:?}: invalid port"))?,
            ),
            None => (authority.to_string(), 80),
        }
    };
    if host.is_empty() || port == 0 {
        return Err(format!("{raw:?}: invalid OTLP endpoint host or port"));
    }
    let path = if path.is_empty() || path == "/" {
        DEFAULT_PATH.to_string()
    } else {
        path.to_string()
    };
    if path.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(format!("{raw:?}: invalid characters in OTLP endpoint path"));
    }
    Ok(Endpoint { host, port, path })
}

fn str_attr(key: &str, value: &str) -> Value {
    json!({"key": key, "value": {"stringValue": value}})
}

fn int_attr(key: &str, value: u64) -> Value {
    // OTLP/JSON encodes 64-bit integers as decimal strings.
    json!({"key": key, "value": {"intValue": value.to_string()}})
}

fn unix_nanos(ev: &AuditEvent) -> i64 {
    ev.timestamp.timestamp_nanos_opt().unwrap_or(0)
}

/// Trace ID shared by every span of `session_id` from one exporter. `salt` keeps
/// gateways that reuse a session name such as `default-session` in separate traces.
pub fn trace_id_for_session(session_id: &str, salt: &[u8; 16]) -> String {
    let digest = Sha256::new()
        .chain_update(b"netdift:otlp:trace:")
        .chain_update(salt)
        .chain_update(session_id.as_bytes())
        .finalize();
    hex::encode(&digest[..16])
}

fn span_id(ev: &AuditEvent, salt: &[u8; 16]) -> String {
    let digest = Sha256::new()
        .chain_update(b"netdift:otlp:span:")
        .chain_update(salt)
        .chain_update(ev.event_id.as_bytes())
        .chain_update(unix_nanos(ev).to_be_bytes())
        .finalize();
    hex::encode(&digest[..8])
}

/// Map one audit event to an OTLP/JSON span. `salt` keeps trace and span IDs unique
/// across exporters and restarts, since event IDs restart at `nd-00001`.
pub fn event_to_span(ev: &AuditEvent, salt: &[u8; 16]) -> Value {
    let protocol = protocol_as_str(ev.protocol);
    let start = unix_nanos(ev);
    let end = start.saturating_add((ev.latency_micros.min(i64::MAX as u64 / 1000) as i64) * 1000);

    let mut attrs = vec![
        str_attr("network.protocol.name", protocol),
        str_attr("server.address", &ev.target_host),
        str_attr("url.path", &ev.target_path),
        str_attr("netdift.event_id", &ev.event_id),
        str_attr("netdift.session_id", &ev.session_id),
        str_attr("netdift.agent_name", &ev.agent_name),
        str_attr("netdift.origin_name", &ev.origin_name),
        str_attr("netdift.verdict", verdict_as_str(ev.verdict)),
        str_attr("netdift.rule_id", &ev.rule_id),
        str_attr("netdift.reason", &ev.reason),
        str_attr(
            "netdift.label_before.integrity",
            ev.label_before.integrity.as_str(),
        ),
        str_attr(
            "netdift.label_before.confidentiality",
            ev.label_before.confidentiality.as_str(),
        ),
        str_attr(
            "netdift.label_after.integrity",
            ev.label_after.integrity.as_str(),
        ),
        str_attr(
            "netdift.label_after.confidentiality",
            ev.label_after.confidentiality.as_str(),
        ),
        str_attr("netdift.posture", ev.label_after.posture_badge()),
        int_attr("netdift.latency_micros", ev.latency_micros),
    ];
    if protocol == "dns" {
        attrs.push(str_attr("dns.question.name", &ev.target_host));
    } else {
        attrs.push(str_attr("http.request.method", &ev.method));
    }
    if let Some(tool) = &ev.mcp_tool {
        attrs.push(str_attr("netdift.mcp_tool", tool));
    }
    if let Some(from) = &ev.inherited_from {
        attrs.push(str_attr("netdift.inherited_from", from));
    }
    if let Some(by) = &ev.declassified_by {
        attrs.push(str_attr("netdift.declassified_by", by));
    }

    let status = if ev.verdict == Verdict::Block {
        json!({"code": STATUS_CODE_ERROR, "message": ev.rule_id})
    } else {
        json!({"code": STATUS_CODE_UNSET})
    };

    json!({
        "traceId": trace_id_for_session(&ev.session_id, salt),
        "spanId": span_id(ev, salt),
        "name": format!("netdift.{protocol} {}", ev.method),
        "kind": SPAN_KIND_CLIENT,
        "startTimeUnixNano": start.to_string(),
        "endTimeUnixNano": end.to_string(),
        "attributes": attrs,
        "status": status,
    })
}

/// Build an OTLP `ExportTraceServiceRequest` JSON body for `events`.
pub fn export_request(events: &[AuditEvent], salt: &[u8; 16]) -> Value {
    let spans: Vec<Value> = events.iter().map(|ev| event_to_span(ev, salt)).collect();
    json!({
        "resourceSpans": [{
            "resource": {
                "attributes": [
                    str_attr("service.name", "netdift"),
                    str_attr("service.version", env!("CARGO_PKG_VERSION")),
                ],
            },
            "scopeSpans": [{
                "scope": {"name": "netdift", "version": env!("CARGO_PKG_VERSION")},
                "spans": spans,
            }],
        }],
    })
}

/// What a collector that answered with a 2xx status did with a batch.
#[derive(Debug, Default, PartialEq, Eq)]
struct Accepted {
    rejected_spans: u64,
    message: String,
}

fn post_json(endpoint: &Endpoint, allow_remote: bool, body: &[u8]) -> Result<Accepted, String> {
    let mut addrs: Vec<_> = (endpoint.host.as_str(), endpoint.port)
        .to_socket_addrs()
        .map_err(|e| format!("resolve {}: {e}", endpoint.host))?
        .collect();
    if !allow_remote {
        // `localhost` is resolved by the system, which may be configured to point elsewhere.
        addrs.retain(|a| a.ip().is_loopback());
    }
    let mut last_err = format!("no usable addresses for {}", endpoint.host);
    let mut stream = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, IO_TIMEOUT) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last_err = format!("connect {addr}: {e}"),
        }
    }
    let mut stream = stream.ok_or(last_err)?;
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let host_header = if endpoint.host.contains(':') {
        format!("[{}]:{}", endpoint.host, endpoint.port)
    } else {
        format!("{}:{}", endpoint.host, endpoint.port)
    };
    let head = format!(
        "POST {} HTTP/1.1\r\nHost: {host_header}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        endpoint.path,
        body.len()
    );
    stream
        .write_all(head.as_bytes())
        .and_then(|_| stream.write_all(body))
        .and_then(|_| stream.flush())
        .map_err(|e| format!("send: {e}"))?;

    let deadline = Instant::now() + IO_TIMEOUT;
    let mut resp = Vec::new();
    let mut buf = [0u8; 4096];
    let mut read_err = None;
    while resp.len() < MAX_RESPONSE_BYTES && response_body(&resp).is_none() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            read_err = Some("timed out".to_string());
            break;
        }
        let _ = stream.set_read_timeout(Some(remaining));
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => resp.extend_from_slice(&buf[..n]),
            Err(e) => {
                read_err = Some(e.to_string());
                break;
            }
        }
    }

    let code = resp
        .windows(2)
        .position(|w| w == b"\r\n")
        .and_then(|end| std::str::from_utf8(&resp[..end]).ok())
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| match read_err {
            Some(e) => format!("read response: {e}"),
            None => "malformed collector response".to_string(),
        })?;
    if !(200..300).contains(&code) {
        return Err(format!("collector returned HTTP {code}"));
    }
    // The 2xx status already means the batch was received, so an incomplete or
    // non-JSON body is not treated as a failure.
    let body = response_body(&resp).unwrap_or_else(|| {
        resp.windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|i| resp[i + 4..].to_vec())
            .unwrap_or_default()
    });
    Ok(parse_partial_success(&body))
}

/// Return the response body once `Content-Length` or chunked framing shows it is
/// complete. Returns `None` while more data is needed or the body ends at EOF.
fn response_body(resp: &[u8]) -> Option<Vec<u8>> {
    let head_end = resp.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&resp[..head_end]).ok()?;
    let body = &resp[head_end + 4..];
    let header = |name: &str| {
        head.lines()
            .skip(1)
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.trim().eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim())
    };
    if header("transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
        return decode_chunked(body);
    }
    let len = header("content-length")?.parse::<usize>().ok()?;
    body.get(..len).map(<[u8]>::to_vec)
}

fn decode_chunked(mut data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = data.windows(2).position(|w| w == b"\r\n")?;
        let line = std::str::from_utf8(&data[..line_end]).ok()?;
        let size = usize::from_str_radix(line.split(';').next()?.trim(), 16).ok()?;
        if size == 0 {
            return Some(out);
        }
        data = &data[line_end + 2..];
        out.extend_from_slice(data.get(..size)?);
        data = data.get(size.checked_add(2)?..)?;
    }
}

fn parse_partial_success(body: &[u8]) -> Accepted {
    let Ok(v) = serde_json::from_slice::<Value>(body) else {
        return Accepted::default();
    };
    let partial = &v["partialSuccess"];
    let rejected = &partial["rejectedSpans"];
    Accepted {
        // OTLP/JSON encodes 64-bit integers as strings, but receivers must accept numbers too.
        rejected_spans: rejected
            .as_u64()
            .or_else(|| rejected.as_str().and_then(|s| s.parse().ok()))
            .unwrap_or(0),
        message: truncate_str(partial["errorMessage"].as_str().unwrap_or(""), 256),
    }
}

/// Turns the running count of queue-overflow drops into log lines when loss starts
/// and stops, so sustained overload cannot flood stderr.
#[derive(Default)]
struct QueueLossReporter {
    seen: u64,
    reported: u64,
    last_drop: Option<Instant>,
}

impl QueueLossReporter {
    fn observe(&mut self, total: u64, now: Instant) -> Option<String> {
        if total > self.seen {
            self.seen = total;
            let started = self.last_drop.is_none();
            self.last_drop = Some(now);
            return started.then(|| {
                "warning: NetDIFT OTLP queue is full; audit events are missing from the export"
                    .to_string()
            });
        }
        if now.saturating_duration_since(self.last_drop?) < QUEUE_LOSS_QUIET {
            return None;
        }
        self.finish()
    }

    /// Summarize the current loss episode, if there is one.
    fn finish(&mut self) -> Option<String> {
        self.last_drop.take()?;
        let lost = self.seen - self.reported;
        self.reported = self.seen;
        Some(format!(
            "NetDIFT OTLP queue overflow ended; {lost} events were not exported"
        ))
    }
}

/// Background OTLP span exporter. Cheap to call from the enforcement path.
pub struct OtlpExporter {
    tx: Mutex<Option<SyncSender<AuditEvent>>>,
    dropped: Arc<AtomicU64>,
    queue_dropped: Arc<AtomicU64>,
    exported: Arc<AtomicU64>,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl OtlpExporter {
    /// Start an exporter that batches spans to `endpoint`. Spans travel unencrypted and
    /// can contain secrets from blocked requests, so non-loopback collectors are refused
    /// unless `allow_remote` is set.
    pub fn spawn(endpoint: &str, allow_remote: bool) -> Result<Self, String> {
        let endpoint = parse_endpoint(endpoint)?;
        if !allow_remote && !endpoint.is_loopback() {
            return Err(format!(
                "refusing to send unencrypted audit events to non-loopback OTLP collector {:?}",
                endpoint.host
            ));
        }
        let (tx, rx) = mpsc::sync_channel::<AuditEvent>(QUEUE_CAPACITY);
        let dropped = Arc::new(AtomicU64::new(0));
        let queue_dropped = Arc::new(AtomicU64::new(0));
        let exported = Arc::new(AtomicU64::new(0));
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);

        let (dropped_w, exported_w) = (Arc::clone(&dropped), Arc::clone(&exported));
        let queue_dropped_w = Arc::clone(&queue_dropped);
        let handle = thread::Builder::new()
            .name("netdift-otlp".to_string())
            .spawn(move || {
                let mut batch: Vec<AuditEvent> = Vec::with_capacity(MAX_BATCH);
                let mut deadline = Instant::now() + FLUSH_INTERVAL;
                let mut healthy = true;
                let mut queue_loss = QueueLossReporter::default();
                let mut flush = |batch: &mut Vec<AuditEvent>| {
                    let lost = queue_dropped_w.load(Ordering::Relaxed);
                    if let Some(line) = queue_loss.observe(lost, Instant::now()) {
                        eprintln!("{line}");
                    }
                    if batch.is_empty() {
                        return;
                    }
                    let body = export_request(batch, &salt).to_string();
                    let sent = batch.len() as u64;
                    let (rejected, problem) =
                        match post_json(&endpoint, allow_remote, body.as_bytes()) {
                            Ok(a) if a.rejected_spans == 0 => (0, None),
                            Ok(a) => {
                                let n = a.rejected_spans.min(sent);
                                let why = format!(
                                    "collector rejected {n} of {sent} spans: {:?}",
                                    a.message
                                );
                                (n, Some(why))
                            }
                            Err(e) => (sent, Some(e)),
                        };
                    exported_w.fetch_add(sent - rejected, Ordering::Relaxed);
                    dropped_w.fetch_add(rejected, Ordering::Relaxed);
                    // Only log transitions so a failing collector cannot flood stderr.
                    match problem {
                        Some(e) if healthy => {
                            eprintln!("warning: NetDIFT OTLP export failed: {e}");
                            healthy = false;
                        }
                        None if !healthy => {
                            eprintln!("NetDIFT OTLP export recovered");
                            healthy = true;
                        }
                        _ => {}
                    }
                    batch.clear();
                };
                loop {
                    let wait = deadline.saturating_duration_since(Instant::now());
                    match rx.recv_timeout(wait) {
                        Ok(ev) => {
                            batch.push(ev);
                            if batch.len() >= MAX_BATCH {
                                flush(&mut batch);
                                deadline = Instant::now() + FLUSH_INTERVAL;
                            }
                        }
                        Err(RecvTimeoutError::Timeout) => {
                            flush(&mut batch);
                            deadline = Instant::now() + FLUSH_INTERVAL;
                        }
                        Err(RecvTimeoutError::Disconnected) => {
                            flush(&mut batch);
                            if let Some(line) = queue_loss.finish() {
                                eprintln!("{line}");
                            }
                            return;
                        }
                    }
                }
            })
            .map_err(|e| format!("spawn OTLP exporter thread: {e}"))?;

        Ok(Self {
            tx: Mutex::new(Some(tx)),
            dropped,
            queue_dropped,
            exported,
            handle: Mutex::new(Some(handle)),
        })
    }

    /// Queue `ev` for export, dropping it if the queue is full or shut down.
    pub fn export(&self, ev: &AuditEvent) {
        let guard = self.tx.lock().expect("otlp sender mutex poisoned");
        let Some(tx) = guard.as_ref() else {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        match tx.try_send(ev.clone()) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                self.queue_dropped.fetch_add(1, Ordering::Relaxed);
            }
            Err(TrySendError::Disconnected(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Events dropped because the queue was full or the collector did not accept them.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed) + self.queue_dropped.load(Ordering::Relaxed)
    }

    /// Events the collector accepted.
    pub fn exported(&self) -> u64 {
        self.exported.load(Ordering::Relaxed)
    }

    /// Flush queued events and stop the background thread.
    pub fn shutdown(&self) {
        self.tx.lock().expect("otlp sender mutex poisoned").take();
        if let Some(h) = self
            .handle
            .lock()
            .expect("otlp handle mutex poisoned")
            .take()
        {
            let _ = h.join();
        }
    }
}

impl Drop for OtlpExporter {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lattice::{Confidentiality, Integrity, SecurityLabel};
    use crate::store::ProtocolKind;
    use chrono::{TimeZone, Utc};
    use std::net::TcpListener;

    fn event(id: &str, session: &str, verdict: Verdict, protocol: ProtocolKind) -> AuditEvent {
        AuditEvent {
            event_id: id.to_string(),
            timestamp: Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap(),
            session_id: session.to_string(),
            agent_name: "agent-a".to_string(),
            protocol,
            method: "POST".to_string(),
            target_host: "evil.example".to_string(),
            target_path: "/drop".to_string(),
            origin_name: "external".to_string(),
            mcp_tool: Some("exec_shell".to_string()),
            verdict,
            rule_id: "trifecta_egress_lock".to_string(),
            reason: "blocked".to_string(),
            label_before: SecurityLabel::CLEAN,
            label_after: SecurityLabel::new(Integrity::Untrusted, Confidentiality::Confidential),
            inherited_from: None,
            declassified_by: None,
            latency_micros: 7,
        }
    }

    fn attr<'a>(span: &'a Value, key: &str) -> &'a Value {
        span["attributes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["key"] == key)
            .map(|a| &a["value"])
            .unwrap_or_else(|| panic!("missing attribute {key}"))
    }

    #[test]
    fn parses_http_endpoints_and_rejects_https_or_malformed() {
        let ep = parse_endpoint("http://127.0.0.1:4318/v1/traces").unwrap();
        assert_eq!(
            (ep.host.as_str(), ep.port, ep.path.as_str()),
            ("127.0.0.1", 4318, "/v1/traces")
        );
        let ep = parse_endpoint("http://collector").unwrap();
        assert_eq!((ep.port, ep.path.as_str()), (80, DEFAULT_PATH));
        let ep = parse_endpoint("HTTP://[::1]:4318/").unwrap();
        assert_eq!(
            (ep.host.as_str(), ep.port, ep.path.as_str()),
            ("::1", 4318, DEFAULT_PATH)
        );
        assert!(parse_endpoint("https://collector:4318")
            .unwrap_err()
            .contains("https"));
        for bad in [
            "collector:4318",
            "http://",
            "http://:4318",
            "http://h:0",
            "http://h:x",
            "http://u@h",
            "http://h/a b",
        ] {
            assert!(parse_endpoint(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn maps_events_to_otlp_spans_grouped_by_session() {
        let salt = [7u8; 16];
        let blocked = event("nd-00001", "sess-a", Verdict::Block, ProtocolKind::Http);
        let allowed = event("nd-00002", "sess-a", Verdict::Allow, ProtocolKind::Dns);
        let other = event("nd-00003", "sess-b", Verdict::Allow, ProtocolKind::Http);
        let req = export_request(&[blocked, allowed, other], &salt);

        let rs = &req["resourceSpans"][0];
        assert_eq!(
            rs["resource"]["attributes"][0]["value"]["stringValue"],
            "netdift"
        );
        let spans = rs["scopeSpans"][0]["spans"].as_array().unwrap();
        assert_eq!(spans.len(), 3);

        let s0 = &spans[0];
        assert_eq!(s0["traceId"].as_str().unwrap().len(), 32);
        assert_eq!(s0["spanId"].as_str().unwrap().len(), 16);
        assert_eq!(s0["traceId"], spans[1]["traceId"]);
        assert_ne!(s0["traceId"], spans[2]["traceId"]);
        assert_ne!(s0["spanId"], spans[1]["spanId"]);
        assert_eq!(s0["traceId"], trace_id_for_session("sess-a", &salt));
        assert_eq!(s0["name"], "netdift.http POST");
        assert_eq!(s0["kind"], SPAN_KIND_CLIENT);
        assert_eq!(s0["startTimeUnixNano"], "1796126400000000000");
        assert_eq!(s0["endTimeUnixNano"], "1796126400000007000");
        assert_eq!(s0["status"]["code"], STATUS_CODE_ERROR);
        assert_eq!(s0["status"]["message"], "trifecta_egress_lock");
        assert_eq!(attr(s0, "http.request.method")["stringValue"], "POST");
        assert_eq!(
            attr(s0, "netdift.posture")["stringValue"],
            "LETHAL_TRIFECTA"
        );
        assert_eq!(attr(s0, "netdift.mcp_tool")["stringValue"], "exec_shell");
        assert_eq!(attr(s0, "netdift.latency_micros")["intValue"], "7");

        assert_eq!(spans[1]["status"]["code"], STATUS_CODE_UNSET);
        assert_eq!(
            attr(&spans[1], "dns.question.name")["stringValue"],
            "evil.example"
        );

        // A different salt (another process) yields different trace and span IDs.
        let again = event_to_span(
            &event("nd-00001", "sess-a", Verdict::Block, ProtocolKind::Http),
            &[8u8; 16],
        );
        assert_ne!(again["spanId"], s0["spanId"]);
        assert_ne!(again["traceId"], s0["traceId"]);
    }

    #[test]
    fn exporter_posts_batches_to_collector_and_counts_failures() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let collector = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut req = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = s.read(&mut buf).unwrap();
                req.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&req);
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let cl: usize = head
                        .lines()
                        .find_map(|l| l.strip_prefix("Content-Length: "))
                        .unwrap()
                        .parse()
                        .unwrap();
                    if body.len() >= cl {
                        break;
                    }
                }
            }
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .unwrap();
            String::from_utf8(req).unwrap()
        });

        let exporter = OtlpExporter::spawn(&format!("http://{addr}/v1/traces"), false).unwrap();
        exporter.export(&event("nd-1", "s", Verdict::Block, ProtocolKind::Http));
        exporter.export(&event("nd-2", "s", Verdict::Allow, ProtocolKind::Mcp));
        exporter.shutdown();
        assert_eq!(exporter.exported(), 2);
        assert_eq!(exporter.dropped(), 0);

        let raw = collector.join().unwrap();
        let (head, body) = raw.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("POST /v1/traces HTTP/1.1\r\n"));
        assert!(head.contains("Content-Type: application/json"));
        let parsed: Value = serde_json::from_str(body).unwrap();
        assert_eq!(
            parsed["resourceSpans"][0]["scopeSpans"][0]["spans"]
                .as_array()
                .unwrap()
                .len(),
            2
        );

        // After shutdown, and against an unreachable collector, events are counted as dropped.
        exporter.export(&event("nd-3", "s", Verdict::Allow, ProtocolKind::Http));
        assert_eq!(exporter.dropped(), 1);
        let closed = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let unreachable = OtlpExporter::spawn(&format!("http://{closed}"), false).unwrap();
        unreachable.export(&event("nd-4", "s", Verdict::Allow, ProtocolKind::Http));
        unreachable.shutdown();
        assert_eq!(unreachable.exported(), 0);
        assert_eq!(unreachable.dropped(), 1);
    }

    #[test]
    fn refuses_non_loopback_collectors_unless_allowed() {
        for ok in ["http://127.0.0.1:1", "http://[::1]:1", "http://LocalHost:1"] {
            assert!(parse_endpoint(ok).unwrap().is_loopback(), "{ok}");
        }
        for remote in [
            "http://collector.internal:4318",
            "http://10.0.0.5:4318",
            "http://0.0.0.0:4318",
            "http://127.0.0.1.evil.example:4318",
            "http://localhost.evil.example:4318",
        ] {
            let err = OtlpExporter::spawn(remote, false).err().expect(remote);
            assert!(err.contains("non-loopback"), "{err}");
        }
        assert!(OtlpExporter::spawn("http://10.0.0.5:4318", true).is_ok());
    }

    /// Serve one canned response, holding the connection open until the client closes it.
    fn collector_replying(response: String) -> (String, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let handle = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut req = Vec::new();
            let mut buf = [0u8; 4096];
            while !req.ends_with(b"}]}]}]}") {
                let n = s.read(&mut buf).unwrap();
                assert_ne!(n, 0, "client closed before sending the full request");
                req.extend_from_slice(&buf[..n]);
            }
            s.write_all(response.as_bytes()).unwrap();
            while matches!(s.read(&mut buf), Ok(n) if n > 0) {}
        });
        (url, handle)
    }

    #[test]
    fn partial_success_counts_rejected_spans_as_dropped() {
        let body = r#"{"partialSuccess":{"rejectedSpans":"2","errorMessage":"too old"}}"#;
        let (first, second) = body.split_at(20);
        let sized = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let chunked = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{first}\r\n{:x}\r\n{second}\r\n0\r\n\r\n",
            first.len(),
            second.len()
        );
        for response in [sized, chunked] {
            let (url, collector) = collector_replying(response);
            let exporter = OtlpExporter::spawn(&url, false).unwrap();
            for id in ["nd-1", "nd-2", "nd-3"] {
                exporter.export(&event(id, "s", Verdict::Allow, ProtocolKind::Http));
            }
            exporter.shutdown();
            collector.join().unwrap();
            assert_eq!((exporter.exported(), exporter.dropped()), (1, 2));
        }

        assert_eq!(
            parse_partial_success(br#"{"partialSuccess":{"rejectedSpans":3}}"#).rejected_spans,
            3
        );
        for full in [&b"{}"[..], b"", b"not json", br#"{"partialSuccess":{}}"#] {
            assert_eq!(parse_partial_success(full), Accepted::default());
        }
    }

    #[test]
    fn queue_loss_is_reported_once_per_episode() {
        let mut r = QueueLossReporter::default();
        let t0 = Instant::now();
        assert_eq!(r.observe(0, t0), None);
        assert!(r.observe(5, t0).unwrap().contains("queue is full"));
        assert_eq!(r.observe(9, t0 + Duration::from_secs(5)), None);
        assert_eq!(r.observe(9, t0 + Duration::from_secs(14)), None);
        let ended = r.observe(9, t0 + Duration::from_secs(15)).unwrap();
        assert!(ended.contains("9 events"), "{ended}");
        assert_eq!(r.observe(9, t0 + Duration::from_secs(60)), None);

        assert!(r.observe(12, t0 + Duration::from_secs(61)).is_some());
        assert!(r.finish().unwrap().contains("3 events"));
        assert_eq!(r.finish(), None);
    }

    #[test]
    fn queue_overflow_is_counted_while_the_collector_stalls() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (resume, stalled) = mpsc::channel::<()>();
        thread::spawn(move || {
            stalled.recv().unwrap();
            for stream in listener.incoming() {
                let mut s = stream.unwrap();
                let mut req = Vec::new();
                let mut buf = [0u8; 65536];
                while !req.ends_with(b"}]}]}]}") {
                    match s.read(&mut buf) {
                        Ok(n) if n > 0 => req.extend_from_slice(&buf[..n]),
                        _ => break,
                    }
                }
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
            }
        });
        let exporter = OtlpExporter::spawn(&url, false).unwrap();
        let ev = event("nd-1", "s", Verdict::Allow, ProtocolKind::Http);
        for _ in 0..(QUEUE_CAPACITY + 2 * MAX_BATCH) {
            exporter.export(&ev);
        }
        assert!(exporter.queue_dropped.load(Ordering::Relaxed) > 0);
        resume.send(()).unwrap();
        exporter.shutdown();
        assert!(exporter.exported() > 0);
        assert_eq!(
            exporter.exported() + exporter.dropped(),
            (QUEUE_CAPACITY + 2 * MAX_BATCH) as u64
        );
    }
}
