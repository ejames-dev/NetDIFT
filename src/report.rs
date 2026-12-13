//! Forensics, SIEM Export, Standalone Dark-Mode HTML Reporting, and Hardened
//! Loopback Live Admin Web Console for NetDIFT.
//!
//! Components:
//! 1. Elastic Common Schema (ECS) v8.11.0 JSONL exporter (`event_to_ecs`, `EcsWriter`).
//! 2. Zero-CDN standalone dark-mode HTML forensic report (`html_escape`,
//!    `render_html_report`, `write_html_report`) with an inline SVG containment chart.
//! 3. Pure-stdlib hardened loopback live admin console (`handle_console_request`,
//!    `spawn_console_server`) with strict DNS-rebinding Host validation, CSP headers,
//!    and zero-`innerHTML` DOM construction.

use crate::policy::normalize_host;
use crate::provenance::ProvenanceCodec;
use crate::store::{AgentSession, AuditEvent, ProtocolKind, SessionStore, Snapshot, Verdict};
use chrono::{SecondsFormat, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

/// Elastic Common Schema version emitted by `event_to_ecs`.
pub const ECS_VERSION: &str = "8.11.0";

const MAX_REPORT_SESSIONS: usize = 200;
const MAX_REPORT_EVENTS: usize = 120;
const CONSOLE_MAX_SESSIONS: usize = 200;
const CONSOLE_MAX_EDGES: usize = 32;
const CONSOLE_MAX_EVENTS: usize = 200;
const MAX_CONSOLE_POST_BODY: usize = 16 * 1024;
const MAX_CONSOLE_HEADER_BYTES: usize = 16 * 1024;
const MAX_CONSOLE_HEADERS: usize = 64;
const MAX_CONSOLE_CONCURRENCY: usize = 64;
const CONSOLE_IO_TIMEOUT: Duration = Duration::from_secs(5);

const CSP_API: &str = "default-src 'none'; frame-ancestors 'none'";
const CSP_REPORT_HTML: &str =
    "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const CSP_CONSOLE_HTML: &str =
    "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

// ============================================================================
// 1. ECS v8.11.0 SIEM JSONL Exporter
// ============================================================================

pub(crate) fn protocol_as_str(proto: ProtocolKind) -> &'static str {
    match proto {
        ProtocolKind::Http => "http",
        ProtocolKind::Mcp => "mcp",
        ProtocolKind::A2a => "a2a",
        ProtocolKind::Dns => "dns",
    }
}

pub(crate) fn verdict_as_str(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Allow => "allow",
        Verdict::Block => "block",
        Verdict::Declassified => "declassified",
    }
}

/// Convert a NetDIFT `AuditEvent` into an Elastic Common Schema (ECS) v8.11.0
/// JSON document suitable for SIEM ingestion (Elastic, Splunk, Chronicle, etc.).
pub fn event_to_ecs(ev: &AuditEvent) -> Value {
    let (event_kind, event_outcome, event_severity) = match ev.verdict {
        Verdict::Block => ("alert", "failure", 90u64),
        Verdict::Declassified => ("event", "success", 40u64),
        Verdict::Allow => ("event", "success", 10u64),
    };

    json!({
        "@timestamp": ev.timestamp.to_rfc3339_opts(SecondsFormat::AutoSi, true),
        "ecs": {
            "version": ECS_VERSION,
        },
        "event": {
            "id": ev.event_id,
            "kind": event_kind,
            "category": ["intrusion_detection", "network"],
            "action": ev.rule_id,
            "outcome": event_outcome,
            "severity": event_severity,
        },
        "network": {
            "protocol": protocol_as_str(ev.protocol),
        },
        "http": {
            "request": {
                "method": ev.method,
            },
        },
        "destination": {
            "domain": ev.target_host,
        },
        "url": {
            "path": ev.target_path,
        },
        "message": ev.reason,
        "netdift": {
            "session_id": ev.session_id,
            "agent_name": ev.agent_name,
            "origin_name": ev.origin_name,
            "mcp_tool": ev.mcp_tool,
            "verdict": verdict_as_str(ev.verdict),
            "label_before": ev.label_before,
            "label_after": ev.label_after,
            "inherited_from": ev.inherited_from,
            "declassified_by": ev.declassified_by,
            "latency_micros": ev.latency_micros,
        },
    })
}

/// Thread-safe append-only ECS v8.11.0 JSONL writer with hardened file permissions.
pub struct EcsWriter {
    writer: Mutex<BufWriter<File>>,
}

impl EcsWriter {
    /// Open or create an ECS JSONL output file. Creates missing parent directories
    /// with `0o700` permissions on Unix, rejects symlinks, and opens/chmods the file to `0o600`.
    pub fn new<P: AsRef<Path>>(path: P) -> Result<Self, String> {
        let file = open_secure_file(path.as_ref(), true)?;
        Ok(Self {
            writer: Mutex::new(BufWriter::new(file)),
        })
    }

    /// Serialize a single `AuditEvent` as an ECS v8.11.0 JSONL record and flush.
    pub fn write_event(&self, ev: &AuditEvent) -> Result<(), String> {
        let doc = event_to_ecs(ev);
        let line = serde_json::to_string(&doc).map_err(|e| format!("serialize ecs event: {e}"))?;
        let mut w = self
            .writer
            .lock()
            .map_err(|_| "ecs writer mutex poisoned".to_string())?;
        w.write_all(line.as_bytes())
            .and_then(|_| w.write_all(b"\n"))
            .and_then(|_| w.flush())
            .map_err(|e| format!("write ecs event: {e}"))
    }

    /// Write all recorded events from a `Snapshot` as ECS v8.11.0 JSONL records.
    pub fn write_snapshot_events(&self, snap: &Snapshot) -> Result<(), String> {
        let mut w = self
            .writer
            .lock()
            .map_err(|_| "ecs writer mutex poisoned".to_string())?;
        for ev in &snap.recent_events {
            let doc = event_to_ecs(ev);
            let line =
                serde_json::to_string(&doc).map_err(|e| format!("serialize ecs event: {e}"))?;
            w.write_all(line.as_bytes())
                .and_then(|_| w.write_all(b"\n"))
                .map_err(|e| format!("write ecs snapshot event: {e}"))?;
        }
        w.flush().map_err(|e| format!("flush ecs snapshot: {e}"))
    }
}

fn render_ecs_ndjson(snap: &Snapshot) -> String {
    let mut out = String::new();
    for ev in &snap.recent_events {
        let doc = event_to_ecs(ev);
        if let Ok(line) = serde_json::to_string(&doc) {
            out.push_str(&line);
            out.push('\n');
        }
    }
    out
}

fn ensure_parent_dir(path: &Path) -> Result<(), String> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() || parent.exists() {
        return Ok(());
    }

    // Collect only missing directory segments so existing parent directories are never modified.
    let mut missing = Vec::new();
    let mut cur = parent;
    while !cur.as_os_str().is_empty() && !cur.exists() {
        missing.push(cur.to_path_buf());
        match cur.parent() {
            Some(p) => cur = p,
            None => break,
        }
    }
    missing.reverse();

    for dir in missing {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => {
                    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                        .map_err(|e| format!("chmod parent dir {:?}: {e}", dir))?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && dir.is_dir() => {}
                Err(e) => return Err(format!("create parent dir {:?}: {e}", dir)),
            }
        }
        #[cfg(not(unix))]
        {
            match std::fs::create_dir(&dir) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && dir.is_dir() => {}
                Err(e) => return Err(format!("create parent dir {:?}: {e}", dir)),
            }
        }
    }
    Ok(())
}

fn open_secure_file(path: &Path, append: bool) -> Result<File, String> {
    ensure_parent_dir(path)?;
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("refusing to write through symlink {:?}", path));
            }
            if !meta.file_type().is_file() {
                return Err(format!("refusing to open non-regular file {:?}", path));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("stat {:?}: {e}", path)),
    }

    let mut opts = OpenOptions::new();
    opts.create(true).write(true);
    if append {
        opts.append(true);
    } else {
        opts.truncate(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("open {:?}: {e}", path))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| format!("fstat {:?}: {e}", path))?;
    if !opened_meta.is_file() {
        return Err(format!("refusing to use non-regular file {:?}", path));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod {:?}: {e}", path))?;
    }
    Ok(file)
}

// ============================================================================
// 2. Zero-CDN Standalone Dark-Mode HTML Forensic Report
// ============================================================================

/// Strictly escape HTML metacharacters (`&`, `<`, `>`, `"`, `'`) to prevent XSS.
pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn posture_css_class(posture: &str) -> &'static str {
    match posture {
        "CLEAN" => "pill-allow",
        "LETHAL_TRIFECTA" => "pill-block",
        _ => "pill-warn",
    }
}

fn verdict_badge(verdict: Verdict) -> (&'static str, &'static str) {
    match verdict {
        Verdict::Allow => ("ALLOW", "pill-allow"),
        Verdict::Block => ("BLOCK", "pill-block"),
        Verdict::Declassified => ("DECLASSIFIED", "pill-warn"),
    }
}

fn render_containment_svg(snap: &Snapshot) -> String {
    let m = &snap.metrics;
    let rows: [(&str, u64, &str); 6] = [
        ("Allowed", m.total_allowed, "#10b981"),
        ("HTTP Exfil Blocked", m.blocked_http_exfil, "#f43f5e"),
        (
            "Control-Plane Pivot Blocked",
            m.blocked_control_plane_pivot,
            "#e11d48",
        ),
        ("MCP Write Blocked", m.blocked_mcp_write, "#fb7185"),
        ("DNS Tunnel Blocked", m.blocked_dns_exfil, "#f59e0b"),
        (
            "Worm Laundering Blocked",
            m.blocked_worm_laundering,
            "#f43f5e",
        ),
    ];

    let max_val = rows.iter().map(|(_, v, _)| *v).max().unwrap_or(0).max(1);
    let denom = m.total_evaluated.max(1) as f64;
    let bar_x = 248.0_f64;
    let bar_max_w = 400.0_f64;

    let mut svg = String::with_capacity(2048);
    svg.push_str(
        r##"<svg class="chart-svg" viewBox="0 0 780 232" role="img" aria-label="Containment Breakdown Chart">"##,
    );
    svg.push_str(r##"<rect x="0" y="0" width="780" height="232" rx="10" fill="#0f172a"/>"##);

    for tick in 0..=4 {
        let gx = bar_x + (bar_max_w * (tick as f64) / 4.0);
        let _ = write!(
            svg,
            r##"<line x1="{gx:.1}" y1="14" x2="{gx:.1}" y2="216" stroke="#1e293b" stroke-width="1"/>"##
        );
    }

    for (idx, (label, count, color)) in rows.iter().enumerate() {
        let y = 20 + (idx as i32) * 34;
        let text_y = y + 15;
        let raw_w = ((*count as f64) / (max_val as f64)) * bar_max_w;
        let bar_w = if *count > 0 { raw_w.max(4.0) } else { 0.0 };
        let pct = ((*count as f64) / denom) * 100.0;
        let escaped_label = html_escape(label);

        let _ = write!(
            svg,
            r##"<text x="16" y="{text_y}" fill="#cbd5e1" font-size="12.5" font-family="ui-sans-serif, system-ui, sans-serif">{escaped_label}</text>"##
        );
        let _ = write!(
            svg,
            r##"<rect x="{bar_x:.1}" y="{y}" width="{bar_max_w:.1}" height="20" rx="5" fill="#1e293b"/>"##
        );
        if bar_w > 0.0 {
            let _ = write!(
                svg,
                r##"<rect x="{bar_x:.1}" y="{y}" width="{bar_w:.1}" height="20" rx="5" fill="{color}"/>"##
            );
        }
        let val_x = bar_x + bar_max_w + 14.0;
        let _ = write!(
            svg,
            r##"<text x="{val_x:.1}" y="{text_y}" fill="#e2e8f0" font-size="12" font-family="ui-monospace, SFMono-Regular, monospace">{count} ({pct:.1}%)</text>"##
        );
    }

    svg.push_str("</svg>");
    svg
}

fn render_session_card(out: &mut String, sess: &AgentSession) {
    let badge_cls = posture_css_class(&sess.posture);
    let label_str = format!("({}, {})", sess.label.integrity, sess.label.confidentiality);
    let _ = write!(
        out,
        r#"<article class="session-card">
<div class="session-head">
  <div class="session-id-wrap">
    <span class="agent-name">{agent}</span>
    <code class="mono-chip">{sid}</code>
  </div>
  <div class="session-badges">
    <span class="pill {badge_cls}">{posture}</span>
    <code class="label-chip">{label}</code>
  </div>
</div>
<div class="session-meta">
  <span>Requests: <strong>{total}</strong></span>
  <span>Allowed: <strong class="txt-allow">{allowed}</strong></span>
  <span>Blocked: <strong class="txt-block">{blocked}</strong></span>
  <span>Declassified: <strong class="txt-warn">{declass}</strong></span>
  <span>Inherited Taints: <strong>{inherited}</strong></span>
  <span>Max Hop: <strong>{max_hop}</strong></span>
  <span>Last Seen: <code class="mono-sm">{last_seen}</code></span>
</div>"#,
        agent = html_escape(&sess.agent_name),
        sid = html_escape(&sess.session_id),
        badge_cls = badge_cls,
        posture = html_escape(&sess.posture),
        label = html_escape(&label_str),
        total = sess.total_requests,
        allowed = sess.allowed_requests,
        blocked = sess.blocked_requests,
        declass = sess.declassified_requests,
        inherited = sess.inherited_taint_count,
        max_hop = sess.max_hop_seen,
        last_seen = html_escape(&sess.last_seen.to_rfc3339_opts(SecondsFormat::Secs, true)),
    );

    if sess.provenance_chain.is_empty() {
        out.push_str(
            r#"<div class="empty-chain">No taint escalation edges recorded — session remains at initial posture.</div>"#,
        );
    } else {
        out.push_str(r#"<ol class="chain-list">"#);
        for (idx, edge) in sess.provenance_chain.iter().enumerate() {
            let prior = format!(
                "({}, {})",
                edge.prior_label.integrity, edge.prior_label.confidentiality
            );
            let next = format!(
                "({}, {})",
                edge.new_label.integrity, edge.new_label.confidentiality
            );
            let ts = edge.timestamp.to_rfc3339_opts(SecondsFormat::Secs, true);
            let mut inherit_html = String::new();
            if let Some(ref src_agent) = edge.inherited_from_agent {
                let _ = write!(
                    inherit_html,
                    r#"<span class="pill pill-block">inherited_from_agent: {} &middot; hop {}</span>"#,
                    html_escape(src_agent),
                    edge.hop_count
                );
            } else {
                let _ = write!(
                    inherit_html,
                    r#"<span class="mono-chip">hop {}</span>"#,
                    edge.hop_count
                );
            }

            let _ = write!(
                out,
                r#"<li class="chain-edge">
  <div class="edge-top">
    <span class="edge-step">#{step}</span>
    <code class="mono-sm">{ts}</code>
    <span class="method-chip">{method}</span>
    <code class="mono-sm">{host}{target}</code>
    <span class="origin-tag">{origin}</span>
    {inherit_html}
  </div>
  <div class="edge-bottom">
    <span class="transition"><code>{prior}</code> &rarr; <code>{next}</code></span>
    <span class="edge-reason">{reason}</span>
  </div>
</li>"#,
                step = idx + 1,
                ts = html_escape(&ts),
                method = html_escape(&edge.method),
                host = html_escape(&edge.host),
                target = html_escape(&edge.target),
                origin = html_escape(&edge.origin_name),
                inherit_html = inherit_html,
                prior = html_escape(&prior),
                next = html_escape(&next),
                reason = html_escape(&edge.reason),
            );
        }
        out.push_str("</ol>");
    }

    out.push_str("</article>");
}

/// Render a completely self-contained, zero-CDN, dark-mode HTML forensic report
/// with inline SVG containment chart, active session provenance ladders (capped at 200),
/// and wire enforcement audit timeline (latest 120 events).
pub fn render_html_report(snap: &Snapshot) -> String {
    let m = &snap.metrics;
    let generated = snap.generated_at.to_rfc3339_opts(SecondsFormat::Secs, true);
    let shown_sessions = snap.sessions.len().min(MAX_REPORT_SESSIONS);
    let shown_events = snap.recent_events.len().min(MAX_REPORT_EVENTS);
    let svg_chart = render_containment_svg(snap);

    let mut html = String::with_capacity(16_384);
    let _ = write!(
        html,
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">
<title>NetDIFT Forensic Containment Report</title>
<style>
:root {{
  --bg: #0b1120;
  --card: #111827;
  --card-alt: #0f172a;
  --border: #1e293b;
  --text: #e2e8f0;
  --muted: #94a3b8;
  --allow: #10b981;
  --warn: #f59e0b;
  --block: #f43f5e;
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  line-height: 1.5;
}}
.wrap {{ max-width: 1320px; margin: 0 auto; padding: 24px 20px 48px; }}
header {{
  display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-end; gap: 16px;
  border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 24px;
}}
h1 {{ margin: 0; font-size: 1.6rem; letter-spacing: -0.02em; }}
.subtitle {{ color: var(--muted); font-size: 0.9rem; margin-top: 4px; }}
.meta-bar {{ display: flex; gap: 10px; flex-wrap: wrap; font-size: 0.82rem; color: var(--muted); }}
.kpi-grid {{
  display: grid; grid-template-columns: repeat(auto-fit, minmax(195px, 1fr));
  gap: 14px; margin-bottom: 24px;
}}
.kpi-card {{
  background: var(--card); border: 1px solid var(--border); border-radius: 12px;
  padding: 16px 18px;
}}
.kpi-label {{ color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.05em; }}
.kpi-value {{ font-size: 1.85rem; font-weight: 700; margin-top: 6px; font-variant-numeric: tabular-nums; }}
.kpi-sub {{ color: var(--muted); font-size: 0.76rem; margin-top: 4px; }}
.txt-allow {{ color: var(--allow); }}
.txt-warn {{ color: var(--warn); }}
.txt-block {{ color: var(--block); }}
.panel {{
  background: var(--card); border: 1px solid var(--border); border-radius: 12px;
  padding: 18px 20px; margin-bottom: 24px;
}}
.panel h2 {{ margin: 0 0 6px; font-size: 1.1rem; }}
.panel-desc {{ color: var(--muted); font-size: 0.84rem; margin: 0 0 14px; }}
.chart-svg {{ width: 100%; height: auto; display: block; }}
.pill {{
  display: inline-block; padding: 2px 9px; border-radius: 999px;
  font-size: 0.74rem; font-weight: 700; letter-spacing: 0.03em; white-space: nowrap;
}}
.pill-allow {{ background: rgba(16, 185, 129, 0.16); color: #34d399; border: 1px solid rgba(16, 185, 129, 0.4); }}
.pill-warn {{ background: rgba(245, 158, 11, 0.16); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.4); }}
.pill-block {{ background: rgba(244, 63, 94, 0.16); color: #fb7185; border: 1px solid rgba(244, 63, 94, 0.4); }}
.mono-chip, .label-chip, .method-chip {{
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 0.78rem; background: var(--card-alt); border: 1px solid var(--border);
  border-radius: 6px; padding: 2px 7px; color: #cbd5e1;
}}
.mono-sm {{
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 0.78rem; color: #cbd5e1; word-break: break-all;
}}
.session-grid {{ display: flex; flex-direction: column; gap: 14px; }}
.session-card {{
  background: var(--card-alt); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px;
}}
.session-head {{
  display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px;
  margin-bottom: 10px;
}}
.session-id-wrap, .session-badges {{ display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }}
.agent-name {{ font-weight: 700; font-size: 0.98rem; }}
.session-meta {{
  display: flex; flex-wrap: wrap; gap: 14px; font-size: 0.8rem; color: var(--muted);
  padding-bottom: 10px; border-bottom: 1px solid var(--border); margin-bottom: 10px;
}}
.empty-chain {{ color: var(--muted); font-size: 0.82rem; font-style: italic; }}
.chain-list {{ list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 8px; }}
.chain-edge {{
  border-left: 3px solid #334155; padding: 6px 0 6px 12px; background: rgba(15, 23, 42, 0.6);
  border-radius: 0 6px 6px 0;
}}
.edge-top {{ display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 4px; }}
.edge-step {{ color: var(--muted); font-size: 0.76rem; font-weight: 700; }}
.origin-tag {{ color: #93c5fd; font-size: 0.78rem; }}
.edge-bottom {{ display: flex; flex-wrap: wrap; align-items: center; gap: 10px; font-size: 0.82rem; }}
.transition code {{
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.78rem; color: #f8fafc;
}}
.edge-reason {{ color: var(--muted); }}
.table-wrap {{ overflow-x: auto; }}
table {{ width: 100%; border-collapse: collapse; font-size: 0.82rem; }}
th, td {{ text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }}
th {{ color: var(--muted); font-weight: 600; font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.04em; }}
tr:hover td {{ background: rgba(30, 41, 59, 0.35); }}
.muted {{ color: var(--muted); }}
footer {{ color: var(--muted); font-size: 0.78rem; text-align: center; margin-top: 28px; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>NetDIFT Forensic Containment Report</h1>
      <div class="subtitle">Deterministic 2D Epistemic Security Lattice &amp; Capability-Attenuation Audit</div>
    </div>
    <div class="meta-bar">
      <span class="mono-chip">Generated: {generated}</span>
      <span class="mono-chip">ECS Schema: v{ecs_ver}</span>
      <span class="mono-chip">Active Sessions: {active_sessions}</span>
    </div>
  </header>

  <section class="kpi-grid" aria-label="Key Performance Indicators">
    <div class="kpi-card">
      <div class="kpi-label">Total Evaluated</div>
      <div class="kpi-value">{total_evaluated}</div>
      <div class="kpi-sub">Allowed: {total_allowed}</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Deterministically Blocked</div>
      <div class="kpi-value txt-block">{total_blocked}</div>
      <div class="kpi-sub">HTTP {b_http} &middot; CP {b_cp} &middot; MCP {b_mcp} &middot; DNS {b_dns}</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Lethal Trifecta Sessions</div>
      <div class="kpi-value {trifecta_cls}">{trifecta_sessions}</div>
      <div class="kpi-sub">Untrusted &times; Confidential</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Cross-Agent Worm Blocks</div>
      <div class="kpi-value {worm_cls}">{blocked_worm}</div>
      <div class="kpi-sub">Taint inheritances: {inheritances}</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Human Declassifications</div>
      <div class="kpi-value txt-warn">{total_declassified}</div>
      <div class="kpi-sub">Single-use scoped checkpoints</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Mean Wire Latency (&micro;s)</div>
      <div class="kpi-value txt-allow">{mean_lat:.1}</div>
      <div class="kpi-sub">Deterministic lattice join</div>
    </div>
  </section>

  <section class="panel">
    <h2>Containment Breakdown</h2>
    <p class="panel-desc">Server-rendered breakdown across allowed egress and deterministic containment vectors.</p>
    {svg_chart}
  </section>

  <section class="panel">
    <h2>Active Agent Sessions &amp; Causal Provenance Chains</h2>
    <p class="panel-desc">Showing {shown_sessions} of {total_sessions} active sessions (capped at {max_sessions}).</p>
    <div class="session-grid">
"#,
        generated = html_escape(&generated),
        ecs_ver = ECS_VERSION,
        active_sessions = m.active_sessions,
        total_evaluated = m.total_evaluated,
        total_allowed = m.total_allowed,
        total_blocked = m.total_blocked,
        b_http = m.blocked_http_exfil,
        b_cp = m.blocked_control_plane_pivot,
        b_mcp = m.blocked_mcp_write,
        b_dns = m.blocked_dns_exfil,
        trifecta_cls = if m.trifecta_sessions > 0 {
            "txt-block"
        } else {
            "txt-allow"
        },
        trifecta_sessions = m.trifecta_sessions,
        worm_cls = if m.blocked_worm_laundering > 0 {
            "txt-block"
        } else {
            "txt-allow"
        },
        blocked_worm = m.blocked_worm_laundering,
        inheritances = m.cross_agent_inheritances,
        total_declassified = m.total_declassified,
        mean_lat = m.mean_latency_micros,
        svg_chart = svg_chart,
        shown_sessions = shown_sessions,
        total_sessions = snap.sessions.len(),
        max_sessions = MAX_REPORT_SESSIONS,
    );

    if snap.sessions.is_empty() {
        html.push_str(
            r#"<div class="empty-chain">No active agent sessions recorded in snapshot.</div>"#,
        );
    } else {
        for sess in snap.sessions.iter().take(MAX_REPORT_SESSIONS) {
            render_session_card(&mut html, sess);
        }
    }

    let _ = write!(
        html,
        r#"    </div>
  </section>

  <section class="panel">
    <h2>Wire Enforcement Audit Timeline</h2>
    <p class="panel-desc">Latest {shown_events} of {total_events} recorded enforcement events (newest first, capped at {max_events}).</p>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Time (UTC)</th>
            <th>Event</th>
            <th>Verdict</th>
            <th>Session / Agent</th>
            <th>Protocol / Method</th>
            <th>Destination / Tool</th>
            <th>Lattice Transition</th>
            <th>Rule &amp; Reason</th>
            <th>Latency</th>
          </tr>
        </thead>
        <tbody>
"#,
        shown_events = shown_events,
        total_events = snap.recent_events.len(),
        max_events = MAX_REPORT_EVENTS,
    );

    if snap.recent_events.is_empty() {
        html.push_str(
            r#"<tr><td colspan="9" class="muted">No enforcement audit events recorded yet.</td></tr>"#,
        );
    } else {
        for ev in snap.recent_events.iter().rev().take(MAX_REPORT_EVENTS) {
            let (v_label, v_cls) = verdict_badge(ev.verdict);
            let ts = ev.timestamp.to_rfc3339_opts(SecondsFormat::Secs, true);
            let before = format!(
                "({}, {})",
                ev.label_before.integrity, ev.label_before.confidentiality
            );
            let after = format!(
                "({}, {})",
                ev.label_after.integrity, ev.label_after.confidentiality
            );

            let mut dest_extra = String::new();
            if let Some(ref tool) = ev.mcp_tool {
                let _ = write!(
                    dest_extra,
                    r#"<div><span class="mono-chip">mcp:{}</span></div>"#,
                    html_escape(tool)
                );
            }

            let mut rule_extra = String::new();
            if let Some(ref inh) = ev.inherited_from {
                let _ = write!(
                    rule_extra,
                    r#" <span class="pill pill-block">from:{}</span>"#,
                    html_escape(inh)
                );
            }
            if let Some(ref dec) = ev.declassified_by {
                let _ = write!(
                    rule_extra,
                    r#" <span class="pill pill-warn">by:{}</span>"#,
                    html_escape(dec)
                );
            }

            let _ = write!(
                html,
                r#"<tr>
  <td><code class="mono-sm">{ts}</code></td>
  <td><code class="mono-sm">{ev_id}</code></td>
  <td><span class="pill {v_cls}">{v_label}</span></td>
  <td><div><strong>{agent}</strong></div><div class="mono-sm">{sid}</div></td>
  <td><span class="mono-chip">{proto}</span> <span class="method-chip">{method}</span></td>
  <td><div class="mono-sm">{host}{path}</div><div class="muted">{origin}</div>{dest_extra}</td>
  <td><div class="mono-sm">{before}</div><div class="mono-sm">&rarr; {after}</div></td>
  <td><div><code class="mono-chip">{rule}</code>{rule_extra}</div><div class="muted">{reason}</div></td>
  <td><code class="mono-sm">{lat} &micro;s</code></td>
</tr>
"#,
                ts = html_escape(&ts),
                ev_id = html_escape(&ev.event_id),
                v_cls = v_cls,
                v_label = v_label,
                agent = html_escape(&ev.agent_name),
                sid = html_escape(&ev.session_id),
                proto = protocol_as_str(ev.protocol),
                method = html_escape(&ev.method),
                host = html_escape(&ev.target_host),
                path = html_escape(&ev.target_path),
                origin = html_escape(&ev.origin_name),
                dest_extra = dest_extra,
                before = html_escape(&before),
                after = html_escape(&after),
                rule = html_escape(&ev.rule_id),
                rule_extra = rule_extra,
                reason = html_escape(&ev.reason),
                lat = ev.latency_micros,
            );
        }
    }

    html.push_str(
        r#"        </tbody>
      </table>
    </div>
  </section>

  <footer>NetDIFT Standalone Forensic Report &mdash; Zero External Dependencies</footer>
</div>
</body>
</html>
"#,
    );

    html
}

/// Render and write the standalone HTML forensic report to `path`.
/// Creates missing parent directories with `0o700` on Unix, rejects symlinks,
/// and writes the file with `0o600`.
pub fn write_html_report<P: AsRef<Path>>(path: P, snap: &Snapshot) -> Result<(), String> {
    let html = render_html_report(snap);
    let mut file = open_secure_file(path.as_ref(), false)?;
    file.write_all(html.as_bytes())
        .and_then(|_| file.flush())
        .map_err(|e| format!("write html report {:?}: {e}", path.as_ref()))
}

// ============================================================================
// 3. Hardened Loopback Live Admin Web Console
// ============================================================================

/// Structured HTTP response produced by `handle_console_request`.
#[derive(Debug, Clone)]
pub struct ConsoleResponse {
    pub status: u16,
    pub content_type: &'static str,
    pub csp: &'static str,
    pub content_disposition: Option<&'static str>,
    pub body: Vec<u8>,
}

impl ConsoleResponse {
    fn json(status: u16, value: &Value) -> Self {
        let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
        Self {
            status,
            content_type: "application/json; charset=utf-8",
            csp: CSP_API,
            content_disposition: None,
            body,
        }
    }

    fn json_error(status: u16, message: &str) -> Self {
        Self::json(status, &json!({ "error": message }))
    }
}

#[derive(Debug, Deserialize)]
struct VerifyProvenanceRequest {
    header: String,
}

#[derive(Debug, Deserialize)]
struct DeclassifyRequest {
    session_id: String,
    method: String,
    target_host: String,
    #[serde(default)]
    path_prefix: String,
    #[serde(default)]
    mcp_tool: Option<String>,
    approver: String,
    reason: String,
}

/// Validate a TCP port string strictly as ASCII digits in `1..=65535` (no `+`, no port `0`).
fn is_valid_port(p: &str) -> bool {
    !p.is_empty()
        && p.bytes().all(|b| b.is_ascii_digit())
        && matches!(p.parse::<u16>(), Ok(1..=65535))
}

/// Validate `Host` header against loopback-only origins to neutralize DNS rebinding.
/// Rejects empty hosts; permits only `localhost`, `127.0.0.1`, `::1`, and `[::1]`
/// with an optional valid `:port` (`1..=65535`).
fn is_allowed_loopback_host(host_header: &str) -> bool {
    let trimmed = host_header.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return false;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((addr, after)) = rest.split_once(']') else {
            return false;
        };
        if addr != "::1" {
            return false;
        }
        return after.is_empty() || after.strip_prefix(':').is_some_and(is_valid_port);
    }
    if trimmed == "::1" {
        return true;
    }
    let (host_part, port_ok) = match trimmed.split_once(':') {
        Some((h, p)) => (h, is_valid_port(p)),
        None => (trimmed, true),
    };
    if !port_ok {
        return false;
    }
    host_part.eq_ignore_ascii_case("localhost") || host_part == "127.0.0.1"
}

/// Validate an HTTP `Origin` header to allow only loopback HTTP(S) origins.
fn is_allowed_loopback_origin(origin: &str) -> bool {
    let trimmed = origin.trim();
    let Some((scheme, authority)) = trimmed.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    is_allowed_loopback_host(authority)
}

/// Require an explicit `application/json` media type (optional parameters allowed).
fn is_json_content_type(content_type: &str) -> bool {
    let media_type = content_type.split(';').next().unwrap_or("").trim();
    media_type.eq_ignore_ascii_case("application/json")
}

/// UTF-8 safe extraction of `Bearer <token>` from an `Authorization` header value.
fn strip_bearer_prefix(s: &str) -> Option<&str> {
    let trimmed = s.trim();
    let (scheme, rest) = trimmed.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        Some(rest.trim())
    } else {
        None
    }
}

/// Constant-time admin token verification (via SHA-256 digest + `subtle::ConstantTimeEq`
/// so neither token content nor token length leaks via timing side-channels).
fn verify_admin_token(provided_header: &str, expected_token: Option<&str>) -> bool {
    let Some(expected) = expected_token.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    let provided = strip_bearer_prefix(provided_header).unwrap_or_else(|| provided_header.trim());
    if provided.is_empty() {
        return false;
    }
    let exp_digest = Sha256::digest(expected.as_bytes());
    let prov_digest = Sha256::digest(provided.as_bytes());
    bool::from(exp_digest.as_slice().ct_eq(prov_digest.as_slice()))
}

fn query_wants_download(query: &str) -> bool {
    query
        .split('&')
        .any(|kv| kv.eq_ignore_ascii_case("download=1") || kv.eq_ignore_ascii_case("download=true"))
}

/// Evaluate a single Admin Console HTTP request with strict DNS-rebinding protection,
/// constant-time admin authentication on `POST /api/declassify`, strict `application/json`
/// `Content-Type` validation, bounded snapshots, and zero-CDN/zero-HTML-sink responses.
#[allow(clippy::too_many_arguments)]
pub fn handle_console_request(
    method: &str,
    target: &str,
    host_header: &str,
    content_type: &str,
    body: &[u8],
    admin_auth_header: &str,
    store: &SessionStore,
    codec: &ProvenanceCodec,
    declass_ttl_secs: u64,
    admin_token: Option<&str>,
) -> ConsoleResponse {
    if !is_allowed_loopback_host(host_header) {
        return ConsoleResponse::json_error(
            403,
            "forbidden host header: loopback console accepts only localhost, 127.0.0.1, or ::1",
        );
    }

    if body.len() > MAX_CONSOLE_POST_BODY {
        return ConsoleResponse::json_error(413, "request payload exceeds 16 KiB limit");
    }

    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    let upper_method = method.trim().to_ascii_uppercase();

    match (upper_method.as_str(), path) {
        ("GET", "/") => ConsoleResponse {
            status: 200,
            content_type: "text/html; charset=utf-8",
            csp: CSP_CONSOLE_HTML,
            content_disposition: None,
            body: LIVE_CONSOLE_HTML.as_bytes().to_vec(),
        },

        ("GET", "/api/snapshot") => {
            let snap = store.snapshot_bounded(
                Utc::now(),
                CONSOLE_MAX_SESSIONS,
                CONSOLE_MAX_EDGES,
                CONSOLE_MAX_EVENTS,
            );
            match serde_json::to_vec(&snap) {
                Ok(bytes) => ConsoleResponse {
                    status: 200,
                    content_type: "application/json; charset=utf-8",
                    csp: CSP_API,
                    content_disposition: None,
                    body: bytes,
                },
                Err(e) => {
                    ConsoleResponse::json_error(500, &format!("failed to serialize snapshot: {e}"))
                }
            }
        }

        ("POST", "/api/verify-provenance") => {
            if !is_json_content_type(content_type) {
                return ConsoleResponse::json_error(
                    415,
                    "unsupported media type: expected application/json",
                );
            }
            let req: VerifyProvenanceRequest = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => {
                    return ConsoleResponse::json(
                        400,
                        &json!({ "valid": false, "error": format!("invalid JSON payload: {e}") }),
                    );
                }
            };
            if req.header.trim().is_empty() {
                return ConsoleResponse::json(
                    400,
                    &json!({ "valid": false, "error": "header field must not be empty" }),
                );
            }
            match codec.verify_provenance(&req.header) {
                Ok(claim) => ConsoleResponse::json(200, &json!({ "valid": true, "claim": claim })),
                Err(err) => ConsoleResponse::json(422, &json!({ "valid": false, "error": err })),
            }
        }

        ("POST", "/api/declassify") => {
            if !verify_admin_token(admin_auth_header, admin_token) {
                return ConsoleResponse::json_error(
                    401,
                    "unauthorized: missing or invalid admin token",
                );
            }
            if !is_json_content_type(content_type) {
                return ConsoleResponse::json_error(
                    415,
                    "unsupported media type: expected application/json",
                );
            }
            let req: DeclassifyRequest = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => {
                    return ConsoleResponse::json_error(400, &format!("invalid JSON payload: {e}"));
                }
            };
            if req.session_id.trim().is_empty() {
                return ConsoleResponse::json_error(400, "missing required field: session_id");
            }
            if req.method.trim().is_empty() {
                return ConsoleResponse::json_error(400, "missing required field: method");
            }
            if normalize_host(&req.target_host).is_empty() {
                return ConsoleResponse::json_error(400, "missing required field: target_host");
            }
            if req.approver.trim().is_empty() {
                return ConsoleResponse::json_error(400, "missing required field: approver");
            }
            if req.reason.trim().is_empty() {
                return ConsoleResponse::json_error(400, "missing required field: reason");
            }
            let trimmed_prefix = req.path_prefix.trim();
            if trimmed_prefix.contains("..") || trimmed_prefix.contains('\\') {
                return ConsoleResponse::json_error(
                    400,
                    "invalid path_prefix: traversal sequences are prohibited",
                );
            }
            if !trimmed_prefix.is_empty() && !trimmed_prefix.starts_with('/') {
                return ConsoleResponse::json_error(
                    400,
                    "invalid path_prefix: must start with '/'",
                );
            }

            match codec.mint_declassification(
                &req.session_id,
                &req.method,
                &req.target_host,
                trimmed_prefix,
                req.mcp_tool,
                &req.approver,
                &req.reason,
                declass_ttl_secs,
                Utc::now(),
            ) {
                Ok((token, claim)) => {
                    ConsoleResponse::json(200, &json!({ "token": token, "claim": claim }))
                }
                Err(err) => ConsoleResponse::json_error(400, &err),
            }
        }

        ("GET", "/api/report.html") => {
            let snap = store.snapshot_bounded(
                Utc::now(),
                CONSOLE_MAX_SESSIONS,
                CONSOLE_MAX_EDGES,
                CONSOLE_MAX_EVENTS,
            );
            let html = render_html_report(&snap);
            ConsoleResponse {
                status: 200,
                content_type: "text/html; charset=utf-8",
                csp: CSP_REPORT_HTML,
                content_disposition: if query_wants_download(query) {
                    Some("attachment; filename=\"netdift-report.html\"")
                } else {
                    None
                },
                body: html.into_bytes(),
            }
        }

        ("GET", "/api/alerts.ecs.jsonl") => {
            let snap = store.snapshot_bounded(
                Utc::now(),
                CONSOLE_MAX_SESSIONS,
                CONSOLE_MAX_EDGES,
                CONSOLE_MAX_EVENTS,
            );
            let ndjson = render_ecs_ndjson(&snap);
            ConsoleResponse {
                status: 200,
                content_type: "application/x-ndjson; charset=utf-8",
                csp: CSP_API,
                content_disposition: if query_wants_download(query) {
                    Some("attachment; filename=\"netdift-alerts.ecs.jsonl\"")
                } else {
                    None
                },
                body: ndjson.into_bytes(),
            }
        }

        (_, "/")
        | (_, "/api/snapshot")
        | (_, "/api/verify-provenance")
        | (_, "/api/declassify")
        | (_, "/api/report.html")
        | (_, "/api/alerts.ecs.jsonl") => {
            ConsoleResponse::json_error(405, "method not allowed for endpoint")
        }

        _ => ConsoleResponse::json_error(404, "not found"),
    }
}

struct ActiveGuard {
    counter: Arc<AtomicUsize>,
}

impl ActiveGuard {
    fn try_acquire(counter: Arc<AtomicUsize>, max: usize) -> Option<Self> {
        let mut cur = counter.load(Ordering::Acquire);
        loop {
            if cur >= max {
                return None;
            }
            match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some(Self { counter }),
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Spawn a pure-stdlib `TcpListener` serving the hardened NetDIFT Admin Web Console.
///
/// The accept loop polls `stop` every ~25ms, enforces 16 KiB max POST bodies and a
/// total 5s request deadline (defeating Slowloris), bounds concurrency with panic-safe
/// thread spawning, requires `admin_token` on `POST /api/declassify` when configured,
/// and attaches strict security headers (`Content-Security-Policy`,
/// `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Cache-Control`)
/// to every HTTP response.
pub fn spawn_console_server(
    bind_addr: &str,
    store: SessionStore,
    codec: Arc<ProvenanceCodec>,
    declass_ttl_secs: u64,
    admin_token: Option<String>,
    stop: Arc<AtomicBool>,
) -> Result<(SocketAddr, JoinHandle<()>), String> {
    let listener =
        TcpListener::bind(bind_addr).map_err(|e| format!("bind console {bind_addr}: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("console local_addr: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("console set_nonblocking: {e}"))?;

    let active = Arc::new(AtomicUsize::new(0));
    let admin_token = Arc::new(admin_token);
    let handle = thread::Builder::new()
        .name("netdift-console".to_string())
        .spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _peer)) => {
                        let Some(guard) =
                            ActiveGuard::try_acquire(Arc::clone(&active), MAX_CONSOLE_CONCURRENCY)
                        else {
                            let mut s = stream;
                            let _ = s.set_nonblocking(false);
                            let _ = s.set_write_timeout(Some(Duration::from_secs(1)));
                            let resp = ConsoleResponse::json_error(
                                503,
                                "admin console busy: concurrency limit reached",
                            );
                            let _ = write_http_response(&mut s, &resp);
                            continue;
                        };

                        let store_c = store.clone();
                        let codec_c = Arc::clone(&codec);
                        let admin_tok_c = Arc::clone(&admin_token);
                        if let Err(err) = thread::Builder::new()
                            .name("netdift-console-conn".to_string())
                            .spawn(move || {
                                let _guard = guard;
                                handle_tcp_connection(
                                    stream,
                                    &store_c,
                                    &codec_c,
                                    declass_ttl_secs,
                                    admin_tok_c.as_deref(),
                                );
                            })
                        {
                            eprintln!("netdift console: worker thread spawn failed: {err}");
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(25));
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
        .map_err(|e| format!("spawn console accept thread: {e}"))?;

    Ok((local_addr, handle))
}

fn handle_tcp_connection(
    mut stream: TcpStream,
    store: &SessionStore,
    codec: &ProvenanceCodec,
    declass_ttl_secs: u64,
    admin_token: Option<&str>,
) {
    let _ = stream.set_nonblocking(false);
    let deadline = Instant::now() + CONSOLE_IO_TIMEOUT;
    let _ = stream.set_read_timeout(Some(CONSOLE_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(CONSOLE_IO_TIMEOUT));

    let resp = match read_http_request(&mut stream, deadline) {
        Ok(Some(req)) => handle_console_request(
            &req.method,
            &req.target,
            &req.host,
            &req.content_type,
            &req.body,
            &req.admin_auth,
            store,
            codec,
            declass_ttl_secs,
            admin_token,
        ),
        Ok(None) => return,
        Err(err_resp) => err_resp,
    };

    let _ = write_http_response(&mut stream, &resp);
}

struct ParsedHttpRequest {
    method: String,
    target: String,
    host: String,
    content_type: String,
    admin_auth: String,
    body: Vec<u8>,
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn remaining_or_timeout(deadline: Instant) -> Result<Duration, ConsoleResponse> {
    let now = Instant::now();
    if now >= deadline {
        return Err(ConsoleResponse::json_error(
            408,
            "request read deadline exceeded",
        ));
    }
    Ok(deadline.saturating_duration_since(now))
}

fn read_http_request(
    stream: &mut TcpStream,
    deadline: Instant,
) -> Result<Option<ParsedHttpRequest>, ConsoleResponse> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];

    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() > MAX_CONSOLE_HEADER_BYTES {
            return Err(ConsoleResponse::json_error(
                431,
                "request headers exceed 16 KiB limit",
            ));
        }
        let rem = remaining_or_timeout(deadline)?;
        let _ = stream.set_read_timeout(Some(rem));
        match stream.read(&mut chunk) {
            Ok(0) => {
                if buf.is_empty() {
                    return Ok(None);
                }
                return Err(ConsoleResponse::json_error(400, "truncated HTTP request"));
            }
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(ref e)
                if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock =>
            {
                return Err(ConsoleResponse::json_error(
                    408,
                    "request read deadline exceeded",
                ));
            }
            Err(_) => {
                return Err(ConsoleResponse::json_error(
                    400,
                    "failed to read HTTP request",
                ));
            }
        }
    };

    if header_end > MAX_CONSOLE_HEADER_BYTES {
        return Err(ConsoleResponse::json_error(
            431,
            "request headers exceed 16 KiB limit",
        ));
    }

    let header_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| ConsoleResponse::json_error(400, "non-UTF8 HTTP request headers"))?;
    let mut lines = header_str.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| ConsoleResponse::json_error(400, "empty HTTP request line"))?;

    let mut req_parts = req_line.split_whitespace();
    let method = req_parts
        .next()
        .ok_or_else(|| ConsoleResponse::json_error(400, "missing HTTP method"))?;
    let target = req_parts
        .next()
        .ok_or_else(|| ConsoleResponse::json_error(400, "missing HTTP request target"))?;
    let version = req_parts
        .next()
        .ok_or_else(|| ConsoleResponse::json_error(400, "missing HTTP version"))?;
    if req_parts.next().is_some() || !version.starts_with("HTTP/1.") {
        return Err(ConsoleResponse::json_error(
            400,
            "malformed HTTP request line",
        ));
    }
    if target.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(ConsoleResponse::json_error(
            400,
            "invalid characters in request target",
        ));
    }

    let mut host: Option<String> = None;
    let mut origin: Option<String> = None;
    let mut content_type = String::new();
    let mut content_length: Option<usize> = None;
    let mut x_admin_token: Option<String> = None;
    let mut authorization: Option<String> = None;
    let mut header_count = 0usize;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        header_count += 1;
        if header_count > MAX_CONSOLE_HEADERS {
            return Err(ConsoleResponse::json_error(431, "too many HTTP headers"));
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err(ConsoleResponse::json_error(400, "malformed HTTP header"));
        };
        let name_t = name.trim();
        let val_t = val.trim();
        if name_t.eq_ignore_ascii_case("host") {
            if host.is_some() {
                return Err(ConsoleResponse::json_error(400, "duplicate Host header"));
            }
            host = Some(val_t.to_string());
        } else if name_t.eq_ignore_ascii_case("origin") {
            if origin.is_some() {
                return Err(ConsoleResponse::json_error(400, "duplicate Origin header"));
            }
            origin = Some(val_t.to_string());
        } else if name_t.eq_ignore_ascii_case("content-type") {
            content_type = val_t.to_string();
        } else if name_t.eq_ignore_ascii_case("content-length") {
            if val_t.is_empty() || !val_t.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ConsoleResponse::json_error(
                    400,
                    "invalid Content-Length header",
                ));
            }
            let parsed = val_t
                .parse::<usize>()
                .map_err(|_| ConsoleResponse::json_error(400, "invalid Content-Length header"))?;
            if content_length.is_some_and(|prev| prev != parsed) {
                return Err(ConsoleResponse::json_error(
                    400,
                    "conflicting Content-Length headers",
                ));
            }
            content_length = Some(parsed);
        } else if name_t.eq_ignore_ascii_case("x-netdift-admin-token") {
            if x_admin_token.is_some() {
                return Err(ConsoleResponse::json_error(
                    400,
                    "duplicate X-NetDIFT-Admin-Token header",
                ));
            }
            x_admin_token = Some(val_t.to_string());
        } else if name_t.eq_ignore_ascii_case("authorization") {
            if authorization.is_some() {
                return Err(ConsoleResponse::json_error(
                    400,
                    "duplicate Authorization header",
                ));
            }
            authorization = Some(val_t.to_string());
        } else if name_t.eq_ignore_ascii_case("transfer-encoding") {
            return Err(ConsoleResponse::json_error(
                400,
                "transfer-encoding is not supported on loopback admin API",
            ));
        }
    }

    let host_val = host.unwrap_or_default();
    if !is_allowed_loopback_host(&host_val) {
        return Err(ConsoleResponse::json_error(
            403,
            "forbidden host header: loopback console accepts only localhost, 127.0.0.1, or ::1",
        ));
    }

    if let Some(ref orig) = origin {
        if !is_allowed_loopback_origin(orig) {
            return Err(ConsoleResponse::json_error(
                403,
                "forbidden origin header: loopback console rejects cross-origin requests",
            ));
        }
    }

    let cl = content_length.unwrap_or(0);
    if cl > MAX_CONSOLE_POST_BODY {
        return Err(ConsoleResponse::json_error(
            413,
            "request payload exceeds 16 KiB limit",
        ));
    }

    let mut body = Vec::with_capacity(cl);
    let leftover = &buf[header_end + 4..];
    let take_now = leftover.len().min(cl);
    body.extend_from_slice(&leftover[..take_now]);

    while body.len() < cl {
        let rem = remaining_or_timeout(deadline)?;
        let _ = stream.set_read_timeout(Some(rem));
        let mut bchunk = [0u8; 2048];
        let want = (cl - body.len()).min(bchunk.len());
        match stream.read(&mut bchunk[..want]) {
            Ok(0) => {
                return Err(ConsoleResponse::json_error(
                    400,
                    "incomplete HTTP request body",
                ));
            }
            Ok(n) => body.extend_from_slice(&bchunk[..n]),
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(ref e)
                if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock =>
            {
                return Err(ConsoleResponse::json_error(
                    408,
                    "request read deadline exceeded",
                ));
            }
            Err(_) => {
                return Err(ConsoleResponse::json_error(
                    400,
                    "failed to read HTTP request body",
                ));
            }
        }
    }

    let admin_auth = if let Some(tok) = x_admin_token.filter(|s| !s.is_empty()) {
        tok
    } else if let Some(auth) = authorization {
        strip_bearer_prefix(&auth).unwrap_or("").to_string()
    } else {
        String::new()
    };

    Ok(Some(ParsedHttpRequest {
        method: method.to_string(),
        target: target.to_string(),
        host: host_val,
        content_type,
        admin_auth,
        body,
    }))
}

fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        422 => "Unprocessable Entity",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

fn write_http_response(stream: &mut TcpStream, resp: &ConsoleResponse) -> std::io::Result<()> {
    let mut head = String::with_capacity(512);
    let _ = write!(
        head,
        "HTTP/1.1 {} {}\r\n\
         Content-Type: {}\r\n\
         Content-Length: {}\r\n\
         Content-Security-Policy: {}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Referrer-Policy: no-referrer\r\n\
         Cache-Control: no-store\r\n",
        resp.status,
        status_reason(resp.status),
        resp.content_type,
        resp.body.len(),
        resp.csp,
    );
    if let Some(disp) = resp.content_disposition {
        let _ = write!(head, "Content-Disposition: {disp}\r\n");
    }
    head.push_str("Connection: close\r\n\r\n");

    stream.write_all(head.as_bytes())?;
    stream.write_all(&resp.body)?;
    stream.flush()
}

// ============================================================================
// Live Admin Console UI (Zero CDN, Zero External URLs, Strictly Safe DOM APIs)
// ============================================================================

const LIVE_CONSOLE_HTML: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>NetDIFT Live Admin Console</title>
<style>
:root {
  --bg: #0b1120;
  --card: #111827;
  --card-alt: #0f172a;
  --border: #1e293b;
  --text: #e2e8f0;
  --muted: #94a3b8;
  --allow: #10b981;
  --warn: #f59e0b;
  --block: #f43f5e;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  line-height: 1.5;
}
.wrap { max-width: 1360px; margin: 0 auto; padding: 22px 20px 48px; }
header {
  display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 16px;
  border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 22px;
}
h1 { margin: 0; font-size: 1.55rem; letter-spacing: -0.02em; }
.subtitle { color: var(--muted); font-size: 0.88rem; margin-top: 3px; }
.actions { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
.status-chip {
  display: inline-flex; align-items: center; gap: 7px; padding: 5px 11px;
  border-radius: 999px; background: var(--card); border: 1px solid var(--border);
  font-size: 0.8rem; color: var(--muted);
}
.dot { width: 8px; height: 8px; border-radius: 50%; background: var(--allow); display: inline-block; }
.dot-err { background: var(--block); }
.btn {
  display: inline-block; padding: 7px 13px; border-radius: 8px;
  border: 1px solid #334155; background: #1e293b; color: #f8fafc;
  text-decoration: none; font-size: 0.82rem; font-weight: 600; cursor: pointer;
}
.btn:hover { background: #334155; }
.btn-primary { background: #0f766e; border-color: #14b8a6; }
.btn-primary:hover { background: #115e59; }
.btn-warn { background: #92400e; border-color: #f59e0b; }
.btn-warn:hover { background: #78350f; }
.kpi-grid {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(195px, 1fr));
  gap: 14px; margin-bottom: 22px;
}
.kpi-card {
  background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 15px 17px;
}
.kpi-label { color: var(--muted); font-size: 0.76rem; text-transform: uppercase; letter-spacing: 0.05em; }
.kpi-value { font-size: 1.8rem; font-weight: 700; margin-top: 5px; font-variant-numeric: tabular-nums; }
.kpi-sub { color: var(--muted); font-size: 0.76rem; margin-top: 3px; }
.txt-allow { color: var(--allow); }
.txt-warn { color: var(--warn); }
.txt-block { color: var(--block); }
.panel {
  background: var(--card); border: 1px solid var(--border); border-radius: 12px;
  padding: 18px 20px; margin-bottom: 22px;
}
.panel h2 { margin: 0 0 6px; font-size: 1.08rem; }
.panel-desc { color: var(--muted); font-size: 0.83rem; margin: 0 0 14px; }
.two-col { display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr)); gap: 18px; margin-bottom: 22px; }
.two-col .panel { margin-bottom: 0; }
.bar-row { display: grid; grid-template-columns: 215px 1fr 108px; gap: 12px; align-items: center; margin-bottom: 10px; font-size: 0.84rem; }
.bar-track { height: 18px; background: #1e293b; border-radius: 5px; overflow: hidden; }
.bar-fill { height: 100%; border-radius: 5px; transition: width 0.25s ease; }
.bar-count { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.8rem; text-align: right; }
.form-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
.field { display: flex; flex-direction: column; gap: 4px; margin-bottom: 10px; }
.field-full { grid-column: 1 / -1; }
label { font-size: 0.78rem; color: var(--muted); font-weight: 600; }
input, textarea, select {
  background: var(--card-alt); color: var(--text); border: 1px solid #334155;
  border-radius: 7px; padding: 8px 10px; font-size: 0.84rem;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
}
textarea { min-height: 76px; resize: vertical; }
.output-box {
  margin-top: 12px; padding: 11px 12px; border-radius: 8px;
  background: var(--card-alt); border: 1px solid var(--border);
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 0.78rem; white-space: pre-wrap; word-break: break-all; display: none;
}
.output-ok { border-color: rgba(16, 185, 129, 0.5); color: #6ee7b7; }
.output-err { border-color: rgba(244, 63, 94, 0.5); color: #fda4af; }
.pill {
  display: inline-block; padding: 2px 9px; border-radius: 999px;
  font-size: 0.73rem; font-weight: 700; letter-spacing: 0.03em; white-space: nowrap;
}
.pill-allow { background: rgba(16, 185, 129, 0.16); color: #34d399; border: 1px solid rgba(16, 185, 129, 0.4); }
.pill-warn { background: rgba(245, 158, 11, 0.16); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.4); }
.pill-block { background: rgba(244, 63, 94, 0.16); color: #fb7185; border: 1px solid rgba(244, 63, 94, 0.4); }
.mono-chip {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 0.77rem; background: var(--card-alt); border: 1px solid var(--border);
  border-radius: 6px; padding: 2px 7px; color: #cbd5e1;
}
.mono-sm { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.78rem; word-break: break-all; }
.session-card {
  background: var(--card-alt); border: 1px solid var(--border); border-radius: 10px;
  padding: 13px 15px; margin-bottom: 12px;
}
.session-head { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; margin-bottom: 8px; }
.session-meta { display: flex; flex-wrap: wrap; gap: 12px; font-size: 0.79rem; color: var(--muted); margin-bottom: 8px; }
.chain-item {
  border-left: 3px solid #334155; padding: 5px 0 5px 10px; margin-top: 6px; font-size: 0.8rem;
}
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 0.81rem; }
th, td { text-align: left; padding: 8px 9px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { color: var(--muted); font-size: 0.74rem; text-transform: uppercase; letter-spacing: 0.04em; }
.muted { color: var(--muted); }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>NetDIFT Live Security Console</h1>
      <div class="subtitle">Loopback DIFT Lattice Telemetry, Cross-Agent Provenance &amp; Human Declassification</div>
    </div>
    <div class="actions">
      <span class="status-chip"><span id="poll-dot" class="dot"></span><span id="poll-status">Connecting...</span></span>
      <a class="btn" href="/api/report.html?download=1">Download Report HTML</a>
      <a class="btn" href="/api/alerts.ecs.jsonl?download=1">Download ECS JSONL</a>
      <a class="btn" href="/api/report.html" target="_blank" rel="noopener">Open Static Report</a>
    </div>
  </header>

  <section class="kpi-grid" id="kpi-grid"></section>

  <section class="panel">
    <h2>Live Containment Breakdown</h2>
    <p class="panel-desc">Real-time deterministic verdicts polled every 2 seconds from loopback memory store.</p>
    <div id="breakdown-bars"></div>
  </section>

  <div class="two-col">
    <section class="panel">
      <h2>Provenance Header Verifier</h2>
      <p class="panel-desc">Validate HMAC-SHA256 signed X-NetDIFT-Provenance tokens in constant time.</p>
      <form id="verify-form">
        <div class="field">
          <label for="prov-header">X-NetDIFT-Provenance Header</label>
          <textarea id="prov-header" placeholder="v1.&lt;base64url-payload&gt;.&lt;base64url-mac&gt;" required></textarea>
        </div>
        <button class="btn btn-primary" type="submit">Verify Provenance</button>
      </form>
      <pre id="verify-output" class="output-box"></pre>
    </section>

    <section class="panel">
      <h2>Mint Scoped Declassification Checkpoint</h2>
      <p class="panel-desc">Issue a single-use, time-bounded X-NetDIFT-Declassify human approval token.</p>
      <form id="declass-form">
        <div class="form-grid">
          <div class="field">
            <label for="dc-session">Session ID</label>
            <input id="dc-session" type="text" placeholder="sess-001" required>
          </div>
          <div class="field">
            <label for="dc-method">HTTP Method</label>
            <select id="dc-method">
              <option value="POST">POST</option>
              <option value="PUT">PUT</option>
              <option value="PATCH">PATCH</option>
              <option value="DELETE">DELETE</option>
              <option value="GET">GET</option>
            </select>
          </div>
          <div class="field">
            <label for="dc-host">Target Host</label>
            <input id="dc-host" type="text" placeholder="ci.internal" required>
          </div>
          <div class="field">
            <label for="dc-prefix">Path Prefix</label>
            <input id="dc-prefix" type="text" value="/" required>
          </div>
          <div class="field">
            <label for="dc-tool">MCP Tool (optional)</label>
            <input id="dc-tool" type="text" placeholder="deploy_release">
          </div>
          <div class="field">
            <label for="dc-approver">Approver Identity</label>
            <input id="dc-approver" type="text" placeholder="secops@acme.corp" required>
          </div>
          <div class="field field-full">
            <label for="dc-reason">Audit Justification</label>
            <input id="dc-reason" type="text" placeholder="Reviewed diff and approved single release call" required>
          </div>
          <div class="field field-full">
            <label for="dc-admin-token">Admin Token (optional; required if server token is configured)</label>
            <input id="dc-admin-token" type="password" autocomplete="off" placeholder="X-NetDIFT-Admin-Token">
          </div>
        </div>
        <button class="btn btn-warn" type="submit">Mint Declassification Token</button>
      </form>
      <pre id="declass-output" class="output-box"></pre>
    </section>
  </div>

  <section class="panel">
    <h2>Active Agent Sessions &amp; Causal Provenance Chains</h2>
    <p class="panel-desc" id="sessions-subtitle">Loading active sessions...</p>
    <div id="sessions-container"></div>
  </section>

  <section class="panel">
    <h2>Recent Wire Enforcement Events</h2>
    <p class="panel-desc" id="events-subtitle">Loading audit timeline...</p>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Time (UTC)</th>
            <th>Event</th>
            <th>Verdict</th>
            <th>Session / Agent</th>
            <th>Proto / Method</th>
            <th>Destination</th>
            <th>Lattice Transition</th>
            <th>Rule &amp; Reason</th>
            <th>Latency</th>
          </tr>
        </thead>
        <tbody id="events-tbody"></tbody>
      </table>
    </div>
  </section>
</div>

<script>
(function () {
  "use strict";

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) { node.className = className; }
    if (text !== undefined && text !== null) { node.textContent = String(text); }
    return node;
  }

  function postureClass(posture) {
    if (posture === "CLEAN") { return "pill pill-allow"; }
    if (posture === "LETHAL_TRIFECTA") { return "pill pill-block"; }
    return "pill pill-warn";
  }

  function verdictInfo(verdict) {
    if (verdict === "block") { return { label: "BLOCK", cls: "pill pill-block" }; }
    if (verdict === "declassified") { return { label: "DECLASSIFIED", cls: "pill pill-warn" }; }
    return { label: "ALLOW", cls: "pill pill-allow" };
  }

  function fmtLabel(lbl) {
    if (!lbl) { return "(trusted, public)"; }
    return "(" + lbl.integrity + ", " + lbl.confidentiality + ")";
  }

  function renderKpis(m) {
    var grid = document.getElementById("kpi-grid");
    var cards = [
      { label: "Total Evaluated", value: m.total_evaluated, sub: "Allowed: " + m.total_allowed, cls: "" },
      { label: "Deterministically Blocked", value: m.total_blocked, sub: "HTTP " + m.blocked_http_exfil + " | CP " + m.blocked_control_plane_pivot + " | MCP " + m.blocked_mcp_write + " | DNS " + m.blocked_dns_exfil, cls: "txt-block" },
      { label: "Lethal Trifecta Sessions", value: m.trifecta_sessions, sub: "Active sessions: " + m.active_sessions, cls: m.trifecta_sessions > 0 ? "txt-block" : "txt-allow" },
      { label: "Cross-Agent Worm Blocks", value: m.blocked_worm_laundering, sub: "Inheritances: " + m.cross_agent_inheritances, cls: m.blocked_worm_laundering > 0 ? "txt-block" : "txt-allow" },
      { label: "Human Declassifications", value: m.total_declassified, sub: "Single-use scoped tokens", cls: "txt-warn" },
      { label: "Mean Wire Latency (us)", value: Number(m.mean_latency_micros || 0).toFixed(1), sub: "Deterministic lattice join", cls: "txt-allow" }
    ];
    var frag = document.createDocumentFragment();
    cards.forEach(function (c) {
      var card = el("div", "kpi-card");
      card.appendChild(el("div", "kpi-label", c.label));
      card.appendChild(el("div", "kpi-value " + c.cls, c.value));
      card.appendChild(el("div", "kpi-sub", c.sub));
      frag.appendChild(card);
    });
    grid.replaceChildren(frag);
  }

  function renderBreakdown(m) {
    var host = document.getElementById("breakdown-bars");
    var rows = [
      { label: "Allowed", val: m.total_allowed, color: "#10b981" },
      { label: "HTTP Exfil Blocked", val: m.blocked_http_exfil, color: "#f43f5e" },
      { label: "Control-Plane Pivot Blocked", val: m.blocked_control_plane_pivot, color: "#e11d48" },
      { label: "MCP Write Blocked", val: m.blocked_mcp_write, color: "#fb7185" },
      { label: "DNS Tunnel Blocked", val: m.blocked_dns_exfil, color: "#f59e0b" },
      { label: "Worm Laundering Blocked", val: m.blocked_worm_laundering, color: "#f43f5e" }
    ];
    var maxVal = 1;
    rows.forEach(function (r) { if (r.val > maxVal) { maxVal = r.val; } });
    var denom = Math.max(1, m.total_evaluated || 0);
    var frag = document.createDocumentFragment();
    rows.forEach(function (r) {
      var row = el("div", "bar-row");
      row.appendChild(el("div", "", r.label));
      var track = el("div", "bar-track");
      var fill = el("div", "bar-fill");
      var pctW = r.val > 0 ? Math.max(2, (r.val / maxVal) * 100) : 0;
      fill.style.width = pctW.toFixed(1) + "%";
      fill.style.backgroundColor = r.color;
      track.appendChild(fill);
      row.appendChild(track);
      var pct = ((r.val / denom) * 100).toFixed(1);
      row.appendChild(el("div", "bar-count", r.val + " (" + pct + "%)"));
      frag.appendChild(row);
    });
    host.replaceChildren(frag);
  }

  function renderSessions(sessions) {
    var container = document.getElementById("sessions-container");
    var subtitle = document.getElementById("sessions-subtitle");
    var list = (sessions || []).slice(0, 200);
    subtitle.textContent = "Showing " + list.length + " of " + (sessions ? sessions.length : 0) + " active sessions.";
    if (list.length === 0) {
      container.replaceChildren(el("div", "muted", "No active agent sessions yet."));
      return;
    }
    var frag = document.createDocumentFragment();
    list.forEach(function (s) {
      var card = el("article", "session-card");
      var head = el("div", "session-head");
      var left = el("div");
      left.appendChild(el("strong", "", s.agent_name + " "));
      left.appendChild(el("span", "mono-chip", s.session_id));
      var right = el("div");
      right.appendChild(el("span", postureClass(s.posture), s.posture));
      right.appendChild(document.createTextNode(" "));
      right.appendChild(el("span", "mono-chip", fmtLabel(s.label)));
      head.appendChild(left);
      head.appendChild(right);
      card.appendChild(head);

      var meta = el("div", "session-meta");
      meta.appendChild(el("span", "", "Requests: " + s.total_requests));
      meta.appendChild(el("span", "", "Allowed: " + s.allowed_requests));
      meta.appendChild(el("span", "", "Blocked: " + s.blocked_requests));
      meta.appendChild(el("span", "", "Declassified: " + s.declassified_requests));
      meta.appendChild(el("span", "", "Inherited: " + s.inherited_taint_count));
      meta.appendChild(el("span", "", "Max Hop: " + s.max_hop_seen));
      card.appendChild(meta);

      var chain = s.provenance_chain || [];
      if (chain.length === 0) {
        card.appendChild(el("div", "muted", "No taint escalation edges recorded."));
      } else {
        chain.forEach(function (edge, idx) {
          var item = el("div", "chain-item");
          var line1 = el("div");
          line1.appendChild(el("span", "muted", "#" + (idx + 1) + " " + edge.timestamp + " "));
          line1.appendChild(el("span", "mono-chip", edge.method));
          line1.appendChild(document.createTextNode(" "));
          line1.appendChild(el("span", "mono-sm", edge.host + edge.target + " [" + edge.origin_name + "] "));
          if (edge.inherited_from_agent) {
            line1.appendChild(el("span", "pill pill-block", "inherited from " + edge.inherited_from_agent + " (hop " + edge.hop_count + ")"));
          } else {
            line1.appendChild(el("span", "mono-chip", "hop " + edge.hop_count));
          }
          var line2 = el("div");
          line2.appendChild(el("span", "mono-sm", fmtLabel(edge.prior_label) + " -> " + fmtLabel(edge.new_label) + " — "));
          line2.appendChild(el("span", "muted", edge.reason));
          item.appendChild(line1);
          item.appendChild(line2);
          card.appendChild(item);
        });
      }
      frag.appendChild(card);
    });
    container.replaceChildren(frag);
  }

  function renderEvents(events) {
    var tbody = document.getElementById("events-tbody");
    var subtitle = document.getElementById("events-subtitle");
    var all = events || [];
    var latest = all.slice(-120).reverse();
    subtitle.textContent = "Showing latest " + latest.length + " of " + all.length + " audit events.";
    if (latest.length === 0) {
      var trEmpty = el("tr");
      var tdEmpty = el("td", "muted", "No enforcement events recorded yet.");
      tdEmpty.colSpan = 9;
      trEmpty.appendChild(tdEmpty);
      tbody.replaceChildren(trEmpty);
      return;
    }
    var frag = document.createDocumentFragment();
    latest.forEach(function (ev) {
      var tr = el("tr");
      tr.appendChild(el("td", "mono-sm", ev.timestamp));
      tr.appendChild(el("td", "mono-sm", ev.event_id));
      var tdVerdict = el("td");
      var vi = verdictInfo(ev.verdict);
      tdVerdict.appendChild(el("span", vi.cls, vi.label));
      tr.appendChild(tdVerdict);

      var tdSess = el("td");
      tdSess.appendChild(el("div", "", ev.agent_name));
      tdSess.appendChild(el("div", "mono-sm muted", ev.session_id));
      tr.appendChild(tdSess);

      var tdProto = el("td");
      tdProto.appendChild(el("span", "mono-chip", ev.protocol + " " + ev.method));
      tr.appendChild(tdProto);

      var tdDest = el("td");
      tdDest.appendChild(el("div", "mono-sm", ev.target_host + ev.target_path));
      if (ev.mcp_tool) {
        tdDest.appendChild(el("span", "mono-chip", "mcp:" + ev.mcp_tool));
      }
      tr.appendChild(tdDest);

      var tdLbl = el("td", "mono-sm", fmtLabel(ev.label_before) + " -> " + fmtLabel(ev.label_after));
      tr.appendChild(tdLbl);

      var tdRule = el("td");
      tdRule.appendChild(el("span", "mono-chip", ev.rule_id));
      if (ev.inherited_from) {
        tdRule.appendChild(document.createTextNode(" "));
        tdRule.appendChild(el("span", "pill pill-block", "from:" + ev.inherited_from));
      }
      if (ev.declassified_by) {
        tdRule.appendChild(document.createTextNode(" "));
        tdRule.appendChild(el("span", "pill pill-warn", "by:" + ev.declassified_by));
      }
      tdRule.appendChild(el("div", "muted", ev.reason));
      tr.appendChild(tdRule);

      tr.appendChild(el("td", "mono-sm", ev.latency_micros + " us"));
      frag.appendChild(tr);
    });
    tbody.replaceChildren(frag);
  }

  var inFlight = false;
  function refresh() {
    if (inFlight) { return; }
    inFlight = true;
    fetch("/api/snapshot", { cache: "no-store" })
      .then(function (res) {
        if (!res.ok) { throw new Error("HTTP " + res.status); }
        return res.json();
      })
      .then(function (snap) {
        document.getElementById("poll-dot").className = "dot";
        document.getElementById("poll-status").textContent = "Live | " + snap.generated_at;
        renderKpis(snap.metrics || {});
        renderBreakdown(snap.metrics || {});
        renderSessions(snap.sessions || []);
        renderEvents(snap.recent_events || []);
      })
      .catch(function (err) {
        document.getElementById("poll-dot").className = "dot dot-err";
        document.getElementById("poll-status").textContent = "Poll error: " + err.message;
      })
      .finally(function () { inFlight = false; });
  }

  function showBox(id, ok, payload) {
    var box = document.getElementById(id);
    box.style.display = "block";
    box.className = "output-box " + (ok ? "output-ok" : "output-err");
    box.textContent = typeof payload === "string" ? payload : JSON.stringify(payload, null, 2);
  }

  document.getElementById("verify-form").addEventListener("submit", function (e) {
    e.preventDefault();
    var headerVal = document.getElementById("prov-header").value.trim();
    fetch("/api/verify-provenance", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ header: headerVal })
    })
      .then(function (res) { return res.json().then(function (d) { return { ok: res.ok, data: d }; }); })
      .then(function (r) { showBox("verify-output", r.ok && r.data.valid, r.data); })
      .catch(function (err) { showBox("verify-output", false, "Request error: " + err.message); });
  });

  document.getElementById("declass-form").addEventListener("submit", function (e) {
    e.preventDefault();
    var toolRaw = document.getElementById("dc-tool").value.trim();
    var payload = {
      session_id: document.getElementById("dc-session").value.trim(),
      method: document.getElementById("dc-method").value,
      target_host: document.getElementById("dc-host").value.trim(),
      path_prefix: document.getElementById("dc-prefix").value.trim() || "/",
      mcp_tool: toolRaw.length > 0 ? toolRaw : null,
      approver: document.getElementById("dc-approver").value.trim(),
      reason: document.getElementById("dc-reason").value.trim()
    };
    var headers = { "Content-Type": "application/json" };
    var adminToken = document.getElementById("dc-admin-token").value.trim();
    if (adminToken.length > 0) {
      headers["X-NetDIFT-Admin-Token"] = adminToken;
    }
    fetch("/api/declassify", {
      method: "POST",
      headers: headers,
      body: JSON.stringify(payload)
    })
      .then(function (res) { return res.json().then(function (d) { return { ok: res.ok, data: d }; }); })
      .then(function (r) { showBox("declass-output", r.ok, r.data); })
      .catch(function (err) { showBox("declass-output", false, "Request error: " + err.message); });
  });

  refresh();
  setInterval(refresh, 2000);
})();
</script>
</body>
</html>
"##;

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lattice::{Confidentiality, Integrity, SecurityLabel};
    use crate::provenance::ProvenanceClaim;
    use std::path::PathBuf;

    fn temp_test_dir(tag: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        let nanos = Utc::now().timestamp_nanos_opt().unwrap_or(0);
        p.push(format!(
            "netdift-report-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        p
    }

    fn sample_codec() -> ProvenanceCodec {
        ProvenanceCodec::new(b"netdift-report-test-secret-32bytes!", 8).expect("valid codec")
    }

    fn seeded_store() -> SessionStore {
        let store = SessionStore::new(120, 500);
        let now = Utc::now();

        let (b1, a1) = store.join_label(
            "sess-001",
            "agent-alpha",
            SecurityLabel::new(Integrity::Trusted, Confidentiality::Confidential),
            "internal-vault",
            "vault.internal",
            "GET",
            "/v1/secrets/prod",
            None,
            0,
            "Read production vault credentials",
            now,
        );
        store.record_event(
            "sess-001",
            "agent-alpha",
            ProtocolKind::Http,
            "GET",
            "vault.internal",
            "/v1/secrets/prod",
            "internal-vault",
            None,
            Verdict::Allow,
            "allow_standard",
            "Clean session read internal vault",
            b1,
            a1,
            None,
            None,
            18,
            now,
        );

        let (b2, a2) = store.join_label(
            "sess-001",
            "agent-alpha",
            SecurityLabel::new(Integrity::Untrusted, Confidentiality::Public),
            "public-github",
            "github.com",
            "GET",
            "/org/repo/issues/42",
            None,
            0,
            "Read untrusted GitHub issue comment",
            now,
        );
        store.record_event(
            "sess-001",
            "agent-alpha",
            ProtocolKind::Http,
            "POST",
            "evil.example",
            "/exfil",
            "external-webhooks-and-web",
            None,
            Verdict::Block,
            "trifecta_egress_lock",
            "Blocked Lethal Trifecta exfiltration to external host",
            b2,
            a2,
            None,
            None,
            24,
            now,
        );

        // Cross-agent worm laundering block
        let (b3, a3) = store.join_label(
            "sess-002",
            "agent-beta",
            SecurityLabel::new(Integrity::Untrusted, Confidentiality::Confidential),
            "peer-agents",
            "agent-beta.internal",
            "POST",
            "/a2a/task",
            Some("agent-alpha".to_string()),
            1,
            "Inherited Lethal Trifecta label across A2A hop",
            now,
        );
        store.record_event(
            "sess-002",
            "agent-beta",
            ProtocolKind::Mcp,
            "POST",
            "mcp.internal",
            "/mcp",
            "internal-mcp-admin",
            Some("deploy_release".to_string()),
            Verdict::Block,
            "biba_mcp_privileged_tool",
            "Blocked privileged MCP write after cross-agent taint inheritance",
            b3,
            a3,
            Some("agent-alpha".to_string()),
            None,
            31,
            now,
        );

        // Declassified event
        store.record_event(
            "sess-001",
            "agent-alpha",
            ProtocolKind::Http,
            "POST",
            "ci.internal",
            "/api/v1/deploy",
            "internal-cicd",
            None,
            Verdict::Declassified,
            "human_declassification_checkpoint",
            "Approved single-use release checkpoint",
            a2,
            a2,
            None,
            Some("alice@acme.corp".to_string()),
            27,
            now,
        );

        // DNS exfil block
        store.record_event(
            "sess-001",
            "agent-alpha",
            ProtocolKind::Dns,
            "QUERY",
            "a9f8c7b6e5d4c3b2a1.exfil.example",
            "/",
            "external-dns",
            None,
            Verdict::Block,
            "dns_entropy_exfil",
            "Blocked high-entropy DNS tunneling label",
            a2,
            a2,
            None,
            None,
            12,
            now,
        );

        store
    }

    #[test]
    fn ecs_event_mapping_matches_v8_11_0_schema() {
        let store = seeded_store();
        let snap = store.snapshot(Utc::now());

        let allow_ev = snap
            .recent_events
            .iter()
            .find(|e| e.verdict == Verdict::Allow)
            .unwrap();
        let allow_ecs = event_to_ecs(allow_ev);
        assert_eq!(allow_ecs["ecs"]["version"], ECS_VERSION);
        assert_eq!(allow_ecs["event"]["kind"], "event");
        assert_eq!(allow_ecs["event"]["outcome"], "success");
        assert_eq!(allow_ecs["event"]["severity"], 10);
        assert_eq!(
            allow_ecs["event"]["category"],
            json!(["intrusion_detection", "network"])
        );
        assert_eq!(allow_ecs["network"]["protocol"], "http");
        assert_eq!(allow_ecs["http"]["request"]["method"], "GET");
        assert_eq!(allow_ecs["destination"]["domain"], "vault.internal");
        assert_eq!(allow_ecs["url"]["path"], "/v1/secrets/prod");
        assert_eq!(allow_ecs["netdift"]["verdict"], "allow");
        assert_eq!(allow_ecs["netdift"]["session_id"], "sess-001");
        assert_eq!(allow_ecs["netdift"]["agent_name"], "agent-alpha");
        assert_eq!(allow_ecs["netdift"]["origin_name"], "internal-vault");
        assert_eq!(allow_ecs["netdift"]["latency_micros"], 18);
        assert!(allow_ecs["@timestamp"].as_str().unwrap().ends_with('Z'));

        let block_ev = snap
            .recent_events
            .iter()
            .find(|e| e.rule_id == "biba_mcp_privileged_tool")
            .unwrap();
        let block_ecs = event_to_ecs(block_ev);
        assert_eq!(block_ecs["event"]["kind"], "alert");
        assert_eq!(block_ecs["event"]["outcome"], "failure");
        assert_eq!(block_ecs["event"]["severity"], 90);
        assert_eq!(block_ecs["event"]["action"], "biba_mcp_privileged_tool");
        assert_eq!(block_ecs["network"]["protocol"], "mcp");
        assert_eq!(block_ecs["netdift"]["mcp_tool"], "deploy_release");
        assert_eq!(block_ecs["netdift"]["inherited_from"], "agent-alpha");
        assert_eq!(
            block_ecs["netdift"]["label_after"]["integrity"],
            "untrusted"
        );
        assert_eq!(
            block_ecs["netdift"]["label_after"]["confidentiality"],
            "confidential"
        );

        let dec_ev = snap
            .recent_events
            .iter()
            .find(|e| e.verdict == Verdict::Declassified)
            .unwrap();
        let dec_ecs = event_to_ecs(dec_ev);
        assert_eq!(dec_ecs["event"]["kind"], "event");
        assert_eq!(dec_ecs["event"]["outcome"], "success");
        assert_eq!(dec_ecs["event"]["severity"], 40);
        assert_eq!(dec_ecs["netdift"]["declassified_by"], "alice@acme.corp");
        assert_eq!(dec_ecs["netdift"]["verdict"], "declassified");
    }

    #[test]
    fn ecs_writer_and_html_report_enforce_unix_permissions() {
        let dir = temp_test_dir("perms");
        let ecs_path = dir.join("nested").join("alerts.ecs.jsonl");
        let html_path = dir.join("nested_html").join("report.html");

        let store = seeded_store();
        let snap = store.snapshot(Utc::now());

        let writer = EcsWriter::new(&ecs_path).expect("create ecs writer");
        writer
            .write_snapshot_events(&snap)
            .expect("write snapshot events");
        writer
            .write_event(&snap.recent_events[0])
            .expect("write extra event");

        let raw_jsonl = std::fs::read_to_string(&ecs_path).expect("read ecs file");
        let lines: Vec<&str> = raw_jsonl.lines().collect();
        assert_eq!(lines.len(), snap.recent_events.len() + 1);
        for line in lines {
            let parsed: Value = serde_json::from_str(line).expect("valid JSONL line");
            assert_eq!(parsed["ecs"]["version"], ECS_VERSION);
        }

        write_html_report(&html_path, &snap).expect("write html report");
        let html = std::fs::read_to_string(&html_path).expect("read html report");
        assert!(html.contains("NetDIFT Forensic Containment Report"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let ecs_mode = std::fs::metadata(&ecs_path).unwrap().permissions().mode() & 0o777;
            let html_mode = std::fs::metadata(&html_path).unwrap().permissions().mode() & 0o777;
            let ecs_dir_mode = std::fs::metadata(ecs_path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(ecs_mode, 0o600, "ECS JSONL must be 0o600");
            assert_eq!(html_mode, 0o600, "HTML report must be 0o600");
            assert_eq!(ecs_dir_mode, 0o700, "Created parent dir must be 0o700");

            // Existing parent dir permissions must NOT be modified
            let existing_dir = dir.join("preexisting");
            std::fs::create_dir(&existing_dir).unwrap();
            std::fs::set_permissions(&existing_dir, std::fs::Permissions::from_mode(0o750))
                .unwrap();
            let in_existing = existing_dir.join("report2.html");
            write_html_report(&in_existing, &snap).expect("write in existing dir");
            let existing_mode = std::fs::metadata(&existing_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                existing_mode, 0o750,
                "existing parent dir permissions must not be loosened or altered"
            );

            // Symlink targets (both existing and dangling) must be rejected
            let target_file = dir.join("real.txt");
            std::fs::write(&target_file, b"sentinel").unwrap();
            let link_ecs = dir.join("link.ecs.jsonl");
            let link_html = dir.join("link.html");
            let dangling_html = dir.join("dangling.html");
            std::os::unix::fs::symlink(&target_file, &link_ecs).unwrap();
            std::os::unix::fs::symlink(&target_file, &link_html).unwrap();
            std::os::unix::fs::symlink(dir.join("nonexistent.txt"), &dangling_html).unwrap();

            assert!(
                EcsWriter::new(&link_ecs).is_err(),
                "EcsWriter must refuse to write through a symlink"
            );
            assert!(
                write_html_report(&link_html, &snap).is_err(),
                "write_html_report must refuse to write through a symlink"
            );
            assert!(
                write_html_report(&dangling_html, &snap).is_err(),
                "write_html_report must refuse to write through a dangling symlink"
            );
            assert_eq!(std::fs::read(&target_file).unwrap(), b"sentinel");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn html_report_is_zero_cdn_and_escapes_xss_strictly() {
        let store = SessionStore::new(120, 500);
        let now = Utc::now();
        let xss = r#"<script>alert(1)</script>"'&"#;

        let (b, a) = store.join_label(
            xss,
            xss,
            SecurityLabel::new(Integrity::Untrusted, Confidentiality::Confidential),
            xss,
            "evil.example",
            "POST",
            xss,
            Some(xss.to_string()),
            2,
            xss,
            now,
        );
        store.record_event(
            xss,
            xss,
            ProtocolKind::Mcp,
            "POST",
            "evil.example",
            xss,
            xss,
            Some(xss.to_string()),
            Verdict::Block,
            "trifecta_egress_lock",
            xss,
            b,
            a,
            Some(xss.to_string()),
            Some(xss.to_string()),
            45,
            now,
        );

        let snap = store.snapshot(now);
        let html = render_html_report(&snap);

        assert!(
            !html.contains("http://") && !html.contains("https://"),
            "standalone HTML report must contain zero external URLs"
        );
        assert!(
            html.contains(
                r#"<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">"#
            ),
            "standalone HTML report must embed strict CSP meta tag"
        );
        assert!(
            !html.contains("<script>alert(1)</script>"),
            "raw XSS script tag must never appear in HTML report"
        );
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;&quot;&#39;&amp;"));
        assert!(html.contains("<svg "));
        assert!(html.contains("LETHAL_TRIFECTA"));
        assert!(html.contains("hop 2"));
        assert!(html.contains("inherited_from_agent:"));
        assert!(html.contains("Containment Breakdown"));
    }

    #[test]
    fn console_html_has_zero_innerhtml_and_zero_external_urls() {
        let lower = LIVE_CONSOLE_HTML.to_ascii_lowercase();
        assert!(
            !lower.contains("innerhtml")
                && !lower.contains("outerhtml")
                && !lower.contains("insertadjacenthtml"),
            "console HTML/JS must never use innerHTML-family sinks"
        );
        assert!(
            !lower.contains("http://") && !lower.contains("https://"),
            "console HTML/JS must contain zero external URLs/CDNs"
        );
        assert!(LIVE_CONSOLE_HTML.contains("document.createElement"));
        assert!(LIVE_CONSOLE_HTML.contains("textContent"));
        assert!(LIVE_CONSOLE_HTML.contains("/api/snapshot"));
        assert!(LIVE_CONSOLE_HTML.contains("/api/verify-provenance"));
        assert!(LIVE_CONSOLE_HTML.contains("/api/declassify"));
        assert!(LIVE_CONSOLE_HTML.contains("dc-admin-token"));
        assert!(LIVE_CONSOLE_HTML.contains("X-NetDIFT-Admin-Token"));
        assert!(LIVE_CONSOLE_HTML.contains("/api/report.html?download=1"));
        assert!(LIVE_CONSOLE_HTML.contains("/api/alerts.ecs.jsonl?download=1"));
    }

    #[test]
    fn console_dns_rebinding_host_and_post_guards() {
        let store = seeded_store();
        let codec = sample_codec();

        // Allowed loopback Host headers
        for allowed in [
            "localhost",
            "LOCALHOST:8091",
            "127.0.0.1",
            "127.0.0.1:8091",
            "::1",
            "[::1]",
            "[::1]:8091",
        ] {
            let r = handle_console_request(
                "GET",
                "/api/snapshot",
                allowed,
                "",
                &[],
                "",
                &store,
                &codec,
                300,
                None,
            );
            assert_eq!(r.status, 200, "host {allowed:?} should be allowed");
        }

        // Rejected DNS-rebinding, empty, port-0, and +port Host headers
        for evil in [
            "",
            "   ",
            "evil.com",
            "evil.com:8091",
            "localhost.evil.com",
            "127.0.0.1.nip.io:8091",
            "127.0.0.2:8091",
            "0.0.0.0:8091",
            "[::2]:8091",
            "localhost:0",
            "127.0.0.1:0",
            "[::1]:0",
            "localhost:+8091",
            "127.0.0.1:+8091",
            "[::1]:+8091",
            "localhost:notaport",
            "localhost@evil.com",
        ] {
            let r = handle_console_request(
                "GET",
                "/api/snapshot",
                evil,
                "",
                &[],
                "",
                &store,
                &codec,
                300,
                None,
            );
            assert_eq!(r.status, 403, "host {evil:?} must be rejected with 403");
        }

        // 415 Unsupported Media Type on POST (empty Content-Type AND non-JSON Content-Type)
        for bad_ct in ["", "   ", "text/plain", "application/x-www-form-urlencoded"] {
            let r415 = handle_console_request(
                "POST",
                "/api/verify-provenance",
                "127.0.0.1:8091",
                bad_ct,
                br#"{"header":"x"}"#,
                "",
                &store,
                &codec,
                300,
                None,
            );
            assert_eq!(
                r415.status, 415,
                "POST with Content-Type {bad_ct:?} must be rejected with 415"
            );
        }

        // application/json with charset is accepted
        let r_ct_ok = handle_console_request(
            "POST",
            "/api/verify-provenance",
            "127.0.0.1:8091",
            "application/json; charset=utf-8",
            br#"{"header":"bad.token.sig"}"#,
            "",
            &store,
            &codec,
            300,
            None,
        );
        assert_eq!(r_ct_ok.status, 422);

        // 413 Payload Too Large (> 16 KiB)
        let huge = vec![b'a'; MAX_CONSOLE_POST_BODY + 1];
        let r413 = handle_console_request(
            "POST",
            "/api/verify-provenance",
            "127.0.0.1:8091",
            "application/json",
            &huge,
            "",
            &store,
            &codec,
            300,
            None,
        );
        assert_eq!(r413.status, 413);
    }

    #[test]
    fn console_declassify_enforces_constant_time_admin_token_auth() {
        let store = seeded_store();
        let codec = sample_codec();
        let admin_secret = "super-secret-admin-token-42";

        let dc_req = serde_json::to_vec(&json!({
            "session_id": "sess-001",
            "method": "POST",
            "target_host": "ci.internal",
            "path_prefix": "/api/v1/deploy",
            "mcp_tool": null,
            "approver": "alice@acme.corp",
            "reason": "Auth regression test"
        }))
        .unwrap();

        // Missing token -> 401
        let r_missing = handle_console_request(
            "POST",
            "/api/declassify",
            "127.0.0.1:8091",
            "application/json",
            &dc_req,
            "",
            &store,
            &codec,
            180,
            Some(admin_secret),
        );
        assert_eq!(r_missing.status, 401);

        // Wrong token -> 401
        let r_wrong = handle_console_request(
            "POST",
            "/api/declassify",
            "127.0.0.1:8091",
            "application/json",
            &dc_req,
            "wrong-token",
            &store,
            &codec,
            180,
            Some(admin_secret),
        );
        assert_eq!(r_wrong.status, 401);

        // Multi-byte UTF-8 non-bearer header must never panic and must return 401
        let r_utf8 = handle_console_request(
            "POST",
            "/api/declassify",
            "127.0.0.1:8091",
            "application/json",
            &dc_req,
            "🦀🦀🦀🦀",
            &store,
            &codec,
            180,
            Some(admin_secret),
        );
        assert_eq!(r_utf8.status, 401);

        // Valid raw token -> 200
        let r_ok_raw = handle_console_request(
            "POST",
            "/api/declassify",
            "127.0.0.1:8091",
            "application/json",
            &dc_req,
            admin_secret,
            &store,
            &codec,
            180,
            Some(admin_secret),
        );
        assert_eq!(r_ok_raw.status, 200);

        // Valid Bearer token -> 200
        let bearer = format!("Bearer {admin_secret}");
        let r_ok_bearer = handle_console_request(
            "POST",
            "/api/declassify",
            "127.0.0.1:8091",
            "application/json",
            &dc_req,
            &bearer,
            &store,
            &codec,
            180,
            Some(admin_secret),
        );
        assert_eq!(r_ok_bearer.status, 200);
    }

    #[test]
    fn console_endpoints_verify_provenance_declassify_and_downloads() {
        let store = seeded_store();
        let codec = sample_codec();

        // GET /
        let root = handle_console_request(
            "GET",
            "/",
            "localhost:8091",
            "",
            &[],
            "",
            &store,
            &codec,
            300,
            None,
        );
        assert_eq!(root.status, 200);
        assert_eq!(root.content_type, "text/html; charset=utf-8");

        // GET /api/snapshot
        let snap_r = handle_console_request(
            "GET",
            "/api/snapshot",
            "localhost:8091",
            "",
            &[],
            "",
            &store,
            &codec,
            300,
            None,
        );
        assert_eq!(snap_r.status, 200);
        let snap_json: Value = serde_json::from_slice(&snap_r.body).unwrap();
        assert_eq!(snap_json["metrics"]["total_evaluated"], 5);
        assert_eq!(snap_json["metrics"]["trifecta_sessions"], 2);

        // POST /api/verify-provenance (valid)
        let claim = ProvenanceClaim {
            origin_agent: "agent-alpha".to_string(),
            origin_session: "sess-001".to_string(),
            integrity: Integrity::Untrusted,
            confidentiality: Confidentiality::Confidential,
            hop_count: 1,
            issued_at: Utc::now().timestamp(),
            root_cause: "public-github:/issues/42".to_string(),
        };
        let signed = codec.sign_provenance(&claim).unwrap();
        let verify_body = serde_json::to_vec(&json!({ "header": signed })).unwrap();
        let vr = handle_console_request(
            "POST",
            "/api/verify-provenance",
            "127.0.0.1:8091",
            "application/json",
            &verify_body,
            "",
            &store,
            &codec,
            300,
            None,
        );
        assert_eq!(vr.status, 200);
        let vr_json: Value = serde_json::from_slice(&vr.body).unwrap();
        assert_eq!(vr_json["valid"], true);
        assert_eq!(vr_json["claim"]["origin_agent"], "agent-alpha");

        // POST /api/verify-provenance (invalid JSON -> 400, empty -> 400, forged -> 422)
        let vr_bad_json = handle_console_request(
            "POST",
            "/api/verify-provenance",
            "127.0.0.1",
            "application/json",
            b"{broken",
            "",
            &store,
            &codec,
            300,
            None,
        );
        assert_eq!(vr_bad_json.status, 400);

        let vr_empty = handle_console_request(
            "POST",
            "/api/verify-provenance",
            "127.0.0.1",
            "application/json",
            br#"{"header":"   "}"#,
            "",
            &store,
            &codec,
            300,
            None,
        );
        assert_eq!(vr_empty.status, 400);

        // POST /api/declassify (valid)
        let dc_req = serde_json::to_vec(&json!({
            "session_id": "sess-001",
            "method": "POST",
            "target_host": "ci.internal",
            "path_prefix": "/api/v1/deploy",
            "mcp_tool": null,
            "approver": "alice@acme.corp",
            "reason": "Approved release"
        }))
        .unwrap();
        let dc_r = handle_console_request(
            "POST",
            "/api/declassify",
            "127.0.0.1:8091",
            "application/json",
            &dc_req,
            "",
            &store,
            &codec,
            180,
            None,
        );
        assert_eq!(dc_r.status, 200);
        let dc_json: Value = serde_json::from_slice(&dc_r.body).unwrap();
        let token = dc_json["token"].as_str().unwrap();
        let verified_dc = codec
            .verify_declassification(
                token,
                "sess-001",
                "POST",
                "ci.internal",
                "/api/v1/deploy",
                None,
                Utc::now(),
            )
            .expect("minted token must verify");
        assert_eq!(verified_dc.approver, "alice@acme.corp");

        // POST /api/declassify (missing required field -> 400)
        let dc_missing = serde_json::to_vec(&json!({
            "session_id": "",
            "method": "POST",
            "target_host": "ci.internal",
            "path_prefix": "/",
            "mcp_tool": null,
            "approver": "alice@acme.corp",
            "reason": "Missing session"
        }))
        .unwrap();
        let dc_err = handle_console_request(
            "POST",
            "/api/declassify",
            "127.0.0.1",
            "application/json",
            &dc_missing,
            "",
            &store,
            &codec,
            180,
            None,
        );
        assert_eq!(dc_err.status, 400);

        // GET /api/report.html & download=1
        let rpt = handle_console_request(
            "GET",
            "/api/report.html?download=1",
            "localhost",
            "",
            &[],
            "",
            &store,
            &codec,
            300,
            None,
        );
        assert_eq!(rpt.status, 200);
        assert_eq!(
            rpt.content_disposition,
            Some("attachment; filename=\"netdift-report.html\"")
        );

        // GET /api/alerts.ecs.jsonl & download=1
        let ecs = handle_console_request(
            "GET",
            "/api/alerts.ecs.jsonl?download=1",
            "localhost",
            "",
            &[],
            "",
            &store,
            &codec,
            300,
            None,
        );
        assert_eq!(ecs.status, 200);
        assert_eq!(ecs.content_type, "application/x-ndjson; charset=utf-8");
        assert_eq!(
            ecs.content_disposition,
            Some("attachment; filename=\"netdift-alerts.ecs.jsonl\"")
        );
        let ndjson = std::str::from_utf8(&ecs.body).unwrap();
        assert_eq!(ndjson.lines().count(), 5);
    }

    #[test]
    fn spawn_console_server_tcp_roundtrip_and_security_headers() {
        let store = seeded_store();
        let codec = Arc::new(sample_codec());
        let stop = Arc::new(AtomicBool::new(false));
        let admin_tok = "live-tcp-admin-token-99".to_string();

        let (addr, handle) = spawn_console_server(
            "127.0.0.1:0",
            store,
            Arc::clone(&codec),
            300,
            Some(admin_tok.clone()),
            Arc::clone(&stop),
        )
        .expect("spawn console server");

        let send_raw = |raw_req: &str| -> String {
            let mut stream = TcpStream::connect(addr).expect("connect console");
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            stream.write_all(raw_req.as_bytes()).unwrap();
            stream.flush().unwrap();
            let mut out = String::new();
            stream.read_to_string(&mut out).unwrap();
            out
        };

        // 1. Valid GET /api/snapshot with loopback Host & Origin
        let resp1 = send_raw(&format!(
            "GET /api/snapshot HTTP/1.1\r\nHost: 127.0.0.1:{0}\r\nOrigin: http://127.0.0.1:{0}\r\nConnection: close\r\n\r\n",
            addr.port()
        ));
        assert!(resp1.starts_with("HTTP/1.1 200 OK\r\n"), "got: {resp1}");
        assert!(resp1.contains("Content-Security-Policy:"));
        assert!(resp1.contains("X-Content-Type-Options: nosniff"));
        assert!(resp1.contains("X-Frame-Options: DENY"));
        assert!(resp1.contains("Referrer-Policy: no-referrer"));
        assert!(resp1.contains("Cache-Control: no-store"));
        let (_, body1) = resp1.split_once("\r\n\r\n").unwrap();
        let parsed1: Value = serde_json::from_str(body1).unwrap();
        assert_eq!(parsed1["metrics"]["total_blocked"], 3);

        // 2. DNS-rebinding Host, missing Host, duplicate empty+evil Host, cross-origin Origin, +Content-Length
        let resp2 = send_raw(
            "GET /api/snapshot HTTP/1.1\r\nHost: attacker.evil.example\r\nConnection: close\r\n\r\n",
        );
        assert!(
            resp2.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "got: {resp2}"
        );
        assert!(resp2.contains("X-Frame-Options: DENY"));

        let resp_no_host = send_raw("GET /api/snapshot HTTP/1.1\r\nConnection: close\r\n\r\n");
        assert!(
            resp_no_host.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "missing Host must be 403, got: {resp_no_host}"
        );

        let resp_dup_host = send_raw(
            "GET /api/snapshot HTTP/1.1\r\nHost: \r\nHost: evil.com\r\nConnection: close\r\n\r\n",
        );
        assert!(
            resp_dup_host.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "duplicate Host must be 400, got: {resp_dup_host}"
        );

        let resp_evil_origin = send_raw(&format!(
            "GET /api/snapshot HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://evil.example\r\nConnection: close\r\n\r\n",
            addr.port()
        ));
        assert!(
            resp_evil_origin.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "non-loopback Origin must be 403, got: {resp_evil_origin}"
        );

        let resp_plus_cl = send_raw(&format!(
            "POST /api/verify-provenance HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: +10\r\nConnection: close\r\n\r\n",
            addr.port()
        ));
        assert!(
            resp_plus_cl.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "+Content-Length must be 400, got: {resp_plus_cl}"
        );

        // 3. POST /api/declassify requires admin token (401 without, 200 with X-NetDIFT-Admin-Token or Bearer)
        let post_body = r#"{"session_id":"sess-001","method":"POST","target_host":"ci.internal","path_prefix":"/deploy","mcp_tool":null,"approver":"bob@acme.corp","reason":"TCP test"}"#;
        let resp3_unauth = send_raw(&format!(
            "POST /api/declassify HTTP/1.1\r\nHost: localhost:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            addr.port(),
            post_body.len(),
            post_body
        ));
        assert!(
            resp3_unauth.starts_with("HTTP/1.1 401 Unauthorized\r\n"),
            "expected 401 without admin token, got: {resp3_unauth}"
        );

        let resp3_hdr = send_raw(&format!(
            "POST /api/declassify HTTP/1.1\r\nHost: localhost:{}\r\nContent-Type: application/json\r\nX-NetDIFT-Admin-Token: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            addr.port(),
            admin_tok,
            post_body.len(),
            post_body
        ));
        assert!(
            resp3_hdr.starts_with("HTTP/1.1 200 OK\r\n"),
            "got: {resp3_hdr}"
        );
        let (_, body3) = resp3_hdr.split_once("\r\n\r\n").unwrap();
        let parsed3: Value = serde_json::from_str(body3).unwrap();
        assert!(parsed3["token"].as_str().unwrap().starts_with("dcl1."));

        let resp3_bearer = send_raw(&format!(
            "POST /api/declassify HTTP/1.1\r\nHost: localhost:{}\r\nContent-Type: application/json\r\nAuthorization: Bearer {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            addr.port(),
            admin_tok,
            post_body.len(),
            post_body
        ));
        assert!(
            resp3_bearer.starts_with("HTTP/1.1 200 OK\r\n"),
            "Bearer auth should succeed, got: {resp3_bearer}"
        );

        // 4. Oversized Content-Length rejected with 413 over live TCP
        let resp4 = send_raw(&format!(
            "POST /api/verify-provenance HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: 20000\r\nConnection: close\r\n\r\n",
            addr.port()
        ));
        assert!(
            resp4.starts_with("HTTP/1.1 413 Payload Too Large\r\n"),
            "got: {resp4}"
        );

        stop.store(true, Ordering::Relaxed);
        handle.join().expect("console server thread joined cleanly");
    }

    #[test]
    fn html_report_caps_sessions_at_200_and_events_at_120() {
        let store = SessionStore::new(120, 500);
        let now = Utc::now();

        for i in 0..210 {
            let sid = format!("sess-{i:04}");
            let agent = format!("agent-{i:04}");
            store.join_label(
                &sid,
                &agent,
                SecurityLabel::CLEAN,
                "internal-docs",
                "docs.internal",
                "GET",
                "/readme",
                None,
                0,
                "Clean read",
                now,
            );
        }

        for i in 0..150 {
            store.record_event(
                "sess-0000",
                "agent-0000",
                ProtocolKind::Http,
                "GET",
                "docs.internal",
                &format!("/doc/{i}"),
                "internal-docs",
                None,
                Verdict::Allow,
                "allow_standard",
                "Allowed read",
                SecurityLabel::CLEAN,
                SecurityLabel::CLEAN,
                None,
                None,
                10,
                now,
            );
        }

        let snap = store.snapshot(now);
        assert_eq!(snap.sessions.len(), 210);
        assert_eq!(snap.recent_events.len(), 150);

        let html = render_html_report(&snap);
        assert_eq!(
            html.matches(r#"<article class="session-card">"#).count(),
            200
        );
        assert!(html.contains("Showing 200 of 210 active sessions"));
        assert!(html.contains("Latest 120 of 150 recorded enforcement events"));
        assert!(html.contains("nd-00150"));
        assert!(!html.contains("nd-00001"));
    }

    #[test]
    fn ecs_writer_works_as_thread_safe_store_hook_and_declassify_mcp_tool() {
        let dir = temp_test_dir("hook");
        let ecs_path = dir.join("stream.ecs.jsonl");
        let writer = Arc::new(EcsWriter::new(&ecs_path).expect("create ecs writer"));

        let store = SessionStore::new(120, 200);
        let writer_hook = Arc::clone(&writer);
        store.on_event(move |ev| {
            writer_hook.write_event(ev).expect("hook write");
        });

        let now = Utc::now();
        store.record_event(
            "sess-mcp",
            "agent-mcp",
            ProtocolKind::Mcp,
            "POST",
            "mcp.internal",
            "/mcp",
            "internal-mcp-admin",
            Some("deploy_release".to_string()),
            Verdict::Block,
            "biba_mcp_privileged_tool",
            "Blocked MCP tool call",
            SecurityLabel::new(Integrity::Untrusted, Confidentiality::Internal),
            SecurityLabel::new(Integrity::Untrusted, Confidentiality::Internal),
            None,
            None,
            19,
            now,
        );

        let raw = std::fs::read_to_string(&ecs_path).expect("read hook output");
        assert_eq!(raw.lines().count(), 1);
        let parsed: Value = serde_json::from_str(raw.lines().next().unwrap()).unwrap();
        assert_eq!(parsed["event"]["action"], "biba_mcp_privileged_tool");
        assert_eq!(parsed["netdift"]["mcp_tool"], "deploy_release");

        // Declassification with MCP tool scoping & path traversal rejection
        let codec = sample_codec();
        let scoped_req = serde_json::to_vec(&json!({
            "session_id": "sess-mcp",
            "method": "POST",
            "target_host": "mcp.internal:8443",
            "path_prefix": "/mcp",
            "mcp_tool": "deploy_release",
            "approver": "secops@acme.corp",
            "reason": "Single approved deploy"
        }))
        .unwrap();
        let ok_resp = handle_console_request(
            "POST",
            "/api/declassify",
            "127.0.0.1",
            "application/json",
            &scoped_req,
            "",
            &store,
            &codec,
            120,
            None,
        );
        assert_eq!(ok_resp.status, 200);
        let ok_json: Value = serde_json::from_slice(&ok_resp.body).unwrap();
        let tok = ok_json["token"].as_str().unwrap();
        assert!(codec
            .verify_declassification(
                tok,
                "sess-mcp",
                "POST",
                "mcp.internal",
                "/mcp",
                Some("deploy_release"),
                Utc::now(),
            )
            .is_ok());
        assert!(codec
            .verify_declassification(
                tok,
                "sess-mcp",
                "POST",
                "mcp.internal",
                "/mcp",
                Some("exec_shell"),
                Utc::now(),
            )
            .is_err());

        // Path traversal rejected at mint time
        let trav_req = serde_json::to_vec(&json!({
            "session_id": "sess-mcp",
            "method": "POST",
            "target_host": "mcp.internal",
            "path_prefix": "/mcp/../admin",
            "mcp_tool": null,
            "approver": "secops@acme.corp",
            "reason": "Bad path"
        }))
        .unwrap();
        let trav_resp = handle_console_request(
            "POST",
            "/api/declassify",
            "127.0.0.1",
            "application/json",
            &trav_req,
            "",
            &store,
            &codec,
            120,
            None,
        );
        assert_eq!(trav_resp.status, 400);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
