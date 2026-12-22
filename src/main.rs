//! NetDIFT CLI — Deterministic network-layer Dynamic Information Flow Tracking
//! (DIFT) and monotonic capability-attenuation gateway for AI agents.

use chrono::Utc;
use clap::{Parser, Subcommand};
use netdift::bench::run_benchmark;
use netdift::demo::{run_demo, DemoOptions};
use netdift::dns::{spawn_dns_server, spawn_dns_server_per_client};
use netdift::evaluator::Evaluator;
use netdift::otlp::OtlpExporter;
use netdift::policy::PolicyConfig;
use netdift::provenance::ProvenanceCodec;
use netdift::proxy::{spawn_proxy_server, ProxyOptions};
use netdift::report::{spawn_console_server, EcsWriter};
use netdift::store::SessionStore;
use rand::rngs::OsRng;
use rand::RngCore;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

const MAX_SECRET_FILE_BYTES: u64 = 4096;

#[derive(Parser)]
#[command(
    name = "netdift",
    version,
    about = "Deterministic network-layer Dynamic Information Flow Tracking (DIFT) & monotonic capability-attenuation gateway for AI agents"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run the live HTTP/MCP/A2A wire proxy, UDP DNS entropy guard, and loopback Admin Web Console
    Serve {
        /// Path to YAML/JSON policy file (uses built-in defaults if omitted)
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Override HTTP/MCP/A2A proxy listen address
        #[arg(long)]
        proxy_listen: Option<String>,
        /// Override UDP DNS guard listen address (pass "" to disable)
        #[arg(long)]
        dns_listen: Option<String>,
        /// Forward allowed DNS queries to this resolver (ip:port, or an IP for port 53). Without
        /// it, the guard answers every allowed A query with 127.0.0.1
        #[arg(long)]
        dns_upstream: Option<String>,
        /// Override loopback Admin Web Console listen address (pass "" to disable)
        #[arg(long)]
        admin_listen: Option<String>,
        /// Optional path to append Elastic Common Schema v8.11.0 JSONL audit logs
        #[arg(long)]
        ecs_out: Option<PathBuf>,
        /// Optional OTLP/HTTP traces endpoint to export audit events as OpenTelemetry spans
        /// (for example http://127.0.0.1:4318/v1/traces)
        #[arg(long)]
        otlp_endpoint: Option<String>,
        /// Allow --otlp-endpoint to send unencrypted audit events, which can contain secrets
        /// from blocked requests, to a collector on another machine
        #[arg(long)]
        allow_remote_otlp: bool,
        /// Lock all HTTP proxy requests to a single session ID (recommended for single-agent sidecars)
        #[arg(long)]
        lock_session: bool,
        /// Disable the per-client taint floor. Sessions from the same client address then no
        /// longer share taint, and UDP DNS falls back to the gateway-wide high-water mark.
        #[arg(long)]
        no_client_binding: bool,
        /// Explicitly allow binding DNS or Admin Console on non-loopback interfaces
        #[arg(long)]
        allow_non_loopback: bool,
    },

    /// Run the self-contained 8-step red-team containment demo (Vault + Poisoned Issue + Exfil + Pivot + DNS + Worm + Declassify)
    Demo {
        /// Optional YAML/JSON policy file path
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Optional path to write ECS v8.11.0 JSONL events
        #[arg(long)]
        ecs_out: Option<PathBuf>,
        /// Optional path to write standalone dark-mode HTML forensic report
        #[arg(long)]
        html: Option<PathBuf>,
        /// Keep live Admin Web Console open after demo completes
        #[arg(long)]
        keep_alive: bool,
        /// Admin Web Console bind address when --keep-alive is set (loopback only)
        #[arg(long, default_value = "127.0.0.1:8091")]
        admin_listen: String,
    },

    /// Run the reproducible 5-scenario containment & wire-latency benchmark suite
    Bench {
        /// Number of sessions per scenario cohort
        #[arg(long, default_value_t = 10)]
        sessions: usize,
    },

    /// Mint a single-use, strictly scoped human DeclassificationToken (X-NetDIFT-Declassify)
    Declassify {
        #[arg(long)]
        session: String,
        #[arg(long)]
        method: String,
        #[arg(long)]
        host: String,
        #[arg(long, default_value = "/")]
        path: String,
        #[arg(long)]
        mcp_tool: Option<String>,
        #[arg(long)]
        approver: String,
        #[arg(long)]
        reason: String,
        #[arg(long, default_value_t = 300)]
        ttl: u64,
        /// Maximum cross-agent provenance hops (for codec configuration)
        #[arg(long, default_value_t = 8)]
        max_hops: u8,
        /// Read master secret from file (recommended; otherwise reads NETDIFT_SECRET env var)
        #[arg(long)]
        secret_file: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },

    /// Verify and decode an X-NetDIFT-Provenance header offline using HMAC-SHA256
    VerifyProvenance {
        /// The raw X-NetDIFT-Provenance header string
        header: String,
        /// Maximum cross-agent provenance hops allowed
        #[arg(long, default_value_t = 8)]
        max_hops: u8,
        /// Read master secret from file (recommended; otherwise reads NETDIFT_SECRET env var)
        #[arg(long)]
        secret_file: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

fn main() {
    let cli = Cli::parse();
    let res = match cli.command {
        Commands::Serve {
            policy,
            proxy_listen,
            dns_listen,
            dns_upstream,
            admin_listen,
            ecs_out,
            otlp_endpoint,
            allow_remote_otlp,
            lock_session,
            no_client_binding,
            allow_non_loopback,
        } => cmd_serve(
            policy,
            proxy_listen,
            dns_listen,
            dns_upstream,
            admin_listen,
            ecs_out,
            otlp_endpoint,
            allow_remote_otlp,
            lock_session,
            !no_client_binding,
            allow_non_loopback,
        ),
        Commands::Demo {
            policy,
            ecs_out,
            html,
            keep_alive,
            admin_listen,
        } => {
            if keep_alive && !is_loopback_addr(&admin_listen) {
                Err(format!(
                    "demo --admin-listen ({admin_listen}) must be a loopback address"
                ))
            } else {
                let mut secret = DemoOptions::default().secret;
                if keep_alive {
                    let mut buf = [0u8; 32];
                    OsRng.fill_bytes(&mut buf);
                    secret = hex::encode(buf);
                }
                let mut stdout = io::stdout();
                run_demo(
                    &DemoOptions {
                        policy_path: policy,
                        ecs_out,
                        html_out: html,
                        keep_alive,
                        admin_listen,
                        secret,
                    },
                    &mut stdout,
                )
                .map(|_| ())
            }
        }
        Commands::Bench { sessions } => {
            let mut stdout = io::stdout();
            run_benchmark(sessions, &mut stdout).map(|_| ())
        }
        Commands::Declassify {
            session,
            method,
            host,
            path,
            mcp_tool,
            approver,
            reason,
            ttl,
            max_hops,
            secret_file,
            json,
        } => cmd_declassify(
            &session,
            &method,
            &host,
            &path,
            mcp_tool,
            &approver,
            &reason,
            ttl,
            max_hops,
            secret_file,
            json,
        ),
        Commands::VerifyProvenance {
            header,
            max_hops,
            secret_file,
            json,
        } => cmd_verify_provenance(&header, max_hops, secret_file, json),
    };

    if let Err(err) = res {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

fn is_loopback_addr(addr: &str) -> bool {
    addr.parse::<SocketAddr>()
        .is_ok_and(|sa| sa.ip().is_loopback())
}

fn resolve_admin_token() -> (String, bool) {
    if let Ok(v) = std::env::var("NETDIFT_ADMIN_TOKEN") {
        let trimmed = v.trim();
        if trimmed.len() >= 16 {
            return (trimmed.to_string(), false);
        }
    }
    let mut buf = [0u8; 24];
    OsRng.fill_bytes(&mut buf);
    (hex::encode(buf), true)
}

#[allow(clippy::too_many_arguments)]
fn cmd_serve(
    policy_path: Option<PathBuf>,
    proxy_listen: Option<String>,
    dns_listen: Option<String>,
    dns_upstream: Option<String>,
    admin_listen: Option<String>,
    ecs_out: Option<PathBuf>,
    otlp_endpoint: Option<String>,
    allow_remote_otlp: bool,
    lock_session: bool,
    bind_client_taint: bool,
    allow_non_loopback: bool,
) -> Result<(), String> {
    let mut cfg = match policy_path {
        Some(p) => PolicyConfig::load_file(p)?,
        None => PolicyConfig::default(),
    };
    if let Some(p) = proxy_listen {
        cfg.server.proxy_listen = p;
    }
    if let Some(d) = dns_listen {
        cfg.server.dns_listen = d;
    }
    if let Some(u) = dns_upstream {
        cfg.dns.upstream = u;
    }
    if let Some(a) = admin_listen {
        cfg.server.admin_listen = a;
    }
    if let Some(e) = ecs_out {
        cfg.telemetry.ecs_output_path = e.to_string_lossy().to_string();
    }
    if let Some(o) = otlp_endpoint {
        cfg.telemetry.otlp_endpoint = o;
    }
    cfg.validate()?;

    if !allow_non_loopback {
        if !cfg.server.admin_listen.is_empty() && !is_loopback_addr(&cfg.server.admin_listen) {
            return Err(format!(
                "refusing non-loopback admin_listen ({}) without --allow-non-loopback",
                cfg.server.admin_listen
            ));
        }
        if cfg.dns.enabled
            && !cfg.server.dns_listen.is_empty()
            && !is_loopback_addr(&cfg.server.dns_listen)
        {
            return Err(format!(
                "refusing non-loopback dns_listen ({}) without --allow-non-loopback",
                cfg.server.dns_listen
            ));
        }
    }

    let (secret, ephemeral) = cfg.resolve_secret()?;
    if ephemeral {
        eprintln!("warning: using auto-generated ephemeral secret; set NETDIFT_SECRET (>=32 random bytes) in production");
    } else if secret.len() < 32 {
        eprintln!("warning: master secret is shorter than 32 bytes; >=32 random bytes recommended");
    }

    let policy = Arc::new(cfg);
    let codec = Arc::new(ProvenanceCodec::new(
        &secret,
        policy.server.max_provenance_hops,
    )?);
    let store = SessionStore::new(
        policy.server.session_ttl_minutes,
        policy.telemetry.max_events_in_memory,
    );

    if !policy.telemetry.ecs_output_path.is_empty() {
        let writer = Arc::new(EcsWriter::new(&policy.telemetry.ecs_output_path)?);
        let w = Arc::clone(&writer);
        store.on_event(move |ev| {
            if let Err(e) = w.write_event(ev) {
                eprintln!("warning: failed to write ECS event: {e}");
            }
        });
    }

    if !policy.telemetry.otlp_endpoint.is_empty() {
        let exporter = Arc::new(
            OtlpExporter::spawn(&policy.telemetry.otlp_endpoint, allow_remote_otlp).map_err(
                |e| {
                    if allow_remote_otlp {
                        e
                    } else {
                        format!("{e} (use a local collector, or pass --allow-remote-otlp)")
                    }
                },
            )?,
        );
        println!(
            "NetDIFT exporting OTLP spans to {}",
            policy.telemetry.otlp_endpoint
        );
        let x = Arc::clone(&exporter);
        store.on_event(move |ev| x.export(ev));
    }

    let evaluator = Arc::new(Evaluator::new(
        Arc::clone(&policy),
        Arc::clone(&codec),
        store.clone(),
    ));
    let stop = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::new();

    if !policy.server.proxy_listen.is_empty() {
        let proxy_opts = ProxyOptions {
            lock_session,
            bind_client_taint,
            ..ProxyOptions::default()
        };
        let (addr, h) = spawn_proxy_server(
            &policy.server.proxy_listen,
            Arc::clone(&evaluator),
            proxy_opts,
            Arc::clone(&stop),
        )?;
        println!("NetDIFT HTTP/MCP/A2A proxy listening on http://{addr}");
        handles.push(h);
    }

    if policy.dns.enabled && !policy.server.dns_listen.is_empty() {
        let (addr, h, mode) = if bind_client_taint {
            let (addr, h) = spawn_dns_server_per_client(
                &policy.server.dns_listen,
                Arc::clone(&evaluator),
                "agent-dns".to_string(),
                Arc::clone(&stop),
            )?;
            (addr, h, "per-client lattice mode")
        } else {
            // Use "*" fail-closed high-water mark so UDP DNS tracks taint across active HTTP sessions.
            let (addr, h) = spawn_dns_server(
                &policy.server.dns_listen,
                Arc::clone(&evaluator),
                "*".to_string(),
                "agent-dns".to_string(),
                Arc::clone(&stop),
            )?;
            (addr, h, "high-water lattice mode")
        };
        println!("NetDIFT UDP DNS entropy guard listening on udp://{addr} ({mode})");
        if policy.dns.upstream.is_empty() {
            println!(
                "NetDIFT DNS forwarding is off; allowed A queries are answered with 127.0.0.1"
            );
        } else {
            println!(
                "NetDIFT forwarding allowed DNS queries to {}",
                policy.dns.upstream
            );
        }
        handles.push(h);
    }

    if !policy.server.admin_listen.is_empty() {
        let (admin_token, generated) = resolve_admin_token();
        let (addr, h) = spawn_console_server(
            &policy.server.admin_listen,
            store,
            Arc::clone(&codec),
            policy.server.declassification_ttl_seconds,
            Some(admin_token.clone()),
            Arc::clone(&stop),
        )?;
        println!("NetDIFT Admin Web Console listening on http://{addr}");
        if generated {
            println!("NetDIFT Admin Token (ephemeral, for POST /api/declassify): {admin_token}");
        } else {
            println!("NetDIFT Admin Token loaded from NETDIFT_ADMIN_TOKEN");
        }
        handles.push(h);
    }

    println!("Press Ctrl+C to shut down NetDIFT.");
    while !stop.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(250));
    }
    for h in handles {
        let _ = h.join();
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_declassify(
    session: &str,
    method: &str,
    host: &str,
    path: &str,
    mcp_tool: Option<String>,
    approver: &str,
    reason: &str,
    ttl: u64,
    max_hops: u8,
    secret_file: Option<PathBuf>,
    as_json: bool,
) -> Result<(), String> {
    let secret = load_cli_secret(secret_file)?;
    let codec = ProvenanceCodec::new(&secret, max_hops)?;
    let (token, claim) = codec.mint_declassification(
        session,
        method,
        host,
        path,
        mcp_tool,
        approver,
        reason,
        ttl,
        Utc::now(),
    )?;

    if as_json {
        let out = serde_json::json!({ "token": token, "claim": claim });
        println!(
            "{}",
            serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
        );
    } else {
        println!("NetDIFT Single-Use Scoped Declassification Token");
        println!("  Header    : X-NetDIFT-Declassify: {token}");
        println!("  JTI Nonce : {}", claim.jti);
        println!(
            "  Scope     : session={} {} {}{}",
            claim.session_id, claim.method, claim.target_host, claim.path_prefix
        );
        if let Some(ref t) = claim.mcp_tool {
            println!("  MCP Tool  : {t}");
        }
        println!("  Approver  : {} ({})", claim.approver, claim.reason);
        println!("  Expires   : unix {}", claim.expires_at);
    }
    Ok(())
}

fn cmd_verify_provenance(
    header: &str,
    max_hops: u8,
    secret_file: Option<PathBuf>,
    as_json: bool,
) -> Result<(), String> {
    let secret = load_cli_secret(secret_file)?;
    let codec = ProvenanceCodec::new(&secret, max_hops)?;
    let claim = codec.verify_provenance(header)?;

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&claim).map_err(|e| e.to_string())?
        );
    } else {
        println!("NetDIFT Cross-Agent Provenance — VERIFIED (HMAC-SHA256 OK)");
        println!("  Origin Agent   : {}", claim.origin_agent);
        println!("  Origin Session : {}", claim.origin_session);
        println!(
            "  Security Label : ({}, {}) [{}]",
            claim.integrity,
            claim.confidentiality,
            claim.label().posture_badge()
        );
        println!("  Hop Count      : {}", claim.hop_count);
        println!("  Root Cause     : {}", claim.root_cause);
    }
    Ok(())
}

fn load_cli_secret(secret_file: Option<PathBuf>) -> Result<Vec<u8>, String> {
    if let Some(path) = secret_file {
        let meta = fs::metadata(&path).map_err(|e| format!("stat secret file {:?}: {e}", path))?;
        if meta.len() > MAX_SECRET_FILE_BYTES {
            return Err(format!(
                "secret file {:?} exceeds {} byte limit",
                path, MAX_SECRET_FILE_BYTES
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                eprintln!(
                    "warning: secret file {:?} has permissive mode {:04o}; recommend chmod 0600",
                    path, mode
                );
            }
        }
        let raw =
            fs::read_to_string(&path).map_err(|e| format!("read secret file {:?}: {e}", path))?;
        let trimmed = raw.trim();
        if trimmed.len() < 16 {
            return Err("secret file must contain at least 16 bytes".to_string());
        }
        return Ok(trimmed.as_bytes().to_vec());
    }
    if let Ok(env_val) = std::env::var("NETDIFT_SECRET") {
        let trimmed = env_val.trim();
        if trimmed.len() >= 16 {
            return Ok(trimmed.as_bytes().to_vec());
        }
        return Err("NETDIFT_SECRET must be at least 16 bytes".to_string());
    }
    Err("no secret provided: set NETDIFT_SECRET or pass --secret-file".to_string())
}
