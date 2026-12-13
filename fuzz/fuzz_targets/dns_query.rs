#![no_main]

use chrono::Utc;
use libfuzzer_sys::fuzz_target;
use netdift::dns::{build_dns_response, evaluate_dns_query, parse_dns_query};
use netdift::evaluator::Evaluator;
use netdift::lattice::{Confidentiality, Integrity, SecurityLabel};
use netdift::policy::PolicyConfig;
use netdift::provenance::ProvenanceCodec;
use netdift::store::SessionStore;
use std::sync::{Arc, OnceLock};

fn evaluator() -> &'static Evaluator {
    static EVAL: OnceLock<Evaluator> = OnceLock::new();
    EVAL.get_or_init(|| {
        let codec = ProvenanceCodec::new(b"netdift-fuzz-dns-secret-key-0001", 8).unwrap();
        let store = SessionStore::new(120, 50);
        let eval = Evaluator::new(Arc::new(PolicyConfig::default()), Arc::new(codec), store);
        // A Lethal Trifecta session exercises every DNS refusal branch.
        eval.store().join_label(
            "fuzz-sess",
            "fuzz-agent",
            SecurityLabel::new(Integrity::Untrusted, Confidentiality::Confidential),
            "fuzz",
            "fuzz.example",
            "GET",
            "/",
            None,
            0,
            "fuzz setup",
            Utc::now(),
        );
        eval
    })
}

fuzz_target!(|data: &[u8]| {
    if let Ok(q) = parse_dns_query(data) {
        assert!(q.qname.len() <= 255);
        let _ = build_dns_response(data, 0, Some([127, 0, 0, 1]));
        let _ = build_dns_response(data, 5, None);
    }
    let _ = evaluate_dns_query(evaluator(), "fuzz-sess", "fuzz-agent", data, Utc::now());
});
