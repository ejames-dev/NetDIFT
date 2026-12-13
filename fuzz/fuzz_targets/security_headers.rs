#![no_main]

use chrono::Utc;
use libfuzzer_sys::fuzz_target;
use netdift::provenance::ProvenanceCodec;
use std::sync::OnceLock;

fn codec() -> &'static ProvenanceCodec {
    static CODEC: OnceLock<ProvenanceCodec> = OnceLock::new();
    CODEC.get_or_init(|| ProvenanceCodec::new(b"netdift-fuzz-header-secret-0001", 8).unwrap())
}

// Arbitrary input must never verify: forging a MAC is the property under test.
fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    assert!(codec().verify_provenance(s).is_err());
    assert!(codec()
        .verify_declassification(
            s,
            "fuzz-sess",
            "POST",
            "ci.internal",
            "/deploy",
            None,
            Utc::now()
        )
        .is_err());
});
