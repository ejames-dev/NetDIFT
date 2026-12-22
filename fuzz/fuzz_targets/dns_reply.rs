#![no_main]

use libfuzzer_sys::fuzz_target;

// Input layout: qtype selector, two flag bytes, answer count, authority count, records.
fuzz_target!(|data: &[u8]| {
    let [sel, flags_hi, flags_lo, answers, authority, records @ ..] = data else {
        return;
    };
    let qtype = [1, 2, 5, 6, 12, 15, 28, 33][usize::from(sel % 8)];
    netdift::dns::fuzzing::parse_upstream_reply(
        qtype,
        [flags_hi & 0x07, *flags_lo],
        [*answers, *authority],
        records,
    );
});
