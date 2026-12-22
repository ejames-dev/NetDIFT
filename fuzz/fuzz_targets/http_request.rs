#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    netdift::proxy::fuzzing::parse_request(data);
});
