#![no_main]

use libfuzzer_sys::fuzz_target;

// The first byte selects the request method, because HEAD changes response framing.
fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    let method = match sel % 4 {
        0 => "GET",
        1 => "HEAD",
        2 => "POST",
        _ => "DELETE",
    };
    netdift::proxy::fuzzing::parse_response(method, rest);
});
