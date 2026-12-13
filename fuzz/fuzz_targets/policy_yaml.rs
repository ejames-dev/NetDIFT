#![no_main]

use libfuzzer_sys::fuzz_target;
use netdift::policy::PolicyConfig;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let _ = netdift::yamlmini::parse_value(s);
    if let Ok(mut cfg) = netdift::yamlmini::from_str::<PolicyConfig>(s) {
        if cfg.validate().is_ok() {
            let _ = cfg.classify_host("fuzz.example");
        }
    }
});
