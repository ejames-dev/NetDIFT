#![no_main]

use libfuzzer_sys::fuzz_target;
use netdift::evaluator::{inspect_mcp_body, Evaluator};

fuzz_target!(|data: &[u8]| {
    let _ = inspect_mcp_body(data);
    let _ = Evaluator::extract_mcp_tool(data);
});
