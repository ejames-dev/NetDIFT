//! Bounded, zero-dependency YAML 1.2 subset (and JSON) parser producing
//! `serde_json::Value` for declarative NetDIFT policy files.

use serde::de::DeserializeOwned;
use serde_json::{Map, Number, Value};

const MAX_INPUT_BYTES: usize = 10 * 1024 * 1024; // 10 MiB
const MAX_NESTING_DEPTH: usize = 64;

#[derive(Debug, Clone)]
struct Line {
    num: usize,
    indent: usize,
    text: String,
}

/// Parse YAML (or JSON) text and deserialize strictly into `T`.
pub fn from_str<T: DeserializeOwned>(input: &str) -> Result<T, String> {
    if input.len() > MAX_INPUT_BYTES {
        return Err(format!(
            "yamlmini: input exceeds maximum size of {} bytes",
            MAX_INPUT_BYTES
        ));
    }
    let trimmed = input.trim();
    if trimmed.is_empty() {
        let empty = Value::Object(Map::new());
        return serde_json::from_value(empty)
            .map_err(|e| format!("yamlmini: decode empty document: {e}"));
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return serde_json::from_str(trimmed).map_err(|e| format!("yamlmini: parse json: {e}"));
    }
    let val = parse_value(input)?;
    serde_json::from_value(val).map_err(|e| format!("yamlmini: decode into target: {e}"))
}

/// Parse YAML (or JSON) text into a `serde_json::Value`.
pub fn parse_value(input: &str) -> Result<Value, String> {
    if input.len() > MAX_INPUT_BYTES {
        return Err(format!(
            "yamlmini: input exceeds maximum size of {} bytes",
            MAX_INPUT_BYTES
        ));
    }
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return serde_json::from_str(trimmed).map_err(|e| format!("yamlmini: parse json: {e}"));
    }
    let lines = tokenize_lines(input);
    if lines.is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    let mut parser = Parser { lines, pos: 0 };
    parser.parse_block(0)
}

fn tokenize_lines(input: &str) -> Vec<Line> {
    let mut out = Vec::new();
    for (idx, raw) in input.replace("\r\n", "\n").split('\n').enumerate() {
        let cleaned = strip_comment(raw);
        let t = cleaned.trim();
        if t.is_empty() || t == "---" || t == "..." {
            continue;
        }
        let indent = cleaned.bytes().take_while(|&b| b == b' ').count();
        out.push(Line {
            num: idx + 1,
            indent,
            text: cleaned[indent..].trim().to_string(),
        });
    }
    out
}

fn strip_comment(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (i, &c) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if c == b'\\' && in_double {
            escaped = true;
            continue;
        }
        if c == b'\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if c == b'"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if c == b'#'
            && !in_single
            && !in_double
            && (i == 0 || bytes[i - 1] == b' ' || bytes[i - 1] == b'\t')
        {
            return &s[..i];
        }
    }
    s
}

struct Parser {
    lines: Vec<Line>,
    pos: usize,
}

impl Parser {
    fn parse_block(&mut self, depth: usize) -> Result<Value, String> {
        if depth > MAX_NESTING_DEPTH {
            return Err(format!(
                "yamlmini: maximum nesting depth ({}) exceeded",
                MAX_NESTING_DEPTH
            ));
        }
        if self.pos >= self.lines.len() {
            return Ok(Value::Null);
        }
        let cur = &self.lines[self.pos];
        if is_seq_item(&cur.text) {
            let indent = cur.indent;
            self.parse_sequence(indent, depth + 1)
        } else {
            let indent = cur.indent;
            self.parse_mapping(indent, depth + 1)
        }
    }

    fn parse_sequence(&mut self, seq_indent: usize, depth: usize) -> Result<Value, String> {
        if depth > MAX_NESTING_DEPTH {
            return Err(format!(
                "yamlmini: maximum nesting depth ({}) exceeded",
                MAX_NESTING_DEPTH
            ));
        }
        let mut items = Vec::new();
        while self.pos < self.lines.len() {
            let cur = self.lines[self.pos].clone();
            if cur.indent < seq_indent {
                break;
            }
            if cur.indent > seq_indent {
                return Err(format!(
                    "yamlmini: line {}: unexpected indentation in sequence",
                    cur.num
                ));
            }
            if !is_seq_item(&cur.text) {
                break;
            }
            self.pos += 1;
            let rest = cur.text.strip_prefix('-').unwrap_or("").trim();
            if rest.is_empty() {
                if self.pos < self.lines.len() && self.lines[self.pos].indent > seq_indent {
                    items.push(self.parse_block(depth + 1)?);
                } else {
                    items.push(Value::Null);
                }
                continue;
            }
            if let Some((k, v_str)) = split_key_value(rest) {
                let mut map = Map::new();
                let key = unquote_key(k);
                if v_str.is_empty() {
                    if self.pos < self.lines.len() && self.lines[self.pos].indent > seq_indent + 2 {
                        map.insert(key, self.parse_block(depth + 1)?);
                    } else {
                        map.insert(key, Value::Object(Map::new()));
                    }
                } else {
                    map.insert(key, parse_scalar_or_inline(v_str, depth + 1)?);
                }
                if self.pos < self.lines.len()
                    && self.lines[self.pos].indent > seq_indent
                    && !is_seq_item(&self.lines[self.pos].text)
                {
                    let extra_indent = self.lines[self.pos].indent;
                    if let Value::Object(extra_map) = self.parse_mapping(extra_indent, depth + 1)? {
                        for (ek, ev) in extra_map {
                            map.insert(ek, ev);
                        }
                    }
                }
                items.push(Value::Object(map));
                continue;
            }
            items.push(parse_scalar_or_inline(rest, depth + 1)?);
        }
        Ok(Value::Array(items))
    }

    fn parse_mapping(&mut self, map_indent: usize, depth: usize) -> Result<Value, String> {
        if depth > MAX_NESTING_DEPTH {
            return Err(format!(
                "yamlmini: maximum nesting depth ({}) exceeded",
                MAX_NESTING_DEPTH
            ));
        }
        let mut map = Map::new();
        while self.pos < self.lines.len() {
            let cur = self.lines[self.pos].clone();
            if cur.indent < map_indent {
                break;
            }
            if cur.indent > map_indent {
                return Err(format!(
                    "yamlmini: line {}: unexpected indentation in mapping",
                    cur.num
                ));
            }
            if is_seq_item(&cur.text) {
                break;
            }
            let (k, v_str) = split_key_value(&cur.text).ok_or_else(|| {
                format!(
                    "yamlmini: line {}: expected key: value, got {:?}",
                    cur.num, cur.text
                )
            })?;
            let key = unquote_key(k);
            self.pos += 1;
            if v_str.is_empty() {
                if self.pos < self.lines.len() && self.lines[self.pos].indent > map_indent {
                    map.insert(key, self.parse_block(depth + 1)?);
                } else if self.pos < self.lines.len()
                    && self.lines[self.pos].indent == map_indent
                    && is_seq_item(&self.lines[self.pos].text)
                {
                    map.insert(key, self.parse_sequence(map_indent, depth + 1)?);
                } else {
                    map.insert(key, Value::Null);
                }
                continue;
            }
            map.insert(key, parse_scalar_or_inline(v_str, depth + 1)?);
        }
        Ok(Value::Object(map))
    }
}

fn is_seq_item(text: &str) -> bool {
    text == "-" || text.starts_with("- ")
}

fn split_key_value(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (i, &c) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if c == b'\\' && in_double {
            escaped = true;
            continue;
        }
        if c == b'\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if c == b'"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if c == b':'
            && !in_single
            && !in_double
            && (i + 1 == bytes.len() || bytes[i + 1] == b' ' || bytes[i + 1] == b'\t')
        {
            return Some((s[..i].trim(), s[i + 1..].trim()));
        }
    }
    None
}

fn unquote_key(k: &str) -> String {
    if k.len() >= 2 && k.starts_with('"') && k.ends_with('"') {
        if let Ok(Value::String(s)) = serde_json::from_str::<Value>(k) {
            return s;
        }
    }
    if k.len() >= 2 && k.starts_with('\'') && k.ends_with('\'') {
        return k[1..k.len() - 1].replace("''", "'");
    }
    k.to_string()
}

fn parse_scalar_or_inline(s: &str, depth: usize) -> Result<Value, String> {
    if depth > MAX_NESTING_DEPTH {
        return Err(format!(
            "yamlmini: maximum nesting depth ({}) exceeded",
            MAX_NESTING_DEPTH
        ));
    }
    let s = s.trim();
    if s.is_empty() {
        return Ok(Value::String(String::new()));
    }
    if s == "[]" {
        return Ok(Value::Array(Vec::new()));
    }
    if s == "{}" {
        return Ok(Value::Object(Map::new()));
    }
    if s.starts_with('[') && s.ends_with(']') {
        let inner = &s[1..s.len() - 1];
        let mut out = Vec::new();
        for part in split_top_level(inner, b',') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            out.push(parse_scalar_or_inline(p, depth + 1)?);
        }
        return Ok(Value::Array(out));
    }
    if s.starts_with('{') && s.ends_with('}') {
        let inner = &s[1..s.len() - 1];
        let mut out = Map::new();
        for part in split_top_level(inner, b',') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            let (k, v) =
                split_key_value(p).ok_or_else(|| format!("yamlmini: invalid inline map {p:?}"))?;
            out.insert(unquote_key(k), parse_scalar_or_inline(v, depth + 1)?);
        }
        return Ok(Value::Object(out));
    }
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        return serde_json::from_str::<Value>(s)
            .map_err(|e| format!("yamlmini: invalid quoted string {s:?}: {e}"));
    }
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        return Ok(Value::String(s[1..s.len() - 1].replace("''", "'")));
    }
    match s.to_ascii_lowercase().as_str() {
        "null" | "~" => return Ok(Value::Null),
        "true" => return Ok(Value::Bool(true)),
        "false" => return Ok(Value::Bool(false)),
        _ => {}
    }
    if let Ok(iv) = s.parse::<i64>() {
        return Ok(Value::Number(Number::from(iv)));
    }
    if let Ok(fv) = s.parse::<f64>() {
        if let Some(num) = Number::from_f64(fv) {
            return Ok(Value::Number(num));
        }
    }
    Ok(Value::String(s.to_string()))
}

fn split_top_level(s: &str, sep: u8) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0;
    let mut depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (i, &c) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if c == b'\\' && in_double {
            escaped = true;
            continue;
        }
        if c == b'\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if c == b'"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if in_single || in_double {
            continue;
        }
        match c {
            b'[' | b'{' => depth += 1,
            b']' | b'}' => depth = depth.saturating_sub(1),
            x if x == sep && depth == 0 => {
                parts.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&s[start..]);
    parts
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, Deserialize, PartialEq)]
    #[serde(deny_unknown_fields)]
    struct Sample {
        name: String,
        enabled: bool,
        threshold: f64,
        items: Vec<String>,
        nested: Vec<NestedItem>,
    }

    #[derive(Debug, Deserialize, PartialEq)]
    #[serde(deny_unknown_fields)]
    struct NestedItem {
        host: String,
        tags: Vec<String>,
    }

    #[test]
    fn parses_yaml_and_rejects_unknown_fields() {
        let yaml = r#"
# Test YAML
name: "netdift-test"
enabled: true
threshold: 3.6
items:
  - "a"
  - "b"
nested:
  - host: "vault.internal"
    tags: ["secret", "prod"]
"#;
        let parsed: Sample = from_str(yaml).expect("valid YAML should decode");
        assert_eq!(parsed.name, "netdift-test");
        assert!(parsed.enabled);
        assert!((parsed.threshold - 3.6).abs() < 1e-6);
        assert_eq!(parsed.items, vec!["a", "b"]);
        assert_eq!(parsed.nested.len(), 1);
        assert_eq!(parsed.nested[0].tags, vec!["secret", "prod"]);

        let typo_yaml =
            "name: \"x\"\nenabled: true\nthreshold: 1.0\nitems: []\nnested: []\nunknown_key: 1\n";
        assert!(from_str::<Sample>(typo_yaml).is_err());
    }
}
