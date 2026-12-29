//! Zero-dependency iterative JSON parser and pretty serializer for `xtask`.
//!
//! Uses explicit stacks with compile-time depth and step bounds so neither
//! parsing nor serialization uses recursion or panicking indexing.

use std::collections::BTreeMap;
use std::fmt::Write as _;

const MAX_JSON_DEPTH: usize = 32;
const MAX_JSON_STEPS: usize = 2_000_000;
const MAX_STRING_BYTES: usize = 262_144;
const MAX_NUMBER_BYTES: usize = 64;

/// A parsed JSON value.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    /// JSON `null`.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// Signed 64-bit integer JSON number.
    Int(i64),
    /// Finite IEEE-754 floating-point JSON number.
    Float(f64),
    /// UTF-8 JSON string.
    String(String),
    /// Ordered JSON array.
    Array(Vec<JsonValue>),
    /// Sorted JSON object map.
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    /// Returns the inner map when this value is a JSON object.
    #[must_use]
    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    /// Returns a mutable reference to the inner map when this value is an
    /// object.
    #[must_use]
    pub fn as_object_mut(&mut self) -> Option<&mut BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    /// Returns the inner string slice when this value is a JSON string.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(text) => Some(text.as_str()),
            _ => None,
        }
    }

    /// Returns the inner boolean when this value is a JSON boolean.
    #[must_use]
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(flag) => Some(*flag),
            _ => None,
        }
    }

    /// Returns a finite `f64` for numeric JSON values (`Int` or `Float`).
    #[must_use]
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Int(val) => {
                let mag = val.unsigned_abs();
                let hi = f64::from(u32::try_from(mag >> 32).unwrap_or(u32::MAX));
                let lo = f64::from(u32::try_from(mag & 0xFFFF_FFFF).unwrap_or(u32::MAX));
                let abs_f = hi * 4_294_967_296.0 + lo;
                Some(if *val < 0 { -abs_f } else { abs_f })
            }
            Self::Float(val) if val.is_finite() => Some(*val),
            _ => None,
        }
    }

    /// Returns an `i64` for integer JSON values.
    #[must_use]
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(val) => Some(*val),
            _ => None,
        }
    }

    /// Looks up a field on a JSON object.
    #[must_use]
    pub fn field(&self, key: &str) -> Option<&JsonValue> {
        self.as_object().and_then(|map| map.get(key))
    }

    /// Looks up a string field on a JSON object.
    #[must_use]
    pub fn field_str(&self, key: &str) -> Option<&str> {
        self.field(key).and_then(Self::as_str)
    }

    /// Looks up a numeric field as `f64` on a JSON object.
    #[must_use]
    pub fn field_f64(&self, key: &str) -> Option<f64> {
        self.field(key).and_then(Self::as_f64)
    }

    /// Looks up an integer field as `i64` on a JSON object.
    #[must_use]
    pub fn field_i64(&self, key: &str) -> Option<i64> {
        self.field(key).and_then(Self::as_i64)
    }

    /// Looks up a boolean field on a JSON object.
    #[must_use]
    pub fn field_bool(&self, key: &str) -> Option<bool> {
        self.field(key).and_then(Self::as_bool)
    }
}

fn ensure(condition: bool, err: &str) -> Result<(), String> {
    if condition {
        Ok(())
    } else {
        Err(err.to_string())
    }
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(input: &'a str) -> Result<Self, String> {
        ensure(!input.is_empty(), "JSON input is empty")?;
        ensure(
            input.len() <= MAX_JSON_STEPS,
            "JSON input exceeds maximum size",
        )?;
        Ok(Self {
            bytes: input.as_bytes(),
            pos: 0,
        })
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) -> Result<(), String> {
        ensure(self.pos <= self.bytes.len(), "Cursor out of bounds")?;
        let mut skipped = 0usize;
        for _ in 0..MAX_JSON_STEPS {
            let Some(byte) = self.peek() else {
                break;
            };
            if matches!(byte, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
                skipped += 1;
            } else {
                break;
            }
        }
        ensure(skipped < MAX_JSON_STEPS, "Excessive JSON whitespace")?;
        Ok(())
    }

    fn consume_literal(&mut self, lit: &[u8]) -> Result<(), String> {
        ensure(!lit.is_empty(), "Empty JSON literal")?;
        let end = self
            .pos
            .checked_add(lit.len())
            .ok_or_else(|| "JSON cursor overflow".to_string())?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| format!("Unexpected EOF at byte {}", self.pos))?;
        ensure(slice == lit, "Invalid JSON literal token")?;
        self.pos = end;
        Ok(())
    }
}

fn parse_hex4(cursor: &mut Cursor<'_>) -> Result<u16, String> {
    let end = cursor
        .pos
        .checked_add(4)
        .ok_or_else(|| "Unicode escape offset overflow".to_string())?;
    ensure(end <= cursor.bytes.len(), "Truncated \\uXXXX escape")?;
    let slice = cursor
        .bytes
        .get(cursor.pos..end)
        .ok_or_else(|| "Truncated \\uXXXX escape".to_string())?;
    let hex_str = std::str::from_utf8(slice).map_err(|e| format!("Invalid escape UTF-8: {e}"))?;
    let code =
        u16::from_str_radix(hex_str, 16).map_err(|_| format!("Invalid \\uXXXX hex '{hex_str}'"))?;
    cursor.pos = end;
    Ok(code)
}

fn parse_unicode_escape(cursor: &mut Cursor<'_>, out: &mut String) -> Result<(), String> {
    ensure(cursor.pos <= cursor.bytes.len(), "Cursor out of bounds")?;
    let first = parse_hex4(cursor)?;
    if (0xD800..=0xDBFF).contains(&first) {
        cursor.consume_literal(b"\\u")?;
        let second = parse_hex4(cursor)?;
        ensure(
            (0xDC00..=0xDFFF).contains(&second),
            "Invalid low UTF-16 surrogate in JSON string",
        )?;
        let high = u32::from(first - 0xD800);
        let low = u32::from(second - 0xDC00);
        let combined = 0x10000 + ((high << 10) | low);
        let ch =
            char::from_u32(combined).ok_or_else(|| "Invalid surrogate scalar value".to_string())?;
        out.push(ch);
        return Ok(());
    }
    ensure(
        !(0xDC00..=0xDFFF).contains(&first),
        "Unexpected lone low UTF-16 surrogate in JSON string",
    )?;
    let ch = char::from_u32(u32::from(first))
        .ok_or_else(|| "Invalid Unicode scalar value".to_string())?;
    out.push(ch);
    Ok(())
}

fn parse_escape_seq(cursor: &mut Cursor<'_>, out: &mut String) -> Result<(), String> {
    let esc = cursor
        .peek()
        .ok_or_else(|| "Unterminated escape sequence in JSON string".to_string())?;
    ensure(cursor.pos < cursor.bytes.len(), "Escape at EOF")?;
    cursor.pos += 1;
    match esc {
        b'"' => out.push('"'),
        b'\\' => out.push('\\'),
        b'/' => out.push('/'),
        b'b' => out.push('\u{0008}'),
        b'f' => out.push('\u{000C}'),
        b'n' => out.push('\n'),
        b'r' => out.push('\r'),
        b't' => out.push('\t'),
        b'u' => parse_unicode_escape(cursor, out)?,
        _ => return Err(format!("Invalid JSON escape byte 0x{esc:02x}")),
    }
    Ok(())
}

fn parse_string(cursor: &mut Cursor<'_>) -> Result<String, String> {
    ensure(cursor.peek() == Some(b'"'), "Expected '\"' to start string")?;
    cursor.pos += 1;
    let mut out = String::new();
    let mut closed = false;
    for _ in 0..MAX_STRING_BYTES {
        let Some(byte) = cursor.peek() else {
            return Err("Unterminated JSON string".to_string());
        };
        if byte == b'"' {
            cursor.pos += 1;
            closed = true;
            break;
        }
        if byte == b'\\' {
            cursor.pos += 1;
            parse_escape_seq(cursor, &mut out)?;
            continue;
        }
        ensure(byte >= 0x20, "Unescaped control byte in JSON string")?;
        let rest = cursor
            .bytes
            .get(cursor.pos..)
            .ok_or_else(|| "Cursor out of bounds".to_string())?;
        let rest_str =
            std::str::from_utf8(rest).map_err(|e| format!("Invalid UTF-8 in JSON string: {e}"))?;
        let ch = rest_str
            .chars()
            .next()
            .ok_or_else(|| "Unterminated JSON string".to_string())?;
        out.push(ch);
        cursor.pos += ch.len_utf8();
    }
    ensure(closed, "JSON string exceeds maximum length")?;
    Ok(out)
}

fn parse_number(cursor: &mut Cursor<'_>) -> Result<JsonValue, String> {
    let start = cursor.pos;
    ensure(start < cursor.bytes.len(), "Unexpected EOF in JSON number")?;
    let mut is_float = false;
    for _ in 0..MAX_NUMBER_BYTES {
        let Some(byte) = cursor.peek() else {
            break;
        };
        if matches!(byte, b'0'..=b'9' | b'-' | b'+') {
            cursor.pos += 1;
        } else if matches!(byte, b'.' | b'e' | b'E') {
            is_float = true;
            cursor.pos += 1;
        } else {
            break;
        }
    }
    let slice = cursor
        .bytes
        .get(start..cursor.pos)
        .ok_or_else(|| "Invalid JSON number slice".to_string())?;
    ensure(!slice.is_empty(), "Empty JSON number")?;
    let text = std::str::from_utf8(slice).map_err(|e| format!("Invalid number UTF-8: {e}"))?;
    if !is_float {
        if let Ok(int_val) = text.parse::<i64>() {
            return Ok(JsonValue::Int(int_val));
        }
    }
    let flt: f64 = text
        .parse()
        .map_err(|_| format!("Invalid JSON number '{text}'"))?;
    ensure(flt.is_finite(), "Non-finite JSON number")?;
    Ok(JsonValue::Float(flt))
}

fn parse_scalar(cursor: &mut Cursor<'_>) -> Result<JsonValue, String> {
    let byte = cursor
        .peek()
        .ok_or_else(|| "Unexpected EOF expecting JSON value".to_string())?;
    ensure(cursor.pos < cursor.bytes.len(), "Scalar cursor EOF")?;
    match byte {
        b'"' => Ok(JsonValue::String(parse_string(cursor)?)),
        b't' => {
            cursor.consume_literal(b"true")?;
            Ok(JsonValue::Bool(true))
        }
        b'f' => {
            cursor.consume_literal(b"false")?;
            Ok(JsonValue::Bool(false))
        }
        b'n' => {
            cursor.consume_literal(b"null")?;
            Ok(JsonValue::Null)
        }
        b'-' | b'0'..=b'9' => parse_number(cursor),
        _ => Err(format!(
            "Unexpected byte '{}' at offset {}",
            char::from(byte),
            cursor.pos
        )),
    }
}

enum Container {
    Array(Vec<JsonValue>),
    Object {
        map: BTreeMap<String, JsonValue>,
        pending_key: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expect {
    Value,
    ArrayValueOrEnd,
    ArrayCommaOrEnd,
    ObjectKeyOrEnd,
    ObjectKey,
    ObjectColon,
    ObjectCommaOrEnd,
    Done,
}

fn attach_value(
    stack: &mut [Container],
    root: &mut Option<JsonValue>,
    expect: &mut Expect,
    value: JsonValue,
) -> Result<(), String> {
    ensure(root.is_none(), "Duplicate root JSON value")?;
    let Some(parent) = stack.last_mut() else {
        *root = Some(value);
        *expect = Expect::Done;
        return Ok(());
    };
    match parent {
        Container::Array(items) => {
            items.push(value);
            *expect = Expect::ArrayCommaOrEnd;
            Ok(())
        }
        Container::Object { map, pending_key } => {
            let key = pending_key
                .take()
                .ok_or_else(|| "Missing object key for JSON value".to_string())?;
            let _old = map.insert(key, value);
            *expect = Expect::ObjectCommaOrEnd;
            Ok(())
        }
    }
}

fn open_container(
    byte: u8,
    cursor: &mut Cursor<'_>,
    stack: &mut Vec<Container>,
    expect: &mut Expect,
) -> Result<(), String> {
    ensure(
        stack.len() < MAX_JSON_DEPTH,
        "JSON nesting exceeds maximum depth",
    )?;
    ensure(byte == b'{' || byte == b'[', "Expected '{' or '['")?;
    cursor.pos += 1;
    if byte == b'{' {
        stack.push(Container::Object {
            map: BTreeMap::new(),
            pending_key: None,
        });
        *expect = Expect::ObjectKeyOrEnd;
    } else {
        stack.push(Container::Array(Vec::new()));
        *expect = Expect::ArrayValueOrEnd;
    }
    Ok(())
}

fn step_value_token(
    cursor: &mut Cursor<'_>,
    stack: &mut Vec<Container>,
    root: &mut Option<JsonValue>,
    expect: &mut Expect,
) -> Result<(), String> {
    let byte = cursor
        .peek()
        .ok_or_else(|| "Unexpected EOF expecting JSON value".to_string())?;
    if *expect == Expect::ArrayValueOrEnd && byte == b']' {
        cursor.pos += 1;
        let container = stack
            .pop()
            .ok_or_else(|| "Unmatched ']' in JSON".to_string())?;
        let Container::Array(items) = container else {
            return Err("Mismatched ']' for JSON object".to_string());
        };
        return attach_value(stack, root, expect, JsonValue::Array(items));
    }
    if byte == b'{' || byte == b'[' {
        return open_container(byte, cursor, stack, expect);
    }
    let val = parse_scalar(cursor)?;
    attach_value(stack, root, expect, val)
}

fn step_object_token(
    cursor: &mut Cursor<'_>,
    stack: &mut Vec<Container>,
    root: &mut Option<JsonValue>,
    expect: &mut Expect,
) -> Result<(), String> {
    let byte = cursor
        .peek()
        .ok_or_else(|| "Unexpected EOF in JSON object".to_string())?;
    ensure(!stack.is_empty(), "Object token outside object")?;
    match *expect {
        Expect::ObjectKeyOrEnd if byte == b'}' => {
            cursor.pos += 1;
            let Some(Container::Object { map, pending_key }) = stack.pop() else {
                return Err("Mismatched '}' for JSON array".to_string());
            };
            ensure(pending_key.is_none(), "Dangling key before '}'")?;
            attach_value(stack, root, expect, JsonValue::Object(map))
        }
        Expect::ObjectKeyOrEnd | Expect::ObjectKey => {
            let key = parse_string(cursor)?;
            let Some(Container::Object { pending_key, .. }) = stack.last_mut() else {
                return Err("Expected JSON object on stack".to_string());
            };
            *pending_key = Some(key);
            *expect = Expect::ObjectColon;
            Ok(())
        }
        Expect::ObjectColon => {
            ensure(byte == b':', "Expected ':' after JSON object key")?;
            cursor.pos += 1;
            *expect = Expect::Value;
            Ok(())
        }
        Expect::ObjectCommaOrEnd if byte == b',' => {
            cursor.pos += 1;
            *expect = Expect::ObjectKey;
            Ok(())
        }
        Expect::ObjectCommaOrEnd if byte == b'}' => {
            cursor.pos += 1;
            let Some(Container::Object { map, pending_key }) = stack.pop() else {
                return Err("Mismatched '}' for JSON array".to_string());
            };
            ensure(pending_key.is_none(), "Dangling key before '}'")?;
            attach_value(stack, root, expect, JsonValue::Object(map))
        }
        _ => Err(format!(
            "Unexpected byte '{}' in JSON object",
            char::from(byte)
        )),
    }
}

fn step_array_delim(
    cursor: &mut Cursor<'_>,
    stack: &mut Vec<Container>,
    root: &mut Option<JsonValue>,
    expect: &mut Expect,
) -> Result<(), String> {
    let byte = cursor
        .peek()
        .ok_or_else(|| "Unexpected EOF in JSON array".to_string())?;
    ensure(!stack.is_empty(), "Array delimiter outside array")?;
    if byte == b',' {
        cursor.pos += 1;
        *expect = Expect::Value;
        return Ok(());
    }
    ensure(byte == b']', "Expected ',' or ']' in JSON array")?;
    cursor.pos += 1;
    let Some(Container::Array(items)) = stack.pop() else {
        return Err("Mismatched ']' for JSON object".to_string());
    };
    attach_value(stack, root, expect, JsonValue::Array(items))
}

/// Parses a complete UTF-8 JSON document using an iterative bounded parser.
///
/// # Errors
/// Returns an error if the JSON syntax is invalid, nesting exceeds 32 levels,
/// or trailing non-whitespace bytes follow the root value.
pub fn parse_json(input: &str) -> Result<JsonValue, String> {
    let mut cursor = Cursor::new(input)?;
    let mut stack: Vec<Container> = Vec::new();
    let mut root: Option<JsonValue> = None;
    let mut expect = Expect::Value;
    let mut finished = false;

    for _ in 0..MAX_JSON_STEPS {
        cursor.skip_ws()?;
        match expect {
            Expect::Done => {
                ensure(
                    cursor.peek().is_none(),
                    "Trailing characters after JSON root value",
                )?;
                finished = true;
                break;
            }
            Expect::Value | Expect::ArrayValueOrEnd => {
                step_value_token(&mut cursor, &mut stack, &mut root, &mut expect)?;
            }
            Expect::ArrayCommaOrEnd => {
                step_array_delim(&mut cursor, &mut stack, &mut root, &mut expect)?;
            }
            Expect::ObjectKeyOrEnd
            | Expect::ObjectKey
            | Expect::ObjectColon
            | Expect::ObjectCommaOrEnd => {
                step_object_token(&mut cursor, &mut stack, &mut root, &mut expect)?;
            }
        }
    }
    ensure(finished, "JSON input exceeded parser step limit")?;
    ensure(stack.is_empty(), "Unclosed JSON container")?;
    root.ok_or_else(|| "Empty JSON document".to_string())
}

fn write_escaped_json_string(out: &mut String, text: &str) -> Result<(), String> {
    ensure(text.len() <= MAX_STRING_BYTES, "JSON string too long")?;
    out.push('"');
    for (count, ch) in text.chars().enumerate() {
        ensure(count < MAX_STRING_BYTES, "JSON string char limit exceeded")?;
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                write!(out, "\\u{:04x}", c as u32)
                    .map_err(|e| format!("Format escape failed: {e}"))?;
            }
            c => out.push(c),
        }
    }
    out.push('"');
    Ok(())
}

fn push_indent(out: &mut String, depth: usize) -> Result<(), String> {
    ensure(depth <= MAX_JSON_DEPTH, "Indent depth exceeds limit")?;
    ensure(
        out.len() < usize::MAX - (MAX_JSON_DEPTH * 2),
        "Output buffer overflow",
    )?;
    for level in 0..MAX_JSON_DEPTH {
        if level >= depth {
            break;
        }
        out.push_str("  ");
    }
    Ok(())
}

enum FormatTask<'a> {
    Value(&'a JsonValue, usize),
    Raw(&'static str),
    IndentKey(&'a str, usize),
    IndentValue(&'a JsonValue, usize),
    IndentClose(usize, char),
}

fn enqueue_array<'a>(
    items: &'a [JsonValue],
    depth: usize,
    out: &mut String,
    tasks: &mut Vec<FormatTask<'a>>,
) -> Result<(), String> {
    ensure(depth < MAX_JSON_DEPTH, "JSON array depth exceeds limit")?;
    ensure(items.len() <= MAX_JSON_STEPS, "JSON array too large")?;
    if items.is_empty() {
        out.push_str("[]");
        return Ok(());
    }
    out.push_str("[\n");
    tasks.push(FormatTask::IndentClose(depth, ']'));
    let last_idx = items.len() - 1;
    for rev_i in 0..items.len() {
        let idx = last_idx - rev_i;
        let item = items
            .get(idx)
            .ok_or_else(|| "Array index out of bounds".to_string())?;
        if idx < last_idx {
            tasks.push(FormatTask::Raw(",\n"));
        } else {
            tasks.push(FormatTask::Raw("\n"));
        }
        tasks.push(FormatTask::IndentValue(item, depth + 1));
    }
    Ok(())
}

fn enqueue_object<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    depth: usize,
    out: &mut String,
    tasks: &mut Vec<FormatTask<'a>>,
) -> Result<(), String> {
    ensure(depth < MAX_JSON_DEPTH, "JSON object depth exceeds limit")?;
    ensure(map.len() <= MAX_JSON_STEPS, "JSON object too large")?;
    if map.is_empty() {
        out.push_str("{}");
        return Ok(());
    }
    out.push_str("{\n");
    tasks.push(FormatTask::IndentClose(depth, '}'));
    let entries: Vec<(&'a str, &'a JsonValue)> = map.iter().map(|(k, v)| (k.as_str(), v)).collect();
    let last_idx = entries.len() - 1;
    for rev_i in 0..entries.len() {
        let idx = last_idx - rev_i;
        let &(key, val) = entries
            .get(idx)
            .ok_or_else(|| "Object index out of bounds".to_string())?;
        if idx < last_idx {
            tasks.push(FormatTask::Raw(",\n"));
        } else {
            tasks.push(FormatTask::Raw("\n"));
        }
        tasks.push(FormatTask::Value(val, depth + 1));
        tasks.push(FormatTask::IndentKey(key, depth + 1));
    }
    Ok(())
}

fn format_scalar(val: &JsonValue, out: &mut String) -> Result<(), String> {
    ensure(
        !matches!(val, JsonValue::Array(_) | JsonValue::Object(_)),
        "Expected scalar JSON value",
    )?;
    match val {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(flag) => out.push_str(if *flag { "true" } else { "false" }),
        JsonValue::Int(num) => {
            write!(out, "{num}").map_err(|e| format!("Format int failed: {e}"))?;
        }
        JsonValue::Float(num) => {
            ensure(num.is_finite(), "Cannot serialize non-finite JSON float")?;
            let normalized = if *num == 0.0 { 0.0 } else { *num };
            let rendered = format!("{normalized}");
            out.push_str(&rendered);
            if !rendered.contains('.') && !rendered.contains('e') && !rendered.contains('E') {
                out.push_str(".0");
            }
        }
        JsonValue::String(text) => write_escaped_json_string(out, text)?,
        JsonValue::Array(_) | JsonValue::Object(_) => {
            return Err("Unexpected container in scalar formatter".to_string());
        }
    }
    Ok(())
}

/// Serializes a [`JsonValue`] to 2-space pretty JSON with a trailing newline.
///
/// # Errors
/// Returns an error if a float value is non-finite or nesting exceeds 32.
pub fn to_json_pretty(value: &JsonValue) -> Result<String, String> {
    let mut out = String::new();
    let mut tasks = vec![FormatTask::Value(value, 0)];
    let mut completed = false;

    for _ in 0..MAX_JSON_STEPS {
        let Some(task) = tasks.pop() else {
            completed = true;
            break;
        };
        match task {
            FormatTask::Raw(lit) => out.push_str(lit),
            FormatTask::IndentClose(depth, ch) => {
                push_indent(&mut out, depth)?;
                out.push(ch);
            }
            FormatTask::IndentKey(key, depth) => {
                push_indent(&mut out, depth)?;
                write_escaped_json_string(&mut out, key)?;
                out.push_str(": ");
            }
            FormatTask::IndentValue(val, depth) => {
                push_indent(&mut out, depth)?;
                tasks.push(FormatTask::Value(val, depth));
            }
            FormatTask::Value(JsonValue::Array(items), depth) => {
                enqueue_array(items, depth, &mut out, &mut tasks)?;
            }
            FormatTask::Value(JsonValue::Object(map), depth) => {
                enqueue_object(map, depth, &mut out, &mut tasks)?;
            }
            FormatTask::Value(scalar, _) => format_scalar(scalar, &mut out)?,
        }
    }
    ensure(completed, "JSON serializer exceeded step limit")?;
    ensure(!out.is_empty(), "Serialized JSON is empty")?;
    out.push('\n');
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_nested_objects_arrays_and_escapes() {
        let raw = r#"{
  "label": "wave11\n\"quoted\"\\path",
  "paired_aba": true,
  "channel": 6,
  "rssi_dbm": -61.5,
  "empty_arr": [],
  "empty_obj": {},
  "nested": [null, false, 0, 1.25e2, {"a": "b"}]
}"#;
        let parsed = parse_json(raw).expect("parse valid json");
        assert_eq!(parsed.field_str("label"), Some("wave11\n\"quoted\"\\path"));
        assert_eq!(parsed.field_bool("paired_aba"), Some(true));
        assert_eq!(parsed.field_i64("channel"), Some(6));
        assert_eq!(parsed.field_f64("rssi_dbm"), Some(-61.5));

        let serialized = to_json_pretty(&parsed).expect("serialize");
        let reparsed = parse_json(&serialized).expect("reparse");
        assert_eq!(parsed, reparsed);
    }

    #[test]
    fn rejects_trailing_comma_and_garbage() {
        assert!(parse_json(r#"{"a": 1,}"#).is_err());
        assert!(parse_json(r#"[1, 2,]"#).is_err());
        assert!(parse_json(r#"{"a": 1} trailing"#).is_err());
        assert!(parse_json("").is_err());
    }

    #[test]
    fn decodes_unicode_escapes_and_surrogates() {
        let parsed = parse_json(r#"{"s": "\u0041\uD83D\uDE00"}"#).expect("parse unicode");
        assert_eq!(parsed.field_str("s"), Some("A\u{1F600}"));
    }
}
