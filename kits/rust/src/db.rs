// Guest-side unified database bindings over the `wws_db` host capability.
// Works identically in browser-hosted Wasm (via the lab SAB bridge) and native
// Wasmtime-hosted `wws` (via host connection pools). Pure core Wasm imports only.

use serde_json::{json, Value};
use std::fmt;

#[derive(Debug, Clone)]
pub struct DbError {
    pub code: String,
    pub message: String,
}

impl fmt::Display for DbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for DbError {}

#[derive(Debug, Clone)]
pub struct FieldInfo {
    pub name: String,
    pub type_oid: u32,
}

#[derive(Debug, Clone)]
pub enum DbValue {
    Null,
    Bool(bool),
    Int(i64),
    IntStr(String),
    Float(f64),
    Text(String),
    Bytes(Vec<u8>),
    Json(Value),
}

impl DbValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            DbValue::Text(s) | DbValue::IntStr(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            DbValue::Int(v) => Some(*v),
            DbValue::IntStr(s) => s.parse().ok(),
            _ => None,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, DbValue::Null)
    }
}

#[derive(Debug, Clone)]
pub struct PgQueryResult {
    pub fields: Vec<FieldInfo>,
    pub rows: Vec<Vec<DbValue>>,
    pub row_count: usize,
}

#[cfg(target_arch = "wasm32")]
#[link(wasm_import_module = "wws_db")]
extern "C" {
    fn call(ptr: i32, len: i32) -> i32;
    fn result_len(id: i32) -> i32;
    fn result_read(id: i32, out_ptr: i32, out_len: i32) -> i32;
    fn result_free(id: i32);
}

fn invoke_raw(req: &Value) -> Result<Value, DbError> {
    let bytes = serde_json::to_vec(req).map_err(|e| DbError {
        code: "SERIALIZE".into(),
        message: e.to_string(),
    })?;
    invoke_bytes(&bytes)
}

#[cfg(target_arch = "wasm32")]
fn invoke_bytes(bytes: &[u8]) -> Result<Value, DbError> {
    if bytes.len() > 8 * 1024 * 1024 {
        return Err(DbError {
            code: "LIMIT_EXCEEDED".into(),
            message: "request exceeds 8 MiB SDK limit".into(),
        });
    }
    unsafe {
        let id = call(bytes.as_ptr() as i32, bytes.len() as i32);
        if id <= 0 {
            return Err(DbError {
                code: "HOST_TRAP".into(),
                message: format!("host call returned invalid result handle {id}"),
            });
        }
        let n = result_len(id);
        if n < 0 || n as usize > 16 * 1024 * 1024 {
            result_free(id);
            return Err(DbError {
                code: "BAD_RESPONSE".into(),
                message: format!("invalid result length {n}"),
            });
        }
        let mut buf = vec![0u8; n as usize];
        if n > 0 {
            let got = result_read(id, buf.as_mut_ptr() as i32, n);
            if got < 0 {
                result_free(id);
                return Err(DbError {
                    code: "BAD_RESPONSE".into(),
                    message: format!("result_read failed ({got})"),
                });
            }
            buf.truncate(got.max(0) as usize);
        } else {
            result_free(id);
        }

        let v: Value = serde_json::from_slice(&buf).map_err(|e| DbError {
            code: "BAD_JSON".into(),
            message: format!("invalid response JSON from host: {e}"),
        })?;
        if v["ok"].as_bool() == Some(true) {
            Ok(v.get("data").cloned().unwrap_or(Value::Null))
        } else {
            Err(DbError {
                code: v["error"]["code"].as_str().unwrap_or("UNKNOWN").to_string(),
                message: v["error"]["message"]
                    .as_str()
                    .unwrap_or("database operation failed")
                    .to_string(),
            })
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn invoke_bytes(_bytes: &[u8]) -> Result<Value, DbError> {
    Err(DbError {
        code: "NON_WASM_TARGET".into(),
        message: "wws_db imports are only available inside a WebAssembly module".into(),
    })
}

pub fn health() -> Result<Value, DbError> {
    invoke_raw(&json!({"op": "health"}))
}

/// A leased database session. Calls through one `Session` share a single backend
/// connection on native `wws` pools (and one virtual TCP stream for Valkey in the
/// browser lab), so transactions and multi-command state behave consistently.
pub struct Session {
    handle: u32,
    closed: bool,
}

impl Session {
    pub fn open(service: &str) -> Result<Self, DbError> {
        let data = invoke_raw(&json!({
            "op": "open",
            "service": service,
            "timeout_ms": 15000,
        }))?;
        let handle = data["session"].as_u64().unwrap_or(0) as u32;
        if handle == 0 {
            return Err(DbError {
                code: "BAD_SESSION".into(),
                message: "host returned invalid session handle".into(),
            });
        }
        Ok(Self {
            handle,
            closed: false,
        })
    }

    pub fn pg_query(&self, sql: &str, params: &[Value]) -> Result<PgQueryResult, DbError> {
        let data = invoke_raw(&json!({
            "op": "pg_query",
            "session": self.handle,
            "sql": sql,
            "params": params,
        }))?;
        parse_query_result(&data).map_err(|m| DbError {
            code: "DECODE".into(),
            message: m,
        })
    }

    pub fn pg_exec(&self, sql: &str, params: &[Value]) -> Result<u64, DbError> {
        let data = invoke_raw(&json!({
            "op": "pg_exec",
            "session": self.handle,
            "sql": sql,
            "params": params,
        }))?;
        Ok(data["affected_rows"].as_u64().unwrap_or(0))
    }

    pub fn redis_args(&self, args: &[&str]) -> Result<Vec<u8>, DbError> {
        let data = invoke_raw(&json!({
            "op": "redis",
            "session": self.handle,
            "args": args,
        }))?;
        decode_resp_b64(&data).map_err(|m| DbError {
            code: "DECODE".into(),
            message: m,
        })
    }

    pub fn redis_raw(&self, resp_bytes: &[u8]) -> Result<Vec<u8>, DbError> {
        let b64 = base64_encode(resp_bytes);
        let data = invoke_raw(&json!({
            "op": "redis",
            "session": self.handle,
            "data_b64": b64,
        }))?;
        decode_resp_b64(&data).map_err(|m| DbError {
            code: "DECODE".into(),
            message: m,
        })
    }

    pub fn close(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        let _ = invoke_raw(&json!({
            "op": "close",
            "session": self.handle,
        }));
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.close();
    }
}

fn decode_resp_b64(data: &Value) -> Result<Vec<u8>, String> {
    let b64 = data["data_b64"]
        .as_str()
        .ok_or_else(|| "missing data_b64 in redis result".to_string())?;
    base64_decode(b64).ok_or_else(|| "invalid base64 in redis result".to_string())
}

fn parse_query_result(data: &Value) -> Result<PgQueryResult, String> {
    let mut fields = Vec::new();
    if let Some(f) = data["fields"].as_array() {
        for item in f {
            fields.push(FieldInfo {
                name: item["name"].as_str().unwrap_or("").to_string(),
                type_oid: item["type_oid"].as_u64().unwrap_or(0) as u32,
            });
        }
    }
    let mut rows = Vec::new();
    if let Some(r) = data["rows"].as_array() {
        for row in r {
            let mut cells = Vec::new();
            if let Some(arr) = row.as_array() {
                for c in arr {
                    cells.push(parse_cell(c)?);
                }
            }
            rows.push(cells);
        }
    }
    let row_count = data["row_count"].as_u64().unwrap_or(rows.len() as u64) as usize;
    Ok(PgQueryResult {
        fields,
        rows,
        row_count,
    })
}

fn parse_cell(c: &Value) -> Result<DbValue, String> {
    match c["t"].as_str().unwrap_or("") {
        "null" => Ok(DbValue::Null),
        "bool" => Ok(DbValue::Bool(c["v"].as_bool().unwrap_or(false))),
        "int" => Ok(DbValue::Int(c["v"].as_i64().unwrap_or(0))),
        "int_str" => Ok(DbValue::IntStr(c["v"].as_str().unwrap_or("0").to_string())),
        "float" => Ok(DbValue::Float(c["v"].as_f64().unwrap_or(0.0))),
        "text" => Ok(DbValue::Text(c["v"].as_str().unwrap_or("").to_string())),
        "bytes_b64" => {
            let s = c["v"].as_str().unwrap_or("");
            base64_decode(s)
                .map(DbValue::Bytes)
                .ok_or_else(|| "invalid bytes_b64".to_string())
        }
        "json" => Ok(DbValue::Json(c["v"].clone())),
        other => Err(format!("unsupported cell type tag '{other}'")),
    }
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if chunk.len() >= 2 {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() == 3 {
            out.push(TABLE[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let mut rev = [0u8; 128];
    for (i, &b) in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        .iter()
        .enumerate()
    {
        rev[b as usize] = i as u8;
    }
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() / 4 * 3);
    for chunk in clean.chunks(4) {
        let pad = chunk.iter().filter(|&&b| b == b'=').count();
        if chunk[0] > 127 || chunk[1] > 127 || chunk[0] == b'=' || chunk[1] == b'=' {
            return None;
        }
        let n = ((rev[chunk[0] as usize] as u32) << 18)
            | ((rev[chunk[1] as usize] as u32) << 12)
            | (if chunk[2] == b'=' {
                0
            } else {
                (rev[chunk[2] as usize] as u32) << 6
            })
            | (if chunk[3] == b'=' {
                0
            } else {
                rev[chunk[3] as usize] as u32
            });
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_roundtrip() {
        for sample in [b"".as_slice(), b"a", b"ab", b"abc", b"hello world \x00\xff"] {
            assert_eq!(base64_decode(&base64_encode(sample)).unwrap(), sample);
        }
    }

    #[test]
    fn decode_typed_query_result() {
        let data = json!({
            "row_count": 1,
            "fields": [{"name": "id", "type_oid": 23}],
            "rows": [[{"t": "int", "v": 7}, {"t": "null"}, {"t": "int_str", "v": "9007199254740993"}]]
        });
        let parsed = parse_query_result(&data).unwrap();
        assert_eq!(parsed.row_count, 1);
        assert_eq!(parsed.rows[0][0].as_i64(), Some(7));
        assert!(parsed.rows[0][1].is_null());
        assert_eq!(parsed.rows[0][2].as_i64(), Some(9007199254740993));
    }
}
