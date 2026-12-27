use http::{HeaderValue, Method, Uri};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fmt;
use std::io::{self, Cursor, Read};
use std::path::Path;

#[cfg(all(target_arch = "wasm32", feature = "wws_http"))]
#[link(wasm_import_module = "wws_http")]
extern "C" {
    fn meta_len() -> i32;
    fn meta_read(out_ptr: i32, len: i32) -> i32;
    fn req_read(out_ptr: i32, max_len: i32) -> i32;
    fn res_begin(status: i32, headers_ptr: i32, headers_len: i32) -> i32;
    fn res_write(ptr: i32, len: i32) -> i32;
    fn res_end() -> i32;
    fn client_begin(cfg_ptr: i32, cfg_len: i32) -> i32;
    fn client_write(handle: i32, ptr: i32, len: i32) -> i32;
    fn client_finish(handle: i32) -> i32;
    fn client_res_meta_len(handle: i32) -> i32;
    fn client_res_meta_read(handle: i32, ptr: i32, len: i32) -> i32;
    fn client_read(handle: i32, out_ptr: i32, max_len: i32) -> i32;
    fn client_close(handle: i32);
}

#[cfg(not(all(target_arch = "wasm32", feature = "wws_http")))]
mod non_wasm {
    #![allow(dead_code)]
    pub unsafe fn meta_len() -> i32 {
        0
    }
    pub unsafe fn meta_read(_p: i32, _l: i32) -> i32 {
        0
    }
    pub unsafe fn req_read(_p: i32, _l: i32) -> i32 {
        -1
    }
    pub unsafe fn res_begin(_s: i32, _p: i32, _l: i32) -> i32 {
        -1
    }
    pub unsafe fn res_write(_p: i32, _l: i32) -> i32 {
        -1
    }
    pub unsafe fn res_end() -> i32 {
        -1
    }
    pub unsafe fn client_begin(_p: i32, _l: i32) -> i32 {
        -1
    }
    pub unsafe fn client_write(_h: i32, _p: i32, _l: i32) -> i32 {
        -1
    }
    pub unsafe fn client_finish(_h: i32) -> i32 {
        -1
    }
    pub unsafe fn client_res_meta_len(_h: i32) -> i32 {
        0
    }
    pub unsafe fn client_res_meta_read(_h: i32, _p: i32, _l: i32) -> i32 {
        -1
    }
    pub unsafe fn client_read(_h: i32, _p: i32, _l: i32) -> i32 {
        -1
    }
    pub unsafe fn client_close(_h: i32) {}
}

#[cfg(not(all(target_arch = "wasm32", feature = "wws_http")))]
use non_wasm as host;
#[cfg(all(target_arch = "wasm32", feature = "wws_http"))]
mod host {
    pub unsafe fn meta_len() -> i32 {
        super::meta_len()
    }
    pub unsafe fn meta_read(p: i32, l: i32) -> i32 {
        super::meta_read(p, l)
    }
    pub unsafe fn req_read(p: i32, l: i32) -> i32 {
        super::req_read(p, l)
    }
    pub unsafe fn res_begin(s: i32, p: i32, l: i32) -> i32 {
        super::res_begin(s, p, l)
    }
    pub unsafe fn res_write(p: i32, l: i32) -> i32 {
        super::res_write(p, l)
    }
    pub unsafe fn res_end() -> i32 {
        super::res_end()
    }
    pub unsafe fn client_begin(p: i32, l: i32) -> i32 {
        super::client_begin(p, l)
    }
    pub unsafe fn client_write(h: i32, p: i32, l: i32) -> i32 {
        super::client_write(h, p, l)
    }
    pub unsafe fn client_finish(h: i32) -> i32 {
        super::client_finish(h)
    }
    pub unsafe fn client_res_meta_len(h: i32) -> i32 {
        super::client_res_meta_len(h)
    }
    pub unsafe fn client_res_meta_read(h: i32, p: i32, l: i32) -> i32 {
        super::client_res_meta_read(h, p, l)
    }
    pub unsafe fn client_read(h: i32, p: i32, l: i32) -> i32 {
        super::client_read(h, p, l)
    }
    pub unsafe fn client_close(h: i32) {
        super::client_close(h)
    }
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

pub enum BodyInner {
    Incoming,
    Reader(Box<dyn Read + Send>, Option<u64>),
    Bytes(Cursor<Vec<u8>>),
}

/// Streaming HTTP body. Implements `std::io::Read` so handlers can consume
/// upload bodies incrementally with `io::copy` or multipart readers.
pub struct Body {
    inner: BodyInner,
    incoming_eof: bool,
}

impl Body {
    pub fn incoming() -> Self {
        Self {
            inner: BodyInner::Incoming,
            incoming_eof: false,
        }
    }

    pub fn empty() -> Self {
        Self::from(Vec::new())
    }

    pub fn from_reader<R: Read + Send + 'static>(reader: R) -> Self {
        Self {
            inner: BodyInner::Reader(Box::new(reader), None),
            incoming_eof: false,
        }
    }

    pub fn from_reader_with_len<R: Read + Send + 'static>(reader: R, len: u64) -> Self {
        Self {
            inner: BodyInner::Reader(Box::new(reader), Some(len)),
            incoming_eof: false,
        }
    }

    pub fn from_file(file: std::fs::File) -> Self {
        let len = file.metadata().ok().map(|m| m.len());
        Self {
            inner: BodyInner::Reader(Box::new(file), len),
            incoming_eof: false,
        }
    }

    pub fn known_len(&self) -> Option<u64> {
        match &self.inner {
            BodyInner::Bytes(c) => Some(c.get_ref().len() as u64),
            BodyInner::Reader(_, l) => *l,
            BodyInner::Incoming => None,
        }
    }

    pub fn bytes_limited(mut self, max_bytes: u64) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        (&mut self)
            .take(max_bytes.saturating_add(1))
            .read_to_end(&mut out)?;
        if out.len() as u64 > max_bytes {
            return Err(invalid(format!("body exceeds {max_bytes} byte limit")));
        }
        Ok(out)
    }

    pub fn bytes(self) -> io::Result<Vec<u8>> {
        self.bytes_limited(64 * 1024 * 1024)
    }

    pub fn text(self) -> io::Result<String> {
        let b = self.bytes()?;
        String::from_utf8(b).map_err(|e| invalid(format!("body is not valid UTF-8: {e}")))
    }

    pub fn json<T: DeserializeOwned>(self) -> io::Result<T> {
        let b = self.bytes()?;
        serde_json::from_slice(&b).map_err(|e| invalid(format!("invalid JSON body: {e}")))
    }
}

impl From<Vec<u8>> for Body {
    fn from(v: Vec<u8>) -> Self {
        Self {
            inner: BodyInner::Bytes(Cursor::new(v)),
            incoming_eof: false,
        }
    }
}

impl From<String> for Body {
    fn from(s: String) -> Self {
        Self::from(s.into_bytes())
    }
}

impl From<std::fs::File> for Body {
    fn from(f: std::fs::File) -> Self {
        Body::from_file(f)
    }
}

impl Read for Body {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        match &mut self.inner {
            BodyInner::Bytes(c) => c.read(buf),
            BodyInner::Reader(r, _) => r.read(buf),
            BodyInner::Incoming => {
                if self.incoming_eof {
                    return Ok(0);
                }
                #[cfg(all(target_arch = "wasm32", not(feature = "wws_http")))]
                let n = match std::io::stdin().read(buf) {
                    Ok(n) => n as i32,
                    Err(_) => -1,
                };
                #[cfg(not(all(target_arch = "wasm32", not(feature = "wws_http"))))]
                let n = unsafe {
                    host::req_read(buf.as_mut_ptr() as i32, buf.len().min(1024 * 1024) as i32)
                };
                if n < 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "request body stream failed",
                    ));
                }
                if n == 0 {
                    self.incoming_eof = true;
                }
                Ok(n as usize)
            }
        }
    }
}

pub type Response = http::Response<Body>;

pub struct Request {
    inner: http::Request<Body>,
    params: HashMap<String, String>,
    query: Vec<(String, String)>,
}

impl Request {
    pub fn from_host() -> Self {
        let meta = read_meta_value();
        Self::from_meta_and_body(&meta, Body::incoming())
    }

    pub fn from_meta_and_body(meta: &Value, body: Body) -> Self {
        let method = meta["method"].as_str().unwrap_or("GET").to_string();
        let url = meta["url"]
            .as_str()
            .unwrap_or("http://localhost/")
            .to_string();
        let mut req = http::Request::new(body);
        *req.method_mut() = Method::from_bytes(method.as_bytes()).unwrap_or(Method::GET);
        let fallback_uri = || {
            let path_part = url.split('?').next().unwrap_or("/").replace(' ', "%20");
            Uri::try_from(path_part.as_str()).unwrap_or_else(|_| Uri::from_static("/"))
        };
        *req.uri_mut() = Uri::try_from(url.as_str()).unwrap_or_else(|_| fallback_uri());
        if let Some(arr) = meta["headers"].as_array() {
            for item in arr {
                if let Some(p) = item.as_array() {
                    if p.len() >= 2 {
                        if let (Some(k), Some(v)) = (p[0].as_str(), p[1].as_str()) {
                            if let (Ok(hn), Ok(hv)) = (
                                http::header::HeaderName::from_bytes(k.as_bytes()),
                                HeaderValue::from_str(v),
                            ) {
                                req.headers_mut().append(hn, hv);
                            }
                        }
                    }
                }
            }
        } else if let Some(obj) = meta["headers"].as_object() {
            for (k, v) in obj {
                if let Some(vs) = v.as_str() {
                    if let (Ok(hn), Ok(hv)) = (
                        http::header::HeaderName::from_bytes(k.as_bytes()),
                        HeaderValue::from_str(vs),
                    ) {
                        req.headers_mut().append(hn, hv);
                    }
                }
            }
        }
        let mut params = HashMap::new();
        if let Some(obj) = meta["params"].as_object() {
            for (k, v) in obj {
                if let Some(s) = v.as_str() {
                    params.insert(k.clone(), s.to_string());
                }
            }
        }
        let query = meta["query"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|p| {
                        let a = p.as_array()?;
                        Some((
                            a.first()?.as_str()?.to_string(),
                            a.get(1)?.as_str()?.to_string(),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        Self {
            inner: req,
            params,
            query,
        }
    }

    pub fn method(&self) -> &Method {
        self.inner.method()
    }
    pub fn uri(&self) -> &Uri {
        self.inner.uri()
    }
    pub fn headers(&self) -> &http::HeaderMap {
        self.inner.headers()
    }
    pub fn headers_mut(&mut self) -> &mut http::HeaderMap {
        self.inner.headers_mut()
    }
    pub fn body(&self) -> &Body {
        self.inner.body()
    }
    pub fn body_mut(&mut self) -> &mut Body {
        self.inner.body_mut()
    }
    pub fn into_body(self) -> Body {
        self.inner.into_body()
    }
    pub fn into_parts(
        self,
    ) -> (
        http::request::Parts,
        Body,
        HashMap<String, String>,
        Vec<(String, String)>,
    ) {
        let (parts, body) = self.inner.into_parts();
        (parts, body, self.params, self.query)
    }
    pub fn params(&self) -> &HashMap<String, String> {
        &self.params
    }
    pub fn param(&self, key: &str) -> Option<&str> {
        self.params.get(key).map(|s| s.as_str())
    }
    pub fn query_pairs(&self) -> &[(String, String)] {
        &self.query
    }
    pub fn query_param(&self, key: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
    pub fn header(&self, key: &str) -> Option<&str> {
        self.inner.headers().get(key).and_then(|v| v.to_str().ok())
    }
    pub fn content_type(&self) -> Option<&str> {
        self.header("content-type")
    }
    pub fn content_length(&self) -> Option<u64> {
        self.header("content-length").and_then(|s| s.parse().ok())
    }
    pub fn path(&self) -> &str {
        self.inner.uri().path()
    }

    pub fn json<T: DeserializeOwned>(self) -> io::Result<T> {
        self.into_body().json()
    }
    pub fn text(self) -> io::Result<String> {
        self.into_body().text()
    }
    pub fn bytes(self) -> io::Result<Vec<u8>> {
        self.into_body().bytes()
    }

    pub fn builder_response(status: u16, body: Body) -> http::Response<Body> {
        http::Response::builder()
            .status(status)
            .body(body)
            .unwrap_or_else(|_| http::Response::new(Body::empty()))
    }

    pub fn path_from_uri(uri: &str) -> String {
        uri.split('?').next().unwrap_or(uri).to_string()
    }
}

pub fn json(status: u16, value: &Value) -> http::Response<Body> {
    let bytes = serde_json::to_vec(value).unwrap_or_else(|_| b"null".to_vec());
    http::Response::builder()
        .status(status)
        .header("content-type", "application/json; charset=utf-8")
        .body(Body::from(bytes))
        .unwrap_or_else(|_| http::Response::new(Body::empty()))
}

pub fn text(status: u16, s: &str) -> http::Response<Body> {
    http::Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .body(Body::from(s.to_string()))
        .unwrap_or_else(|_| http::Response::new(Body::empty()))
}

pub fn bytes_response(status: u16, b: Vec<u8>, content_type: &str) -> http::Response<Body> {
    let mut builder = http::Response::builder().status(status);
    if !content_type.is_empty() {
        builder = builder.header("content-type", content_type);
    }
    builder
        .body(Body::from(b))
        .unwrap_or_else(|_| http::Response::new(Body::empty()))
}

pub fn file_response(
    status: u16,
    path: impl AsRef<Path>,
    content_type: &str,
) -> io::Result<http::Response<Body>> {
    let file = std::fs::File::open(path.as_ref())?;
    let len = file.metadata()?.len();
    let body = Body::from_reader_with_len(file, len);
    Ok(http::Response::builder()
        .status(status)
        .header("content-type", content_type)
        .header("content-length", len.to_string())
        .header("accept-ranges", "bytes")
        .body(body)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?)
}

fn read_meta_value() -> Value {
    unsafe {
        let n = host::meta_len();
        if n <= 0 {
            return json!({});
        }
        let mut buf = vec![0u8; n as usize];
        let got = host::meta_read(buf.as_mut_ptr() as i32, n);
        if got < 0 {
            return json!({});
        }
        buf.truncate(got as usize);
        serde_json::from_slice(&buf).unwrap_or_else(|_| json!({}))
    }
}

trait IntoStreamResponse {
    fn into_parts_body(self) -> (u16, http::HeaderMap, Body);
}

impl IntoStreamResponse for http::Response<Body> {
    fn into_parts_body(self) -> (u16, http::HeaderMap, Body) {
        let (parts, body) = self.into_parts();
        (parts.status.as_u16(), parts.headers, body)
    }
}

impl IntoStreamResponse for http::Response<Vec<u8>> {
    fn into_parts_body(self) -> (u16, http::HeaderMap, Body) {
        let (parts, body) = self.into_parts();
        (parts.status.as_u16(), parts.headers, Body::from(body))
    }
}

impl IntoStreamResponse for http::Response<String> {
    fn into_parts_body(self) -> (u16, http::HeaderMap, Body) {
        let (parts, body) = self.into_parts();
        (parts.status.as_u16(), parts.headers, Body::from(body))
    }
}

fn send_response(status: u16, headers: http::HeaderMap, mut body: Body) -> io::Result<()> {
    let mut pairs: Vec<(String, String)> = Vec::new();
    for (k, v) in &headers {
        if let Ok(vs) = v.to_str() {
            pairs.push((k.as_str().to_lowercase(), vs.to_string()));
        }
    }
    if !pairs.iter().any(|(k, _)| k == "content-length") {
        if let Some(l) = body.known_len() {
            pairs.push(("content-length".to_string(), l.to_string()));
        }
    }
    let hdr_json = serde_json::to_vec(&pairs).map_err(|e| invalid(e.to_string()))?;
    let rc = unsafe {
        host::res_begin(
            status as i32,
            hdr_json.as_ptr() as i32,
            hdr_json.len() as i32,
        )
    };
    if rc <= 0 {
        return Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "host rejected response headers",
        ));
    }

    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = match body.read(&mut buf) {
            Ok(n) => n,
            Err(e) => {
                let msg = format!("body read error: {e}");
                eprintln!("{msg}");
                break;
            }
        };
        if n == 0 {
            break;
        }
        let mut off = 0;
        while off < n {
            let w = unsafe { host::res_write(buf[off..].as_ptr() as i32, (n - off) as i32) };
            if w <= 0 {
                unsafe {
                    host::res_end();
                };
                return Ok(());
            }
            off += w as usize;
        }
    }
    unsafe {
        host::res_end();
    };
    Ok(())
}

pub trait HandlerOutput {
    fn run_into_host(self);
}

macro_rules! impl_handler_output {
    ($ty:ty) => {
        impl HandlerOutput for $ty {
            fn run_into_host(self) {
                let (status, headers, body) = self.into_parts_body();
                let _ = send_response(status, headers, body);
            }
        }
        impl<E: fmt::Display> HandlerOutput for std::result::Result<$ty, E> {
            fn run_into_host(self) {
                match self {
                    Ok(ok) => {
                        let (status, headers, body) = ok.into_parts_body();
                        let _ = send_response(status, headers, body);
                    }
                    Err(e) => {
                        let _ = send_response(
                            500,
                            http::HeaderMap::from_iter([(
                                http::header::HeaderName::from_static("content-type"),
                                HeaderValue::from_static("text/plain; charset=utf-8"),
                            )]),
                            Body::from(e.to_string()),
                        );
                    }
                }
            }
        }
    };
}

impl_handler_output!(http::Response<Body>);
impl_handler_output!(http::Response<Vec<u8>>);
impl_handler_output!(http::Response<String>);

pub fn finish_response<R: HandlerOutput>(result: R) {
    result.run_into_host();
}

pub mod client {
    use super::{host, invalid, Value};
    use serde_json::json;
    use std::io;

    pub fn begin(method: &str, url: &str, headers: &[(String, String)]) -> io::Result<u32> {
        let pairs: Vec<(String, String)> = headers.to_vec();
        let cfg = json!({ "method": method, "url": url, "headers": pairs });
        let bytes = serde_json::to_vec(&cfg).map_err(|e| invalid(e.to_string()))?;
        let h = unsafe { host::client_begin(bytes.as_ptr() as i32, bytes.len() as i32) };
        if h <= 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("outbound http begin failed ({h})"),
            ));
        }
        Ok(h as u32)
    }

    pub fn write_all(handle: u32, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            let n = unsafe {
                host::client_write(
                    handle as i32,
                    data.as_ptr() as i32,
                    data.len().min(256 * 1024) as i32,
                )
            };
            if n <= 0 {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "client_write failed or upload aborted",
                ));
            }
            data = &data[n as usize..];
        }
        Ok(())
    }

    pub fn finish(handle: u32) -> io::Result<u16> {
        let status = unsafe { host::client_finish(handle as i32) };
        if status <= 0 {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                format!("client_finish failed ({status})"),
            ));
        }
        Ok(status as u16)
    }

    pub fn res_headers(handle: u32) -> Vec<(String, String)> {
        unsafe {
            let n = host::client_res_meta_len(handle as i32);
            if n <= 0 {
                return Vec::new();
            }
            let mut buf = vec![0u8; n as usize];
            let got = host::client_res_meta_read(handle as i32, buf.as_mut_ptr() as i32, n);
            if got <= 0 {
                return Vec::new();
            }
            buf.truncate(got as usize);
            let v: Value = serde_json::from_slice(&buf).unwrap_or_default();
            v["headers"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|p| {
                            let a = p.as_array()?;
                            Some((
                                a.first()?.as_str()?.to_string(),
                                a.get(1)?.as_str()?.to_string(),
                            ))
                        })
                        .collect()
                })
                .unwrap_or_default()
        }
    }

    pub fn read_chunk(handle: u32, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let n =
            unsafe { host::client_read(handle as i32, buf.as_mut_ptr() as i32, buf.len() as i32) };
        if n < 0 {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "client_read failed",
            ));
        }
        Ok(n as usize)
    }

    pub fn close(handle: u32) {
        unsafe {
            host::client_close(handle as i32);
        }
    }
}
