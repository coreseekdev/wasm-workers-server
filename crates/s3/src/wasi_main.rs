use serde_json::{json, Value};
use std::io::{self, Read, Write};
use wasm_workers_rs::s3::percent_decode;
use wasm_workers_rs::web::{Body, Request};
use wws_s3::S3Server;

struct LimitedReader<R: Read> {
    inner: R,
    remaining: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl<R: Read> Read for LimitedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let rem = self.remaining.load(std::sync::atomic::Ordering::Relaxed);
        if rem == 0 {
            return Ok(0);
        }
        let cap = (rem as usize).min(buf.len());
        let n = self.inner.read(&mut buf[..cap])?;
        self.remaining.store(
            rem.saturating_sub(n as u64),
            std::sync::atomic::Ordering::Relaxed,
        );
        Ok(n)
    }
}

fn read_exact_or_eof_first(buf: &mut [u8]) -> io::Result<bool> {
    let mut stdin = io::stdin();
    let mut nread = 0;
    while nread < buf.len() {
        let n = stdin.read(&mut buf[nread..])?;
        if n == 0 {
            if nread == 0 {
                return Ok(false);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "partial frame header on stdin",
            ));
        }
        nread += n;
    }
    Ok(true)
}

fn read_full(len: usize) -> io::Result<Vec<u8>> {
    let mut stdin = io::stdin();
    let mut out = vec![0u8; len];
    stdin.read_exact(&mut out)?;
    Ok(out)
}

fn parse_query_from_path(path: &str) -> Vec<(String, String)> {
    let Some((_, q)) = path.split_once('?') else {
        return Vec::new();
    };
    q.split('&')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let (k, v) = part.split_once('=').unwrap_or((part, ""));
            (percent_decode(k, true), percent_decode(v, true))
        })
        .collect()
}

fn main() {
    let server = S3Server::from_env();
    loop {
        let mut len_bytes = [0u8; 4];
        let has_next = match read_exact_or_eof_first(&mut len_bytes) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("wws-s3-wasi: frame header read failed: {e}");
                std::process::exit(1);
            }
        };
        if !has_next {
            return;
        }
        let meta_len = u32::from_le_bytes(len_bytes) as usize;
        if meta_len == 0 || meta_len > 4 * 1024 * 1024 {
            eprintln!("wws-s3-wasi: invalid meta length {meta_len}");
            std::process::exit(1);
        }
        let meta_raw = match read_full(meta_len) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("wws-s3-wasi: meta read failed: {e}");
                std::process::exit(1);
            }
        };
        let spec: Value = match serde_json::from_slice(&meta_raw) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("wws-s3-wasi: invalid meta JSON: {e}");
                std::process::exit(1);
            }
        };

        let method = spec["method"].as_str().unwrap_or("GET").to_string();
        let path = spec["path"].as_str().unwrap_or("/").to_string();
        let body_len = spec["body_len"].as_u64().unwrap_or(0);
        let mut headers: Vec<(String, String)> = Vec::new();
        if let Some(arr) = spec["headers"].as_array() {
            for item in arr {
                if let Some(p) = item.as_array() {
                    if p.len() >= 2 {
                        if let (Some(k), Some(v)) = (p[0].as_str(), p[1].as_str()) {
                            headers.push((k.to_string(), v.to_string()));
                        }
                    }
                }
            }
        } else if let Some(obj) = spec["headers"].as_object() {
            for (k, v) in obj {
                if let Some(vs) = v.as_str() {
                    headers.push((k.clone(), vs.to_string()));
                }
            }
        }

        let query_pairs = parse_query_from_path(&path);
        let path_only = path.split('?').next().unwrap_or(&path);
        let url = format!(
            "http://localhost{}{}",
            if path_only.starts_with('/') { "" } else { "/" },
            path
        );
        let _ = path_only;

        let req_meta = json!({
            "method": method,
            "url": url,
            "headers": headers,
            "params": {},
            "query": query_pairs.iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>(),
        });

        let remaining = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(body_len));
        let body_reader = LimitedReader {
            inner: io::stdin(),
            remaining: remaining.clone(),
        };
        let body = Body::from_reader_with_len(body_reader, body_len);
        let req = Request::from_meta_and_body(&req_meta, body);
        let resp = server.handle(req);

        // Drain any unread request body bytes (e.g. rejected before consuming body)
        // so the next stdin frame header always starts at a frame boundary.
        let mut rem = remaining.load(std::sync::atomic::Ordering::Relaxed);
        if rem > 0 {
            let mut stdin = io::stdin();
            let mut drain = [0u8; 64 * 1024];
            while rem > 0 {
                let want = (rem as usize).min(drain.len());
                match stdin.read(&mut drain[..want]) {
                    Ok(0) => {
                        eprintln!("wws-s3-wasi: unexpected EOF while draining unread body");
                        std::process::exit(1);
                    }
                    Ok(n) => rem -= n as u64,
                    Err(e) => {
                        eprintln!("wws-s3-wasi: drain body failed: {e}");
                        std::process::exit(1);
                    }
                }
            }
            remaining.store(0, std::sync::atomic::Ordering::Relaxed);
        }

        let (parts, mut body) = resp.into_parts();
        let body_len_out = body.known_len().unwrap_or(0);
        let out_headers: Vec<(String, String)> = parts
            .headers
            .iter()
            .filter_map(|(k, v)| {
                v.to_str()
                    .ok()
                    .map(|vs| (k.as_str().to_lowercase(), vs.to_string()))
            })
            .collect();
        let out_meta = json!({
            "status": parts.status.as_u16(),
            "headers": out_headers,
            "body_len": body_len_out,
        });
        let out_meta_bytes = match serde_json::to_vec(&out_meta) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("wws-s3-wasi: serialize response meta failed: {e}");
                std::process::exit(1);
            }
        };

        let stdout = io::stdout();
        let mut out = io::BufWriter::with_capacity(64 * 1024, stdout.lock());
        let res: io::Result<()> = (|| {
            out.write_all(&(out_meta_bytes.len() as u32).to_le_bytes())?;
            out.write_all(&out_meta_bytes)?;
            io::copy(&mut body, &mut out)?;
            out.flush()?;
            Ok(())
        })();
        if let Err(e) = res {
            eprintln!("wws-s3-wasi: response write failed: {e}");
            std::process::exit(1);
        }
        drop(out);
    }
}
