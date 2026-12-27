use crate::features::http_requests::HttpRequestsConfig;
use crate::Host;
use bytes::Bytes;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::OnceLock;
use tokio::sync::{mpsc, oneshot, watch};
use wasmtime::{Caller, Linker};

const MAX_META_BYTES: usize = 256 * 1024;
const MAX_CHUNK_BYTES: usize = 1024 * 1024;
const CHANNEL_CAPACITY: usize = 8;

pub struct StreamHead {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub legacy_body: Option<Vec<u8>>,
    pub legacy_kv: HashMap<String, String>,
}

pub struct StreamDone {
    pub ok: bool,
    pub kv: HashMap<String, String>,
}

pub struct HttpStreamState {
    pub meta: Vec<u8>,
    pub body_rx: mpsc::Receiver<Vec<u8>>,
    pub body_pending: Bytes,
    pub res_head_tx: Option<oneshot::Sender<StreamHead>>,
    pub res_body_tx: Option<mpsc::Sender<Vec<u8>>>,
    pub responded: bool,
    pub cancel_tx: watch::Sender<bool>,
    pub http_config: HttpRequestsConfig,
}

pub struct HttpClientSession {
    pub body_tx: Option<mpsc::Sender<Result<Bytes, std::io::Error>>>,
    pub head_rx: Option<oneshot::Receiver<Result<(u16, Vec<(String, String)>), String>>>,
    pub meta: Vec<u8>,
    pub res_rx: mpsc::Receiver<Result<Bytes, String>>,
    pub pending: Bytes,
    pub eof: bool,
}

pub struct StreamHandle {
    pub head_rx: oneshot::Receiver<StreamHead>,
    pub body_rx: mpsc::Receiver<Vec<u8>>,
    pub done_rx: oneshot::Receiver<StreamDone>,
}

fn shared_client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .pool_max_idle_per_host(16)
            .build()
            .expect("failed to build http client")
    })
}

fn read_guest_bytes(
    caller: &mut Caller<'_, Host>,
    ptr: i32,
    len: i32,
    max: usize,
) -> Result<Vec<u8>, String> {
    if ptr < 0 || len < 0 || len as usize > max {
        return Err(format!("invalid guest buffer length {len}"));
    }
    let memory = caller
        .get_export("memory")
        .and_then(|e| e.into_memory())
        .ok_or_else(|| "worker is missing memory export".to_string())?;
    let mut buf = vec![0u8; len as usize];
    memory
        .read(&*caller, ptr as usize, &mut buf)
        .map_err(|e| format!("guest memory read failed: {e}"))?;
    Ok(buf)
}

fn write_guest_bytes(caller: &mut Caller<'_, Host>, ptr: i32, bytes: &[u8]) -> Result<(), String> {
    if ptr < 0 {
        return Err("negative guest pointer".into());
    }
    let memory = caller
        .get_export("memory")
        .and_then(|e| e.into_memory())
        .ok_or_else(|| "worker is missing memory export".to_string())?;
    memory
        .write(&mut *caller, ptr as usize, bytes)
        .map_err(|e| format!("guest memory write failed: {e}"))
}

fn parse_header_pairs(raw: &[u8]) -> Result<Vec<(String, String)>, String> {
    let v: Value = serde_json::from_slice(raw).map_err(|e| format!("invalid headers JSON: {e}"))?;
    let arr = v.as_array().ok_or("headers must be an array")?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let pair = item.as_array().ok_or("header entry must be [k, v]")?;
        if pair.len() < 2 {
            return Err("header entry must have 2 items".into());
        }
        let k = pair[0]
            .as_str()
            .ok_or("header name must be string")?
            .to_string();
        let val = pair[1]
            .as_str()
            .ok_or("header value must be string")?
            .to_string();
        out.push((k, val));
    }
    Ok(out)
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim_matches(['[', ']']).to_ascii_lowercase();
    h == "localhost" || h == "::1" || h.starts_with("127.")
}

fn check_outbound_allowed(cfg: &HttpRequestsConfig, raw_url: &str) -> Result<(), String> {
    let parsed = url::Url::parse(raw_url).map_err(|e| format!("invalid URL: {e}"))?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err("only http/https URLs are supported".into());
    }
    let host = parsed.host_str().ok_or("URL is missing host")?;
    if is_loopback_host(host) {
        return Ok(());
    }
    if !cfg.allow_http {
        return Err(format!("outbound HTTP is disabled for host '{host}'"));
    }
    if !cfg.allowed_hosts.is_empty()
        && !cfg
            .allowed_hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(host))
    {
        return Err(format!("host '{host}' is not in allowed_hosts"));
    }
    Ok(())
}

pub(crate) fn add_to_linker(linker: &mut Linker<Host>) -> wasmtime::Result<()> {
    linker.func_wrap("wws_http", "meta_len", |caller: Caller<'_, Host>| -> i32 {
        caller
            .data()
            .http_stream
            .as_ref()
            .map(|s| s.meta.len() as i32)
            .unwrap_or(0)
    })?;

    linker.func_wrap(
        "wws_http",
        "meta_read",
        |mut caller: Caller<'_, Host>, ptr: i32, len: i32| -> i32 {
            let meta = match caller.data().http_stream.as_ref() {
                Some(s) => s.meta.clone(),
                None => return 0,
            };
            let n = meta.len().min(len.max(0) as usize);
            if write_guest_bytes(&mut caller, ptr, &meta[..n]).is_err() {
                return -1;
            }
            n as i32
        },
    )?;

    linker.func_wrap_async(
        "wws_http",
        "req_read",
        |mut caller: Caller<'_, Host>, (ptr, max_len): (i32, i32)| {
            Box::new(async move {
                let max_len = max_len.clamp(0, MAX_CHUNK_BYTES as i32) as usize;
                if max_len == 0 {
                    return 0;
                }
                let chunk = {
                    let Some(state) = caller.data_mut().http_stream.as_mut() else {
                        return -1;
                    };
                    if !state.body_pending.is_empty() {
                        let n = state.body_pending.len().min(max_len);
                        let out = state.body_pending.slice(..n);
                        state.body_pending = state.body_pending.slice(n..);
                        out.to_vec()
                    } else {
                        loop {
                            match state.body_rx.recv().await {
                                Some(b) if !b.is_empty() => {
                                    let b = Bytes::from(b);
                                    let n = b.len().min(max_len);
                                    state.body_pending = b.slice(n..);
                                    break b.slice(..n).to_vec();
                                }
                                Some(_) => continue,
                                None => return 0,
                            }
                        }
                    }
                };
                if write_guest_bytes(&mut caller, ptr, &chunk).is_err() {
                    return -1;
                }
                chunk.len() as i32
            })
        },
    )?;

    linker.func_wrap(
        "wws_http",
        "res_begin",
        |mut caller: Caller<'_, Host>, status: i32, headers_ptr: i32, headers_len: i32| -> i32 {
            if !(100..=599).contains(&status) || headers_len < 0 {
                return -1;
            }
            if caller
                .data()
                .http_stream
                .as_ref()
                .map(|s| s.responded)
                .unwrap_or(true)
            {
                return -1;
            }
            let raw = match read_guest_bytes(&mut caller, headers_ptr, headers_len, MAX_META_BYTES)
            {
                Ok(b) => b,
                Err(_) => return -1,
            };
            let headers = match parse_header_pairs(&raw) {
                Ok(h) => h,
                Err(_) => return -1,
            };
            if let Some(state) = caller.data_mut().http_stream.as_mut() {
                state.responded = true;
                if let Some(tx) = state.res_head_tx.take() {
                    let _ = tx.send(StreamHead {
                        status: status as u16,
                        headers,
                        legacy_body: None,
                        legacy_kv: HashMap::new(),
                    });
                }
            }
            1
        },
    )?;

    linker.func_wrap_async(
        "wws_http",
        "res_write",
        |mut caller: Caller<'_, Host>, (ptr, len): (i32, i32)| {
            Box::new(async move {
                if ptr < 0 || len < 0 || len as usize > MAX_CHUNK_BYTES {
                    return -1;
                }
                if !caller
                    .data()
                    .http_stream
                    .as_ref()
                    .map(|s| s.responded)
                    .unwrap_or(false)
                {
                    if let Some(state) = caller.data_mut().http_stream.as_mut() {
                        state.responded = true;
                        if let Some(tx) = state.res_head_tx.take() {
                            let _ = tx.send(StreamHead {
                                status: 200,
                                headers: Vec::new(),
                                legacy_body: None,
                                legacy_kv: HashMap::new(),
                            });
                        }
                    }
                }
                let bytes = match read_guest_bytes(&mut caller, ptr, len, MAX_CHUNK_BYTES) {
                    Ok(b) => b,
                    Err(_) => return -1,
                };
                if bytes.is_empty() {
                    return 0;
                }
                let tx = match caller
                    .data()
                    .http_stream
                    .as_ref()
                    .and_then(|s| s.res_body_tx.clone())
                {
                    Some(tx) => tx,
                    None => return -1,
                };
                match tx.send(bytes).await {
                    Ok(_) => len,
                    Err(_) => -1,
                }
            })
        },
    )?;

    linker.func_wrap(
        "wws_http",
        "res_end",
        |mut caller: Caller<'_, Host>| -> i32 {
            if let Some(state) = caller.data_mut().http_stream.as_mut() {
                if !state.responded {
                    state.responded = true;
                    if let Some(tx) = state.res_head_tx.take() {
                        let _ = tx.send(StreamHead {
                            status: 200,
                            headers: Vec::new(),
                            legacy_body: None,
                            legacy_kv: HashMap::new(),
                        });
                    }
                }
                state.res_body_tx.take();
                return 1;
            }
            -1
        },
    )?;

    linker.func_wrap(
        "wws_http",
        "client_begin",
        |mut caller: Caller<'_, Host>, ptr: i32, len: i32| -> i32 {
            let raw = match read_guest_bytes(&mut caller, ptr, len, MAX_META_BYTES) {
                Ok(b) => b,
                Err(_) => return -1,
            };
            let cfg: Value = match serde_json::from_slice(&raw) {
                Ok(v) => v,
                Err(_) => return -1,
            };
            let method = cfg["method"].as_str().unwrap_or("GET").to_uppercase();
            let url = cfg["url"].as_str().unwrap_or("");
            let http_cfg = caller
                .data()
                .http_stream
                .as_ref()
                .map(|s| s.http_config.clone())
                .unwrap_or_default();
            if check_outbound_allowed(&http_cfg, url).is_err() {
                return -2;
            }
            let method = match reqwest::Method::from_bytes(method.as_bytes()) {
                Ok(m) => m,
                Err(_) => return -1,
            };
            let mut builder = shared_client().request(method, url);
            if let Some(arr) = cfg["headers"].as_array() {
                for item in arr {
                    if let Some(p) = item.as_array() {
                        if p.len() >= 2 {
                            if let (Some(k), Some(v)) = (p[0].as_str(), p[1].as_str()) {
                                builder = builder.header(k, v);
                            }
                        }
                    }
                }
            }

            let (body_tx, body_rx) =
                mpsc::channel::<Result<Bytes, std::io::Error>>(CHANNEL_CAPACITY);
            let (head_tx, head_rx) = oneshot::channel();
            let (res_tx, res_rx) = mpsc::channel::<Result<Bytes, String>>(CHANNEL_CAPACITY);
            let cancel_rx = match caller.data().http_stream.as_ref() {
                Some(s) => s.cancel_tx.subscribe(),
                None => {
                    let (tx, rx) = watch::channel(false);
                    drop(tx);
                    rx
                }
            };

            let req_body = reqwest::Body::wrap_stream(futures_util::stream::unfold(
                body_rx,
                |mut rx| async move { rx.recv().await.map(|b| (b, rx)) },
            ));

            tokio::spawn(async move {
                let mut cancel = cancel_rx;
                let send_fut = builder.body(req_body).send();
                tokio::pin!(send_fut);
                let resp = tokio::select! {
                    _ = cancel.changed() => return,
                    r = &mut send_fut => r,
                };
                let response = match resp {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = head_tx.send(Err(e.to_string()));
                        return;
                    }
                };
                let status = response.status().as_u16();
                let headers: Vec<(String, String)> = response
                    .headers()
                    .iter()
                    .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
                    .collect();
                let mut body_stream = response.bytes_stream();
                if head_tx.send(Ok((status, headers))).is_err() {
                    return;
                }
                loop {
                    let next = tokio::select! {
                        _ = cancel.changed() => return,
                        n = futures_util::StreamExt::next(&mut body_stream) => n,
                    };
                    match next {
                        Some(Ok(bytes)) => {
                            if res_tx.send(Ok(bytes)).await.is_err() {
                                return;
                            }
                        }
                        Some(Err(e)) => {
                            let _ = res_tx.send(Err(e.to_string())).await;
                            return;
                        }
                        None => return,
                    }
                }
            });

            let handle = {
                let host = caller.data_mut();
                let id = host.next_http_client;
                host.next_http_client = host.next_http_client.wrapping_add(1).max(1);
                host.http_clients.insert(
                    id,
                    HttpClientSession {
                        body_tx: Some(body_tx),
                        head_rx: Some(head_rx),
                        meta: Vec::new(),
                        res_rx,
                        pending: Bytes::new(),
                        eof: false,
                    },
                );
                id as i32
            };
            handle
        },
    )?;

    linker.func_wrap_async(
        "wws_http",
        "client_write",
        |mut caller: Caller<'_, Host>, (handle, ptr, len): (i32, i32, i32)| {
            Box::new(async move {
                if handle <= 0 || ptr < 0 || len < 0 || len as usize > MAX_CHUNK_BYTES {
                    return -1;
                }
                let bytes = match read_guest_bytes(&mut caller, ptr, len, MAX_CHUNK_BYTES) {
                    Ok(b) => b,
                    Err(_) => return -1,
                };
                let tx = match caller
                    .data()
                    .http_clients
                    .get(&(handle as u32))
                    .and_then(|s| s.body_tx.clone())
                {
                    Some(tx) => tx,
                    None => return -1,
                };
                if len == 0 {
                    return 0;
                }
                match tx.send(Ok(Bytes::from(bytes))).await {
                    Ok(_) => len,
                    Err(_) => -1,
                }
            })
        },
    )?;

    linker.func_wrap_async(
        "wws_http",
        "client_finish",
        |mut caller: Caller<'_, Host>, (handle,): (i32,)| {
            Box::new(async move {
                if handle <= 0 {
                    return -1;
                }
                let (head_rx, cancel_rx_opt) = {
                    let Some(session) = caller.data_mut().http_clients.get_mut(&(handle as u32))
                    else {
                        return -1;
                    };
                    session.body_tx.take();
                    (session.head_rx.take(), ())
                };
                let _ = cancel_rx_opt;
                let Some(head_rx) = head_rx else {
                    return -1;
                };
                match head_rx.await {
                    Ok(Ok((status, headers))) => {
                        if let Some(session) =
                            caller.data_mut().http_clients.get_mut(&(handle as u32))
                        {
                            session.meta = json!({"status": status, "headers": headers})
                                .to_string()
                                .into_bytes();
                            session.meta.shrink_to_fit();
                        }
                        status as i32
                    }
                    _ => -1,
                }
            })
        },
    )?;

    linker.func_wrap(
        "wws_http",
        "client_res_meta_len",
        |caller: Caller<'_, Host>, handle: i32| -> i32 {
            caller
                .data()
                .http_clients
                .get(&(handle.max(0) as u32))
                .map(|s| s.meta.len() as i32)
                .unwrap_or(0)
        },
    )?;

    linker.func_wrap(
        "wws_http",
        "client_res_meta_read",
        |mut caller: Caller<'_, Host>, handle: i32, ptr: i32, len: i32| -> i32 {
            let meta = match caller.data().http_clients.get(&(handle.max(0) as u32)) {
                Some(s) => s.meta.clone(),
                None => return -1,
            };
            let n = meta.len().min(len.max(0) as usize);
            if write_guest_bytes(&mut caller, ptr, &meta[..n]).is_err() {
                return -1;
            }
            n as i32
        },
    )?;

    linker.func_wrap_async(
        "wws_http",
        "client_read",
        |mut caller: Caller<'_, Host>, (handle, ptr, max_len): (i32, i32, i32)| {
            Box::new(async move {
                if handle <= 0 || ptr < 0 || max_len <= 0 || max_len as usize > MAX_CHUNK_BYTES {
                    return -1;
                }
                let max_len = max_len as usize;
                let out: Vec<u8> = {
                    let Some(session) = caller.data_mut().http_clients.get_mut(&(handle as u32))
                    else {
                        return -1;
                    };
                    if !session.pending.is_empty() {
                        let n = session.pending.len().min(max_len);
                        let b = session.pending.slice(..n);
                        session.pending = session.pending.slice(n..);
                        b.to_vec()
                    } else if session.eof {
                        return 0;
                    } else {
                        loop {
                            match session.res_rx.recv().await {
                                Some(Ok(b)) if !b.is_empty() => {
                                    let b: Bytes = b;
                                    let n = b.len().min(max_len);
                                    session.pending = b.slice(n..);
                                    break b.slice(..n).to_vec();
                                }
                                Some(Ok(_)) => continue,
                                Some(Err(_)) => {
                                    session.eof = true;
                                    return -1;
                                }
                                None => {
                                    session.eof = true;
                                    return 0;
                                }
                            }
                        }
                    }
                };
                if write_guest_bytes(&mut caller, ptr, &out).is_err() {
                    return -1;
                }
                out.len() as i32
            })
        },
    )?;

    linker.func_wrap(
        "wws_http",
        "client_close",
        |mut caller: Caller<'_, Host>, handle: i32| {
            if handle > 0 {
                caller.data_mut().http_clients.remove(&(handle as u32));
            }
        },
    )?;

    Ok(())
}
