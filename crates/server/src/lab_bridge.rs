use actix_web::{http::StatusCode, web::Payload, HttpRequest, HttpResponse};
use base64::Engine as _;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};

use super::lab_assets::lab_service;

const MAX_BRIDGE_BODY_BYTES: usize = 128 * 1024 * 1024;

pub struct BridgeJob {
    pub job_id: u64,
    pub method: String,
    pub path: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body_base64: String,
}

#[derive(Serialize)]
pub struct BridgeJobView {
    pub job_id: u64,
    pub method: String,
    pub path: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body_base64: String,
}

pub struct BridgeJobResult {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

struct BridgeChannel {
    jobs_tx: mpsc::Sender<Arc<BridgeJob>>,
    jobs_rx: tokio::sync::Mutex<mpsc::Receiver<Arc<BridgeJob>>>,
    token: String,
    last_poll_at: Mutex<Option<Instant>>,
}

impl BridgeChannel {
    fn new(token: &str) -> Self {
        let (jobs_tx, jobs_rx) = mpsc::channel(16);
        Self {
            jobs_tx,
            jobs_rx: tokio::sync::Mutex::new(jobs_rx),
            token: token.to_string(),
            last_poll_at: Mutex::new(None),
        }
    }

    fn bridge_alive(&self) -> bool {
        self.last_poll_at
            .lock()
            .ok()
            .and_then(|t| *t)
            .map(|at| at.elapsed() < Duration::from_secs(25))
            .unwrap_or(false)
    }
}

pub struct LabBridgeState {
    channel: Mutex<Arc<BridgeChannel>>,
}

impl LabBridgeState {
    fn new() -> Self {
        Self {
            channel: Mutex::new(Arc::new(BridgeChannel::new(""))),
        }
    }

    pub fn set_token(&self, token: &str) {
        // Each bridge session gets its own fresh queue so stale tabs polling with
        // older tokens can never consume jobs belonging to a newer session.
        if let Ok(mut c) = self.channel.lock() {
            *c = Arc::new(BridgeChannel::new(token));
        }
    }

    fn current_channel(&self) -> Arc<BridgeChannel> {
        self.channel.lock().expect("bridge lock poisoned").clone()
    }

    pub fn check_token(&self, token: &str) -> bool {
        let c = self.current_channel();
        !c.token.is_empty() && c.token == token
    }
}

static BRIDGE: OnceLock<Arc<LabBridgeState>> = OnceLock::new();
static PENDING: OnceLock<Mutex<HashMap<u64, oneshot::Sender<BridgeJobResult>>>> = OnceLock::new();
static JOB_SEQ: AtomicU64 = AtomicU64::new(1);

fn pending_map() -> &'static Mutex<HashMap<u64, oneshot::Sender<BridgeJobResult>>> {
    PENDING.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn bridge_state() -> Arc<LabBridgeState> {
    BRIDGE
        .get_or_init(|| Arc::new(LabBridgeState::new()))
        .clone()
}

pub fn random_bridge_token() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static CTR: AtomicU64 = AtomicU64::new(1);
    let c = CTR.fetch_add(1, Ordering::Relaxed);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    sha256::digest(format!("wws-lab-bridge:{}:{}:{}", std::process::id(), now, c).as_bytes())
}

pub async fn bridge_poll(state: Arc<LabBridgeState>, bt: &str) -> HttpResponse {
    let ch = state.current_channel();
    if ch.token.is_empty() || ch.token != bt {
        return HttpResponse::Forbidden()
            .json(json!({"ok": false, "error": "invalid bridge token"}));
    }
    if let Ok(mut lp) = ch.last_poll_at.lock() {
        *lp = Some(Instant::now());
    }
    let mut rx = ch.jobs_rx.lock().await;
    let job_opt = match tokio::time::timeout(Duration::from_secs(20), rx.recv()).await {
        Ok(Some(job)) => Some(job),
        _ => None,
    };
    match job_opt {
        Some(job) => HttpResponse::Ok().json(BridgeJobView {
            job_id: job.job_id,
            method: job.method.clone(),
            path: job.path.clone(),
            url: job.url.clone(),
            headers: job.headers.clone(),
            body_base64: job.body_base64.clone(),
        }),
        None => HttpResponse::build(StatusCode::NO_CONTENT).finish(),
    }
}

#[derive(Deserialize)]
pub struct BridgeRespondBody {
    pub bt: String,
    pub job_id: u64,
    pub status: Option<u16>,
    pub headers: Option<Vec<(String, String)>>,
    pub body_base64: Option<String>,
    pub error: Option<String>,
}

pub async fn bridge_respond(state: Arc<LabBridgeState>, body: BridgeRespondBody) -> HttpResponse {
    if !state.check_token(&body.bt) {
        return HttpResponse::Forbidden()
            .json(json!({"ok": false, "error": "invalid bridge token"}));
    }
    let headers = body.headers.unwrap_or_default();
    let bytes = body
        .body_base64
        .as_deref()
        .and_then(|b| base64::engine::general_purpose::STANDARD.decode(b).ok())
        .unwrap_or_default();
    let result = BridgeJobResult {
        status: body
            .status
            .unwrap_or(if body.error.is_some() { 502 } else { 200 }),
        headers,
        body: if bytes.is_empty() {
            body.error.map(|e| e.into_bytes()).unwrap_or_default()
        } else {
            bytes
        },
    };
    if let Ok(mut guard) = pending_map().lock() {
        if let Some(tx) = guard.remove(&body.job_id) {
            let _ = tx.send(result);
        }
    }
    HttpResponse::Ok().json(json!({"ok": true}))
}

pub async fn lab_dispatch(
    state: Arc<LabBridgeState>,
    req: HttpRequest,
    payload: Payload,
) -> HttpResponse {
    let path = req.path().to_string();
    if path == "/_lab/bridge/poll" {
        let bt = url::form_urlencoded::parse(req.query_string().as_bytes())
            .find(|(k, _)| k == "bt")
            .map(|(_, v)| v.into_owned())
            .unwrap_or_default();
        return bridge_poll(state, &bt).await;
    }

    if path == "/_lab/bridge/respond" {
        let body_bytes = match read_payload_limited(payload, MAX_BRIDGE_BODY_BYTES).await {
            Ok(b) => b,
            Err(e) => return HttpResponse::PayloadTooLarge().body(e),
        };
        return match serde_json::from_slice::<BridgeRespondBody>(&body_bytes) {
            Ok(b) => bridge_respond(state, b).await,
            Err(e) => HttpResponse::BadRequest().json(json!({"ok": false, "error": e.to_string()})),
        };
    }

    let is_lab_asset = path.starts_with("/_lab")
        || (path == "/"
            && req
                .headers()
                .get("accept")
                .map(|v| v.to_str().unwrap_or("").contains("text/html"))
                .unwrap_or(false));
    if is_lab_asset {
        return lab_service(req).await;
    }

    let ch = state.current_channel();
    if ch.token.is_empty() || !ch.bridge_alive() {
        return HttpResponse::ServiceUnavailable().json(json!({
            "ok": false,
            "error": "browser lab bridge is not connected; start S3 lab bridge from the admin panel first"
        }));
    }

    let body = match read_payload_limited(payload, MAX_BRIDGE_BODY_BYTES).await {
        Ok(b) => b,
        Err(e) => return HttpResponse::PayloadTooLarge().body(e),
    };
    let headers: Vec<(String, String)> = req
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();
    let job_id = JOB_SEQ.fetch_add(1, Ordering::Relaxed);
    let (tx, rx) = oneshot::channel::<BridgeJobResult>();
    if let Ok(mut guard) = pending_map().lock() {
        guard.insert(job_id, tx);
    }

    let full_url = format!("http://{}{}", req.connection_info().host(), req.uri());
    let job = Arc::new(BridgeJob {
        job_id,
        method: req.method().as_str().to_string(),
        path: req.uri().to_string(),
        url: full_url,
        headers,
        body_base64: base64::engine::general_purpose::STANDARD.encode(&body),
    });

    if ch.jobs_tx.try_send(job).is_err() {
        if let Ok(mut guard) = pending_map().lock() {
            guard.remove(&job_id);
        }
        return HttpResponse::ServiceUnavailable().json(json!({
            "ok": false,
            "error": "browser lab bridge request queue is full"
        }));
    }

    match tokio::time::timeout(Duration::from_secs(120), rx).await {
        Ok(Ok(res)) => {
            let mut builder =
                HttpResponse::build(StatusCode::from_u16(res.status).unwrap_or(StatusCode::OK));
            let upstream_cl = res
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                .and_then(|(_, v)| v.parse::<u64>().ok());
            let is_head = req.method() == actix_web::http::Method::HEAD;
            for (k, v) in &res.headers {
                let kl = k.to_ascii_lowercase();
                if kl == "transfer-encoding"
                    || kl == "connection"
                    || kl == "content-encoding"
                    || kl == "content-length"
                {
                    continue;
                }
                builder.append_header((k.as_str(), v.as_str()));
            }
            let body_bytes = res.body;
            let final_len = if is_head {
                upstream_cl.unwrap_or(body_bytes.len() as u64)
            } else {
                body_bytes.len() as u64
            };
            let chunks: Vec<Result<actix_web::web::Bytes, Box<dyn std::error::Error>>> =
                if body_bytes.is_empty() {
                    Vec::new()
                } else {
                    vec![Ok(actix_web::web::Bytes::from(body_bytes))]
                };
            let stream = futures_util::stream::iter(chunks);
            builder.body(actix_web::body::SizedStream::new(final_len, stream))
        }
        _ => {
            if let Ok(mut guard) = pending_map().lock() {
                guard.remove(&job_id);
            }
            HttpResponse::GatewayTimeout().json(json!({
                "ok": false,
                "error": "timed out waiting for browser lab guest response"
            }))
        }
    }
}

async fn read_payload_limited(mut payload: Payload, max: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    while let Some(item) = payload.next().await {
        let chunk = item.map_err(|e| format!("payload error: {e}"))?;
        if out.len().saturating_add(chunk.len()) > max {
            return Err("request body exceeds bridge limit (128 MiB)".to_string());
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}
