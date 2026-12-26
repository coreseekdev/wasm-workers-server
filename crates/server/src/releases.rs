use actix_web::{
    delete, get,
    http::{header, Method, StatusCode},
    post, put,
    web::{Data, Json, Path, ServiceConfig},
    HttpRequest, HttpResponse,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Write;
use std::path::{Component, Path as FsPath, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use wws_router::{Route, Routes, WORKERS};
use wws_worker::config::{Config as WorkerConfig, ConnectionConfig, ConnectionKind};
use wws_worker::{secrets, Worker};

#[derive(Clone)]
pub struct ReleaseContext {
    pub root_path: PathBuf,
    pub prefix: String,
    pub project_config: Arc<wws_config::Config>,
    pub admin_port: u16,
    pub lab_port: u16,
    pub business_port: u16,
    pub store_lock: Arc<Mutex<()>>,
    pub publish_lock: Arc<tokio::sync::Mutex<()>>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ReleaseMeta {
    pub release_id: String,
    pub worker_key: String,
    pub relative_path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub created_at_ms: u64,
    #[serde(default)]
    pub active: bool,
}

#[derive(Default, Serialize, Deserialize)]
struct ReleaseIndex {
    releases: Vec<ReleaseMeta>,
    #[serde(default)]
    active_by_path: HashMap<String, String>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn releases_root(root: &FsPath) -> PathBuf {
    root.join(".wws").join("releases")
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn load_index(root: &FsPath) -> ReleaseIndex {
    let path = releases_root(root).join("index.json");
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_index(root: &FsPath, index: &ReleaseIndex) -> Result<(), String> {
    let dir = releases_root(root);
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let data = serde_json::to_string_pretty(index).map_err(|e| e.to_string())?;
    let tmp = dir.join(format!(".index-{}.tmp", now_ms()));
    fs::write(&tmp, data).map_err(|e| e.to_string())?;
    fs::rename(&tmp, dir.join("index.json")).map_err(|e| e.to_string())
}

fn audit(root: &FsPath, entry: &Value) {
    let dir = releases_root(root);
    let _ = fs::create_dir_all(&dir);
    let mut line = serde_json::to_vec(entry).unwrap_or_default();
    line.push(b'\n');
    if let Ok(mut f) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("audit.jsonl"))
    {
        let _ = f.write_all(&line);
    }
}

fn error_response(
    status: StatusCode,
    code: &str,
    message: impl Into<String>,
    extra: Value,
) -> HttpResponse {
    let mut body = json!({
        "ok": false,
        "error": { "code": code, "message": message.into() }
    });
    if let (Some(obj), Some(extra_obj)) = (body.as_object_mut(), extra.as_object()) {
        for (k, v) in extra_obj {
            obj.insert(k.clone(), v.clone());
        }
    }
    HttpResponse::build(status).json(body)
}

fn slugify(name: &str) -> String {
    let mut s: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    while s.contains("--") {
        s = s.replace("--", "-");
    }
    let s = s.trim_matches('-');
    if s.is_empty() {
        "worker".to_string()
    } else {
        s.chars().take(64).collect()
    }
}

fn validate_relative_path(rel: &str) -> bool {
    if !rel.starts_with("uploaded/") || !rel.ends_with(".wasm") {
        return false;
    }
    let p = FsPath::new(rel);
    !p.is_absolute()
        && p.components().all(|c| matches!(c, Component::Normal(_)))
        && !rel.contains(".wws")
}

fn conn_to_toml(c: &ConnectionConfig) -> toml::Value {
    let mut t = toml::map::Map::new();
    t.insert(
        "kind".into(),
        toml::Value::String(
            match c.kind {
                ConnectionKind::Postgres => "postgres",
                ConnectionKind::Redis => "redis",
            }
            .into(),
        ),
    );
    t.insert("host".into(), toml::Value::String(c.host.clone()));
    t.insert("port".into(), toml::Value::Integer(c.port as i64));
    if let Some(d) = &c.database {
        t.insert("database".into(), toml::Value::String(d.clone()));
    }
    if let Some(u) = &c.username {
        t.insert("username".into(), toml::Value::String(u.clone()));
    }
    if let Some(p) = &c.password {
        t.insert("password".into(), toml::Value::String(p.clone()));
    }
    t.insert("tls".into(), toml::Value::Boolean(c.tls));
    t.insert("tls_insecure".into(), toml::Value::Boolean(c.tls_insecure));
    if let Some(s) = &c.tls_server_name {
        t.insert("tls_server_name".into(), toml::Value::String(s.clone()));
    }
    t.insert(
        "pool_size".into(),
        toml::Value::Integer(c.pool_size.clamp(1, 32) as i64),
    );
    toml::Value::Table(t)
}

fn build_config_toml(req: &UploadRequest, slug: &str) -> Result<String, String> {
    let mut root = if let Some(custom) = &req.config_toml {
        custom
            .parse::<toml::Value>()
            .map_err(|e| format!("invalid config_toml: {e}"))?
    } else {
        toml::Value::Table(toml::map::Map::new())
    };
    let table = root
        .as_table_mut()
        .ok_or_else(|| "config_toml must be a TOML table".to_string())?;
    table.insert("name".into(), toml::Value::String(slug.to_string()));
    table
        .entry("version".to_string())
        .or_insert_with(|| toml::Value::String("1".into()));

    if !req.vars.is_empty() {
        let mut vt = toml::map::Map::new();
        for (k, v) in &req.vars {
            vt.insert(k.clone(), toml::Value::String(v.clone()));
        }
        table.insert("vars".into(), toml::Value::Table(vt));
    }

    if !req.connections.is_empty() {
        let features = table
            .entry("features".to_string())
            .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
        let ft = features
            .as_table_mut()
            .ok_or_else(|| "features must be a TOML table".to_string())?;
        let mut ct = toml::map::Map::new();
        for (k, c) in &req.connections {
            if !valid_id(k) {
                return Err(format!("invalid logical service name '{k}'"));
            }
            ct.insert(k.clone(), conn_to_toml(c));
        }
        ft.insert("connections".into(), toml::Value::Table(ct));
    }

    toml::to_string_pretty(&root).map_err(|e| e.to_string())
}

fn public_lab_config(toml_text: &str, slug: &str) -> Value {
    let cfg: Option<WorkerConfig> = toml::from_str(toml_text).ok();
    let mut services = Vec::new();
    let mut default_vars = BTreeMap::new();
    if let Some(c) = cfg {
        for (name, cc) in c.features.connections {
            services.push(json!({
                "name": name,
                "kind": match cc.kind { ConnectionKind::Postgres => "postgres", ConnectionKind::Redis => "redis" },
            }));
        }
        for (k, v) in c.vars {
            let lk = k.to_ascii_lowercase();
            if !v.starts_with('$')
                && !lk.contains("password")
                && !lk.contains("secret")
                && !lk.contains("token")
            {
                default_vars.insert(k, v);
            }
        }
    }
    json!({
        "name": slug,
        "services": services,
        "default_vars": default_vars,
    })
}

#[derive(Deserialize)]
pub struct UploadRequest {
    pub name: String,
    pub path: Option<String>,
    pub wasm_base64: String,
    pub sha256: Option<String>,
    #[serde(default)]
    pub vars: HashMap<String, String>,
    #[serde(default)]
    pub connections: HashMap<String, ConnectionConfig>,
    pub config_toml: Option<String>,
}

#[post("/_api/v1/workers/upload")]
async fn upload_worker(ctx: Data<ReleaseContext>, req: Json<UploadRequest>) -> HttpResponse {
    use base64::Engine as _;
    let bytes = match base64::engine::general_purpose::STANDARD.decode(req.wasm_base64.as_bytes()) {
        Ok(b) => b,
        Err(_) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "BAD_BASE64",
                "wasm_base64 is not valid base64",
                json!({}),
            )
        }
    };
    if bytes.is_empty() || bytes.len() > 50 * 1024 * 1024 {
        return error_response(
            StatusCode::BAD_REQUEST,
            "BAD_SIZE",
            "wasm binary must be between 1 byte and 50 MiB",
            json!({}),
        );
    }
    if !wasmparser::Parser::is_core_wasm(&bytes) {
        return error_response(
            StatusCode::BAD_REQUEST,
            "NOT_CORE_WASM",
            "upload requires a core WebAssembly module",
            json!({}),
        );
    }

    let digest = sha256::digest(&bytes);
    if let Some(expected) = &req.sha256 {
        if !expected.eq_ignore_ascii_case(&digest) {
            return error_response(
                StatusCode::BAD_REQUEST,
                "SHA_MISMATCH",
                "sha256 checksum mismatch",
                json!({}),
            );
        }
    }

    let slug = slugify(&req.name);
    let rel = match &req.path {
        Some(p) => p.trim_start_matches('/').to_string(),
        None => format!("uploaded/{slug}.wasm"),
    };
    if !validate_relative_path(&rel) {
        return error_response(
            StatusCode::BAD_REQUEST,
            "INVALID_PATH",
            "path must be a relative .wasm file under uploaded/ (without .wws or ..)",
            json!({}),
        );
    }
    let toml_text = match build_config_toml(&req, &slug) {
        Ok(t) => t,
        Err(e) => return error_response(StatusCode::BAD_REQUEST, "BAD_CONFIG", e, json!({})),
    };
    if toml::from_str::<WorkerConfig>(&toml_text).is_err() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "BAD_CONFIG",
            "config_toml failed WorkerConfig schema validation",
            json!({}),
        );
    }

    let ts = now_ms();
    let release_id = format!("{ts:x}-{}", &digest[..12]);
    let dir = releases_root(&ctx.root_path).join(&release_id);
    if let Err(e) = fs::create_dir_all(&dir)
        .and_then(|_| fs::write(dir.join("worker.wasm"), &bytes))
        .and_then(|_| fs::write(dir.join("worker.toml"), &toml_text))
    {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "IO_ERROR",
            e.to_string(),
            json!({}),
        );
    }

    let mut index = match load_index_guarded(&ctx) {
        Ok(i) => i,
        Err(e) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "INDEX_ERROR",
                e,
                json!({}),
            )
        }
    };
    let active = index.active_by_path.get(&rel).cloned();
    if let Some(existing) = index
        .releases
        .iter_mut()
        .find(|r| r.release_id == release_id)
    {
        existing.created_at_ms = ts;
    } else {
        index.releases.push(ReleaseMeta {
            release_id: release_id.clone(),
            worker_key: rel.clone(),
            relative_path: rel.clone(),
            sha256: digest.clone(),
            size_bytes: bytes.len() as u64,
            created_at_ms: ts,
            active: active.as_deref() == Some(&release_id),
        });
    }
    if let Err(e) = save_index_guarded(&ctx, &index) {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INDEX_ERROR",
            e,
            json!({}),
        );
    }

    audit(
        &ctx.root_path,
        &json!({
            "action": "upload",
            "release_id": release_id,
            "relative_path": rel,
            "sha256": digest,
            "size_bytes": bytes.len(),
            "at_ms": now_ms(),
        }),
    );

    HttpResponse::Ok().json(json!({
        "ok": true,
        "release_id": release_id,
        "relative_path": rel,
        "sha256": digest,
        "size_bytes": bytes.len(),
        "lab_config": public_lab_config(&toml_text, &slug),
    }))
}

fn load_index_guarded(ctx: &ReleaseContext) -> Result<ReleaseIndex, String> {
    let _g = ctx.store_lock.lock().map_err(|_| "index lock poisoned")?;
    Ok(load_index(&ctx.root_path))
}

fn save_index_guarded(ctx: &ReleaseContext, index: &ReleaseIndex) -> Result<(), String> {
    let _g = ctx.store_lock.lock().map_err(|_| "index lock poisoned")?;
    save_index(&ctx.root_path, index)
}

#[get("/_api/v1/releases")]
async fn list_releases(ctx: Data<ReleaseContext>) -> HttpResponse {
    let index = match load_index_guarded(&ctx) {
        Ok(i) => i,
        Err(e) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "INDEX_ERROR",
                e,
                json!({}),
            )
        }
    };
    let mut list = index.releases.clone();
    for r in &mut list {
        r.active = index
            .active_by_path
            .get(&r.relative_path)
            .map(|id| id == &r.release_id)
            .unwrap_or(false);
    }
    list.sort_by_key(|r| std::cmp::Reverse(r.created_at_ms));
    HttpResponse::Ok().json(json!({ "ok": true, "releases": list }))
}

#[get("/_api/v1/releases/{id}/artifact")]
async fn get_artifact(ctx: Data<ReleaseContext>, id: Path<String>) -> HttpResponse {
    if !valid_id(&id) {
        return HttpResponse::BadRequest().body("invalid release id");
    }
    let path = releases_root(&ctx.root_path)
        .join(id.as_str())
        .join("worker.wasm");
    match fs::read(path) {
        Ok(bytes) => HttpResponse::Ok()
            .insert_header((header::CONTENT_TYPE, "application/wasm"))
            .body(bytes),
        Err(_) => HttpResponse::NotFound().body("release not found"),
    }
}

fn lab_config_for_release(ctx: &ReleaseContext, id: &str) -> Option<Value> {
    if !valid_id(id) {
        return None;
    }
    let dir = releases_root(&ctx.root_path).join(id);
    let toml_text = fs::read_to_string(dir.join("worker.toml")).ok()?;
    Some(public_lab_config(
        &toml_text,
        &slugify(&id[..id.len().min(24)]),
    ))
}

#[get("/_api/v1/releases/{id}/lab-config")]
async fn get_lab_config(ctx: Data<ReleaseContext>, id: Path<String>) -> HttpResponse {
    match lab_config_for_release(&ctx, &id) {
        Some(cfg) => HttpResponse::Ok().json(json!({
            "ok": true,
            "release_id": id.as_str(),
            "config": cfg,
        })),
        None => HttpResponse::NotFound()
            .json(json!({"ok": false, "error": {"message": "release not found"}})),
    }
}

#[derive(Deserialize)]
pub struct NativePreviewRequest {
    pub method: Option<String>,
    pub body: Option<String>,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub vars: HashMap<String, String>,
}

#[post("/_api/v1/releases/{id}/preview")]
async fn preview_native(
    ctx: Data<ReleaseContext>,
    id: Path<String>,
    req: Json<NativePreviewRequest>,
) -> HttpResponse {
    if !valid_id(&id) {
        return error_response(
            StatusCode::BAD_REQUEST,
            "BAD_ID",
            "invalid release id",
            json!({}),
        );
    }
    let archive = releases_root(&ctx.root_path)
        .join(id.as_str())
        .join("worker.wasm");
    if !archive.exists() {
        return error_response(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "release not found",
            json!({}),
        );
    }
    let worker = match Worker::new(&ctx.root_path, &archive, &ctx.project_config) {
        Ok(w) => w,
        Err(e) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "WORKER_INIT_FAILED",
                e.to_string(),
                json!({}),
            )
        }
    };
    let mut vars = worker.config.vars.clone();
    for (k, v) in &req.vars {
        vars.insert(k.clone(), v.clone());
    }
    let method_str = req.method.as_deref().unwrap_or("GET").to_uppercase();
    let method = Method::from_bytes(method_str.as_bytes()).unwrap_or(Method::GET);
    let body_text = req.body.clone().unwrap_or_default();

    let mut builder = actix_web::test::TestRequest::default()
        .method(method)
        .uri("/preview");
    for (k, v) in &req.headers {
        builder = builder.insert_header((k.as_str(), v.as_str()));
    }
    let http_req = builder.to_http_request();
    let start = std::time::Instant::now();
    let timeout_ms = worker.config.limits.request_timeout_ms.clamp(1_000, 60_000) + 3_000;
    let res = tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        worker.run(&http_req, &body_text, None, &vars),
    )
    .await;

    match res {
        Ok(Ok(out)) => {
            let bytes = out.body().unwrap_or_default();
            HttpResponse::Ok().json(json!({
                "ok": true,
                "native": true,
                "status": out.status,
                "headers": out.headers,
                "body_text": String::from_utf8_lossy(&bytes),
                "body_base64": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &bytes),
                "elapsed_ms": start.elapsed().as_millis(),
            }))
        }
        Ok(Err(e)) => error_response(
            StatusCode::OK,
            "WORKER_RUN_ERROR",
            e.to_string(),
            json!({ "status": 500, "elapsed_ms": start.elapsed().as_millis() }),
        ),
        Err(_) => error_response(
            StatusCode::OK,
            "WORKER_TIMEOUT",
            "native preview timed out",
            json!({}),
        ),
    }
}

#[derive(Deserialize)]
pub struct PublishRequest {
    pub release_id: String,
    #[serde(default)]
    pub force: bool,
}

#[post("/_api/v1/releases/publish")]
async fn publish_release(
    ctx: Data<ReleaseContext>,
    routes: Data<RwLock<Routes>>,
    req: Json<PublishRequest>,
) -> HttpResponse {
    if !valid_id(&req.release_id) {
        return error_response(
            StatusCode::BAD_REQUEST,
            "BAD_ID",
            "invalid release id",
            json!({}),
        );
    }
    let _publish_guard = ctx.publish_lock.lock().await;

    let dir = releases_root(&ctx.root_path).join(&req.release_id);
    let archive_wasm = dir.join("worker.wasm");
    let archive_toml = dir.join("worker.toml");
    if !archive_wasm.exists() || !archive_toml.exists() {
        return error_response(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "release not found",
            json!({}),
        );
    }
    let toml_text = fs::read_to_string(&archive_toml).unwrap_or_default();
    let parsed_cfg: WorkerConfig = match toml::from_str(&toml_text) {
        Ok(c) => c,
        Err(e) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "CONFIG_ERROR",
                e.to_string(),
                json!({}),
            )
        }
    };
    let wasm_bytes = match fs::read(&archive_wasm) {
        Ok(b) => b,
        Err(e) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "IO_ERROR",
                e.to_string(),
                json!({}),
            )
        }
    };
    let digest = sha256::digest(&wasm_bytes);

    // 1. Compile gate with production engine.
    if let Err(e) = Worker::new(&ctx.root_path, &archive_wasm, &ctx.project_config) {
        audit(
            &ctx.root_path,
            &json!({
                "action": "publish_rejected", "stage": "compile", "release_id": req.release_id,
                "error": e.to_string(), "at_ms": now_ms(),
            }),
        );
        return error_response(
            StatusCode::BAD_REQUEST,
            "COMPILE_FAILED",
            e.to_string(),
            json!({ "stage": "compile" }),
        );
    }

    // 2. Production connection-pool health gate.
    let mut checks = serde_json::Map::new();
    let mut failed = false;
    for (name, cc) in &parsed_cfg.features.connections {
        let result = tokio::time::timeout(
            Duration::from_secs(8),
            wws_worker::health_check_connection(cc),
        )
        .await;
        let item = match result {
            Ok(Ok(())) => json!({"ok": true}),
            Ok(Err(msg)) => {
                failed = true;
                json!({"ok": false, "error": msg})
            }
            Err(_) => {
                failed = true;
                json!({"ok": false, "error": "health check timed out"})
            }
        };
        checks.insert(name.clone(), item);
    }
    if failed && !req.force {
        audit(
            &ctx.root_path,
            &json!({
                "action": "publish_rejected", "stage": "connections", "release_id": req.release_id,
                "checks": Value::Object(checks.clone()), "at_ms": now_ms(),
            }),
        );
        return error_response(
            StatusCode::CONFLICT,
            "CONNECTION_CHECK_FAILED",
            "production database health checks failed (pass force=true to override)",
            json!({ "stage": "connections", "checks": checks }),
        );
    }

    let mut index = match load_index_guarded(&ctx) {
        Ok(i) => i,
        Err(e) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "INDEX_ERROR",
                e,
                json!({}),
            )
        }
    };
    let meta = match index
        .releases
        .iter()
        .find(|r| r.release_id == req.release_id)
        .cloned()
    {
        Some(m) => m,
        None => {
            return error_response(
                StatusCode::NOT_FOUND,
                "NOT_IN_INDEX",
                "release metadata missing",
                json!({}),
            )
        }
    };

    // 3. Atomic file swap on a stable path.
    let active_path = ctx.root_path.join(&meta.relative_path);
    let active_toml = active_path.with_extension("toml");
    if let Some(parent) = active_path.parent() {
        if let Err(e) = fs::create_dir_all(parent) {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "IO_ERROR",
                e.to_string(),
                json!({}),
            );
        }
    }
    let tmp_wasm = active_path.with_extension("wasm.tmp");
    let tmp_toml = active_toml.with_extension("toml.tmp");
    if fs::write(&tmp_wasm, &wasm_bytes).is_err()
        || fs::write(&tmp_toml, &toml_text).is_err()
        || fs::rename(&tmp_wasm, &active_path).is_err()
        || fs::rename(&tmp_toml, &active_toml).is_err()
    {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "SWAP_FAILED",
            "failed to atomically swap release files",
            json!({}),
        );
    }

    // 4. Register Worker and update live shared route table.
    let route_url;
    let existing_worker_key = {
        let guard = match routes.read() {
            Ok(g) => g,
            Err(_) => {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "LOCK",
                    "routes lock poisoned",
                    json!({}),
                )
            }
        };
        guard
            .routes
            .iter()
            .find(|r| r.handler == active_path)
            .map(|r| (r.worker.clone(), r.path.clone()))
    };

    if let Some((old_wkey, url)) = existing_worker_key {
        match Worker::new(&ctx.root_path, &active_path, &ctx.project_config) {
            Ok(w) => {
                if let Ok(mut map) = WORKERS.write() {
                    map.register(old_wkey.clone(), w);
                }
            }
            Err(e) => {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "WORKER_INIT_FAILED",
                    e.to_string(),
                    json!({}),
                )
            }
        }
        route_url = url;
    } else {
        let route = Route::new(
            &ctx.root_path,
            active_path.clone(),
            &ctx.prefix,
            &ctx.project_config,
        );
        route_url = route.path.clone();
        if let Ok(mut guard) = routes.write() {
            guard.routes.push(route);
            guard.routes.sort();
        }
    }

    index
        .active_by_path
        .insert(meta.relative_path.clone(), meta.release_id.clone());
    for r in &mut index.releases {
        if r.relative_path == meta.relative_path {
            r.active = r.release_id == meta.release_id;
        }
    }
    if let Err(e) = save_index_guarded(&ctx, &index) {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INDEX_ERROR",
            e,
            json!({}),
        );
    }

    audit(
        &ctx.root_path,
        &json!({
            "action": "publish",
            "release_id": meta.release_id,
            "sha256": digest,
            "route_url": route_url,
            "force": req.force,
            "checks": Value::Object(checks.clone()),
            "at_ms": now_ms(),
        }),
    );

    HttpResponse::Ok().json(json!({
        "ok": true,
        "release_id": meta.release_id,
        "sha256": digest,
        "route_url": route_url,
        "active_path": active_path.to_string_lossy(),
        "checks": checks,
    }))
}

#[get("/_api/v1/info")]
async fn get_info(ctx: Data<ReleaseContext>, req: HttpRequest) -> HttpResponse {
    let host_full = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("127.0.0.1");
    let host_name = if let Some(rest) = host_full.strip_prefix('[') {
        format!("[{}]", rest.split(']').next().unwrap_or("::1"))
    } else {
        host_full
            .split(':')
            .next()
            .unwrap_or("127.0.0.1")
            .to_string()
    };
    let admin_origin = format!("http://{host_name}:{}", ctx.admin_port);
    let lab_origin = format!("http://{host_name}:{}", ctx.lab_port);
    HttpResponse::Ok().json(json!({
        "ok": true,
        "admin_origin": admin_origin,
        "lab_origin": lab_origin,
        "business_port": ctx.business_port,
        "db_pools": wws_worker::db_pool_stats(),
        "admin_port": ctx.admin_port,
        "lab_port": ctx.lab_port,
    }))
}

#[get("/_api/v1/secrets")]
async fn list_secrets() -> HttpResponse {
    HttpResponse::Ok().json(json!({
        "ok": true,
        "secrets": secrets::list_secret_statuses(),
    }))
}

#[derive(Deserialize)]
struct SetSecretRequest {
    name: String,
    value: String,
}

#[put("/_api/v1/secrets")]
async fn set_secret(req: Json<SetSecretRequest>) -> HttpResponse {
    match secrets::set_panel_secret(&req.name, req.value.clone()) {
        Ok(()) => HttpResponse::Ok().json(json!({"ok": true, "name": req.name})),
        Err(e) => error_response(StatusCode::BAD_REQUEST, "BAD_SECRET", e, json!({})),
    }
}

#[delete("/_api/v1/secrets/{name}")]
async fn delete_secret(name: Path<String>) -> HttpResponse {
    let removed = secrets::remove_panel_secret(&name);
    HttpResponse::Ok().json(json!({"ok": true, "removed": removed}))
}

#[derive(Deserialize)]
struct SecretStatusQuery {
    names: Vec<String>,
}

#[post("/_api/v1/secrets/status")]
async fn secret_status_query(req: Json<SecretStatusQuery>) -> HttpResponse {
    let mut items = Vec::new();
    for name in req.names.iter().take(200) {
        if let Some((source, configured)) = secrets::secret_status(name) {
            items.push(json!({"name": name, "configured": configured, "source": source}));
        } else {
            items.push(json!({"name": name, "configured": false}));
        }
    }
    HttpResponse::Ok().json(json!({"ok": true, "secrets": items}))
}

pub fn config_release_handlers(cfg: &mut ServiceConfig) {
    cfg.service(get_info)
        .service(upload_worker)
        .service(list_releases)
        .service(get_artifact)
        .service(get_lab_config)
        .service(preview_native)
        .service(publish_release)
        .service(list_secrets)
        .service(set_secret)
        .service(delete_secret)
        .service(secret_status_query);
}
