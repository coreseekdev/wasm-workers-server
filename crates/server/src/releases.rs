use actix_web::{
    delete, get,
    http::{header, Method, StatusCode},
    post, put,
    web::{Data, Json, Path, ServiceConfig},
    HttpRequest, HttpResponse,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Write;
use std::path::Path as FsPath;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use wws_router::manifest;
use wws_worker::config::{Config as WorkerConfig, ConnectionConfig, ConnectionKind};
use wws_worker::secrets;

#[derive(Clone)]
pub struct ReleaseContext {
    pub root_path: std::path::PathBuf,
    pub project_config: Arc<wws_config::Config>,
    pub admin_port: u16,
    pub lab_port: u16,
    pub business_port: u16,
    pub publish_lock: Arc<tokio::sync::Mutex<()>>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn audit(root: &FsPath, entry: &Value) {
    let dir = root.join(".wws");
    let _ = fs::create_dir_all(&dir);
    let mut line = serde_json::to_vec(entry).unwrap_or_default();
    line.push(b'\n');
    if let Ok(mut f) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("manifest-audit.jsonl"))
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
    let s: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let s = s.trim_matches('-');
    if s.is_empty() {
        "worker".into()
    } else {
        s.chars().take(64).collect()
    }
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

fn build_config_toml(req: &UploadRequest) -> Result<String, String> {
    let slug = slugify(&req.name);
    let mut root = if let Some(custom) = &req.config_toml {
        toml::from_str::<toml::Value>(custom).map_err(|e| format!("invalid config_toml: {e}"))?
    } else {
        toml::Value::Table(toml::map::Map::new())
    };
    let table = root
        .as_table_mut()
        .ok_or_else(|| "config_toml must be a TOML table".to_string())?;
    table.insert("name".into(), toml::Value::String(slug));
    table
        .entry("version".to_string())
        .or_insert_with(|| toml::Value::String("1".into()));

    if !req.vars.is_empty() {
        let vars_val = table
            .entry("vars".to_string())
            .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
        let vt = vars_val
            .as_table_mut()
            .ok_or_else(|| "vars in config_toml must be a TOML table".to_string())?;
        for (k, v) in &req.vars {
            vt.insert(k.clone(), toml::Value::String(v.clone()));
        }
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
            if k.is_empty() || k.len() > 128 {
                return Err(format!("invalid logical service name '{k}'"));
            }
            ct.insert(k.clone(), conn_to_toml(c));
        }
        ft.insert("connections".into(), toml::Value::Table(ct));
    }

    toml::to_string_pretty(&root).map_err(|e| e.to_string())
}

fn public_lab_config(toml_text: &str) -> Value {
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
        "services": services,
        "default_vars": default_vars,
    })
}

fn sample_url_for_pattern(pattern: &str) -> String {
    let mut out = Vec::new();
    for seg in pattern.trim_matches('/').split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg.starts_with("[[...") {
            continue;
        } else if seg.starts_with("[...") {
            out.push("sample".to_string());
            out.push("tail".to_string());
        } else if seg.starts_with('[') {
            out.push("sample".to_string());
        } else {
            out.push(seg.to_string());
        }
    }
    if out.is_empty() {
        "/".into()
    } else {
        format!("/{}", out.join("/"))
    }
}

fn artifact_view(rec: &manifest::ArtifactRecord) -> Value {
    let short_ref = manifest::unique_ref_for_context_hash(&rec.context_hash);
    json!({
        "id": rec.id,
        "context_hash": rec.context_hash,
        "hash_short": short_ref,
        "hash_ref": short_ref,
        "version_tag": rec.version_tag,
        "artifact_name": rec.artifact_file,
        "label": rec.label,
        "area": rec.area,
        "sha256": rec.wasm_sha256,
        "size_bytes": rec.size_bytes,
    })
}

fn resolve_token_in_published(
    token: &str,
    published: &BTreeMap<String, manifest::ArtifactRecord>,
) -> Option<String> {
    if manifest::is_zero_hash(token) {
        return None;
    }
    if published.contains_key(token) {
        return Some(token.to_string());
    }
    let matches: Vec<&String> = published.keys().filter(|h| h.starts_with(token)).collect();
    if matches.len() == 1 {
        Some(matches[0].clone())
    } else {
        None
    }
}

fn manifest_view(ctx: &ReleaseContext) -> Value {
    let rules = manifest::rules_snapshot();
    let published = manifest::published_snapshot();
    let staging = manifest::staging_snapshot();

    let mut rules_view = Vec::new();
    for (pattern, token) in &rules {
        let tombstone = manifest::is_zero_hash(token);
        let resolved_full = resolve_token_in_published(token, &published);
        let rec = resolved_full.as_ref().and_then(|h| published.get(h));
        rules_view.push(json!({
            "pattern": pattern,
            "hash": token,
            "resolved_hash": resolved_full,
            "is_tombstone": tombstone,
            "active": !tombstone && rec.is_some(),
            "version_tag": rec.map(|r| r.version_tag.clone()),
            "sample_url": sample_url_for_pattern(pattern),
        }));
    }

    let manifest_text =
        fs::read_to_string(manifest::manifest_path(&ctx.root_path)).unwrap_or_default();
    json!({
        "ok": true,
        "manifest_file": manifest::manifest_path(&ctx.root_path).to_string_lossy(),
        "format": "<64hex_hash><space or tab><url_pattern> (all-zero hash = tombstone)",
        "manifest_text": manifest_text,
        "rules": rules_view,
        "staging": staging.values().map(artifact_view).collect::<Vec<_>>(),
        "published": published.values().map(artifact_view).collect::<Vec<_>>(),
    })
}

#[get("/_api/v1/manifest")]
async fn get_manifest(ctx: Data<ReleaseContext>) -> HttpResponse {
    HttpResponse::Ok().json(manifest_view(&ctx))
}

#[derive(Deserialize)]
pub struct UploadRequest {
    pub name: String,
    pub wasm_base64: String,
    pub sha256: Option<String>,
    #[serde(default)]
    pub vars: HashMap<String, String>,
    #[serde(default)]
    pub connections: HashMap<String, ConnectionConfig>,
    pub config_toml: Option<String>,
}

/// Upload goes only to the staging area (`.wws/upload/<name>-<64hash>.wasm`) for testing.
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

    let toml_text = match build_config_toml(&req) {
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

    let rec = match manifest::upload_staging_artifact(
        &ctx.root_path,
        &req.name,
        &bytes,
        &toml_text,
        &ctx.project_config,
    ) {
        Ok(r) => r,
        Err(e) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "STORE_ERROR",
                e,
                json!({}),
            )
        }
    };

    audit(
        &ctx.root_path,
        &json!({
            "action": "upload_staging",
            "context_hash": rec.context_hash,
            "artifact_name": rec.artifact_file,
            "wasm_sha256": digest,
            "size_bytes": bytes.len(),
            "at_ms": now_ms(),
        }),
    );

    HttpResponse::Ok().json(json!({
        "ok": true,
        "id": rec.id,
        "staging_id": rec.id,
        "context_hash": rec.context_hash,
        "hash_short": manifest::unique_ref_for_context_hash(&rec.context_hash),
        "hash_ref": manifest::unique_ref_for_context_hash(&rec.context_hash),
        "version_tag": rec.version_tag,
        "artifact_name": rec.artifact_file,
        "sha256": rec.wasm_sha256,
        "size_bytes": rec.size_bytes,
        "area": "upload",
        "lab_config": public_lab_config(&toml_text),
    }))
}

async fn run_publish_gates(
    ctx: &ReleaseContext,
    pattern: &str,
    artifact_ref: &str,
) -> Result<(manifest::ArtifactRecord, Value), (StatusCode, String, String, Value)> {
    if let Err(e) = manifest::compile_pattern(pattern) {
        return Err((
            StatusCode::BAD_REQUEST,
            "BAD_PATTERN".into(),
            e,
            json!({ "stage": "pattern" }),
        ));
    }

    let rec = manifest::get_artifact_record(artifact_ref)
        .map_err(|e| (StatusCode::NOT_FOUND, "NOT_FOUND".into(), e, json!({})))?;

    manifest::load_worker_for_artifact(&ctx.root_path, &rec.context_hash, &ctx.project_config)
        .map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                "COMPILE_FAILED".into(),
                e,
                json!({ "stage": "compile" }),
            )
        })?;

    let toml_text = manifest::read_artifact_toml(&rec, &ctx.root_path).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "IO_ERROR".into(),
            e,
            json!({}),
        )
    })?;
    let cfg: WorkerConfig = toml::from_str(&toml_text).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            "CONFIG_ERROR".into(),
            e.to_string(),
            json!({}),
        )
    })?;

    let mut checks = serde_json::Map::new();
    for (name, cc) in &cfg.features.connections {
        let result = tokio::time::timeout(
            Duration::from_secs(8),
            wws_worker::health_check_connection(cc),
        )
        .await;
        let item = match result {
            Ok(Ok(())) => json!({"ok": true}),
            Ok(Err(msg)) => json!({"ok": false, "error": msg}),
            Err(_) => json!({"ok": false, "error": "health check timed out"}),
        };
        checks.insert(name.clone(), item);
    }

    Ok((rec, Value::Object(checks)))
}

#[derive(Deserialize)]
pub struct BindRequest {
    pub pattern: String,
    pub artifact: String,
    #[serde(default)]
    pub force: bool,
}

async fn bind_common(
    ctx: &ReleaseContext,
    pattern: &str,
    artifact_ref: &str,
    force: bool,
) -> HttpResponse {
    let _guard = ctx.publish_lock.lock().await;
    let trimmed = artifact_ref.trim();

    // Explicit all-zero hash record deprecates the pattern directly.
    if manifest::is_zero_hash(trimmed) {
        match manifest::write_rule_record(&ctx.root_path, pattern, trimmed, &ctx.project_config) {
            Ok(p) => {
                audit(
                    &ctx.root_path,
                    &json!({
                        "action": "write_tombstone_rule",
                        "pattern": p,
                        "hash": manifest::ZERO_HASH,
                        "at_ms": now_ms(),
                    }),
                );
                return HttpResponse::Ok().json(json!({
                    "ok": true,
                    "pattern": p,
                    "hash": manifest::ZERO_HASH,
                    "is_tombstone": true,
                }));
            }
            Err(e) => return error_response(StatusCode::BAD_REQUEST, "BAD_PATTERN", e, json!({})),
        }
    }

    let (rec, checks) = match run_publish_gates(&ctx, pattern, trimmed).await {
        Ok(v) => v,
        Err((status, code, msg, data)) => return error_response(status, &code, msg, data),
    };

    let failed = checks
        .as_object()
        .map(|m| m.values().any(|v| v["ok"] == false))
        .unwrap_or(false);
    if failed && !force {
        audit(
            &ctx.root_path,
            &json!({
                "action": "publish_rule_rejected",
                "pattern": pattern,
                "context_hash": rec.context_hash,
                "checks": checks,
                "at_ms": now_ms(),
            }),
        );
        return error_response(
            StatusCode::CONFLICT,
            "CONNECTION_CHECK_FAILED",
            "production database health checks failed (pass force=true to override)",
            json!({ "stage": "connections", "checks": checks }),
        );
    }

    match manifest::publish_rule(
        &ctx.root_path,
        pattern,
        &rec.context_hash,
        &ctx.project_config,
    ) {
        Ok(norm_pattern) => {
            audit(
                &ctx.root_path,
                &json!({
                    "action": "publish_rule",
                    "pattern": norm_pattern,
                    "artifact": rec.context_hash,
                    "force": force,
                    "checks": checks,
                    "at_ms": now_ms(),
                }),
            );
            HttpResponse::Ok().json(json!({
                "ok": true,
                "pattern": norm_pattern,
                "route_url": norm_pattern,
                "sample_url": sample_url_for_pattern(&norm_pattern),
                "hash": manifest::rules_snapshot().get(&norm_pattern).cloned().unwrap_or(rec.context_hash.clone()),
                "artifact": rec.context_hash,
                "context_hash": rec.context_hash,
                "hash_short": manifest::unique_ref_for_context_hash(&rec.context_hash),
                "hash_ref": manifest::rules_snapshot().get(&norm_pattern).cloned().unwrap_or(rec.context_hash.clone()),
                "version_tag": rec.version_tag,
                "artifact_name": rec.artifact_file,
                "checks": checks,
            }))
        }
        Err(e) => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "MANIFEST_ERROR",
            e,
            json!({}),
        ),
    }
}

#[put("/_api/v1/manifest/routes")]
async fn bind_route_put(ctx: Data<ReleaseContext>, req: Json<BindRequest>) -> HttpResponse {
    bind_common(&ctx, &req.pattern, &req.artifact, req.force).await
}

#[post("/_api/v1/manifest/bind")]
async fn bind_route_post(ctx: Data<ReleaseContext>, req: Json<BindRequest>) -> HttpResponse {
    bind_common(&ctx, &req.pattern, &req.artifact, req.force).await
}

#[derive(Deserialize)]
pub struct PatternRequest {
    pub pattern: String,
}

/// Deprecate a pattern by writing an all-zero hash record for it in the manifest.
#[post("/_api/v1/manifest/routes/unbind")]
async fn unbind_route(ctx: Data<ReleaseContext>, req: Json<PatternRequest>) -> HttpResponse {
    let _guard = ctx.publish_lock.lock().await;
    match manifest::tombstone_rule(&ctx.root_path, &req.pattern, &ctx.project_config) {
        Ok(p) => {
            audit(
                &ctx.root_path,
                &json!({
                    "action": "tombstone_rule",
                    "pattern": p,
                    "hash": manifest::ZERO_HASH,
                    "at_ms": now_ms(),
                }),
            );
            HttpResponse::Ok().json(json!({
                "ok": true,
                "pattern": p,
                "hash": manifest::ZERO_HASH,
                "is_tombstone": true,
            }))
        }
        Err(e) => error_response(StatusCode::BAD_REQUEST, "BAD_PATTERN", e, json!({})),
    }
}

#[get("/_api/v1/releases")]
async fn list_releases(_ctx: Data<ReleaseContext>) -> HttpResponse {
    let staging: Vec<Value> = manifest::staging_snapshot()
        .values()
        .map(artifact_view)
        .collect();
    let published: Vec<Value> = manifest::published_snapshot()
        .values()
        .map(artifact_view)
        .collect();
    HttpResponse::Ok().json(json!({
        "ok": true,
        "releases": staging,
        "staging": staging,
        "published": published,
    }))
}

#[get("/_api/v1/releases/{id}/artifact")]
async fn get_artifact(ctx: Data<ReleaseContext>, id: Path<String>) -> HttpResponse {
    let rec = match manifest::get_artifact_record(&id) {
        Ok(r) => r,
        Err(_) => return HttpResponse::NotFound().body("artifact not found"),
    };
    match manifest::read_artifact_bytes(&rec, &ctx.root_path) {
        Ok(bytes) => HttpResponse::Ok()
            .insert_header((header::CONTENT_TYPE, "application/wasm"))
            .body(bytes),
        Err(_) => HttpResponse::NotFound().body("artifact binary missing"),
    }
}

#[get("/_api/v1/releases/{id}/lab-config")]
async fn get_lab_config(ctx: Data<ReleaseContext>, id: Path<String>) -> HttpResponse {
    let rec = match manifest::get_artifact_record(&id) {
        Ok(r) => r,
        Err(_) => {
            return HttpResponse::NotFound()
                .json(json!({"ok": false, "error": {"message": "artifact not found"}}))
        }
    };
    match manifest::read_artifact_toml(&rec, &ctx.root_path) {
        Ok(toml_text) => {
            let mut lab = public_lab_config(&toml_text);
            lab["name"] = Value::String(rec.label.clone());
            HttpResponse::Ok().json(json!({
                "ok": true,
                "context_hash": rec.context_hash,
                "version_tag": rec.version_tag,
                "artifact_name": rec.artifact_file,
                "config": lab,
            }))
        }
        Err(_) => HttpResponse::NotFound().json(json!({"ok": false})),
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
    let worker = match manifest::load_worker_for_artifact(&ctx.root_path, &id, &ctx.project_config)
    {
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
    pub pattern: Option<String>,
    #[serde(default)]
    pub force: bool,
}

#[post("/_api/v1/releases/publish")]
async fn publish_release(ctx: Data<ReleaseContext>, req: Json<PublishRequest>) -> HttpResponse {
    let pattern = match &req.pattern {
        Some(p) if !p.trim().is_empty() => p.clone(),
        _ => match manifest::get_artifact_record(&req.release_id) {
            Ok(rec) => format!("/uploaded/{}", rec.label),
            Err(e) => return error_response(StatusCode::NOT_FOUND, "NOT_FOUND", e, json!({})),
        },
    };
    bind_common(&ctx, &pattern, &req.release_id, req.force).await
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
        "manifest_file": manifest::manifest_path(&ctx.root_path).to_string_lossy(),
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
        .service(get_manifest)
        .service(upload_worker)
        .service(list_releases)
        .service(get_artifact)
        .service(get_lab_config)
        .service(preview_native)
        .service(publish_release)
        .service(bind_route_put)
        .service(bind_route_post)
        .service(unbind_route)
        .service(list_secrets)
        .service(set_secret)
        .service(delete_secret)
        .service(secret_status_query);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_config_toml_parses_as_document_and_merges_vars() {
        let mut vars = HashMap::new();
        vars.insert("EXTRA_VAR".to_string(), "yes".to_string());
        let req = UploadRequest {
            name: "custom-worker".to_string(),
            wasm_base64: String::new(),
            sha256: None,
            vars,
            connections: HashMap::new(),
            config_toml: Some(
                "[storage]\ndata_dir = \"custom-data\"\n\n[limits]\nrequest_timeout_ms = 45000\n\n[vars]\nAPP_ENV = \"test\"\n"
                    .to_string(),
            ),
        };
        let toml_text = build_config_toml(&req).expect("custom config_toml must parse");
        let cfg: WorkerConfig = toml::from_str(&toml_text).expect("valid WorkerConfig schema");
        assert_eq!(cfg.name.as_deref(), Some("custom-worker"));
        assert_eq!(cfg.storage.data_dir.as_deref(), Some("custom-data"));
        assert_eq!(cfg.limits.request_timeout_ms, 45_000);
        assert_eq!(cfg.vars.get("APP_ENV").map(String::as_str), Some("test"));
        assert_eq!(cfg.vars.get("EXTRA_VAR").map(String::as_str), Some("yes"));
    }
}
