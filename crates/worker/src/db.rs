use crate::config::{ConnectionConfig, ConnectionKind};
use crate::secrets;
use crate::Host;
use base64::{engine::general_purpose, Engine as _};
use postgres_native_tls::MakeTlsConnector;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};
use tokio_postgres::types::{FromSql, ToSql, Type};
use tokio_postgres::{Client, NoTls, Row};
use wasmtime::{Caller, Linker};

const MAX_SESSIONS_PER_STORE: usize = 32;
const MAX_OPEN_RESULTS_PER_STORE: usize = 64;
const MAX_DB_MESSAGE_BYTES: usize = 8 * 1024 * 1024;
const MAX_RESP_DEPTH: usize = 64;
const DEFAULT_OP_TIMEOUT_MS: u64 = 10_000;
const MAX_OP_TIMEOUT_MS: u64 = 60_000;
const POOL_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

pub(crate) enum DbSession {
    Pg(PgLease),
    Redis(RedisLease),
}

impl DbSession {
    async fn close(self) {
        match self {
            DbSession::Pg(s) => s.close().await,
            DbSession::Redis(s) => s.close().await,
        }
    }
}

struct PgPool {
    cfg: ConnectionConfig,
    tls: MakeTlsConnector,
    idle: Mutex<Vec<Client>>,
    sem: Arc<Semaphore>,
}

pub(crate) struct PgLease {
    client: Option<Client>,
    permit: Option<OwnedSemaphorePermit>,
    pool: Arc<PgPool>,
    clean: bool,
}

impl PgLease {
    async fn close(mut self) {
        if self.clean {
            if let Some(client) = self.client.take() {
                if !client.is_closed() {
                    let reset = tokio::time::timeout(
                        Duration::from_secs(1),
                        client.simple_query("DISCARD ALL"),
                    )
                    .await
                    .map(|r| r.is_ok())
                    .unwrap_or(false);
                    if reset {
                        self.pool.idle.lock().await.push(client);
                    }
                }
            }
        }
        self.client.take();
        drop(self.permit.take());
    }
}

pub struct RedisConn {
    reader: BufReader<Pin<Box<dyn IoStream>>>,
}

trait IoStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> IoStream for T {}

struct RedisPool {
    cfg: ConnectionConfig,
    idle: Mutex<Vec<RedisConn>>,
    sem: Arc<Semaphore>,
}

pub(crate) struct RedisLease {
    conn: Option<RedisConn>,
    permit: Option<OwnedSemaphorePermit>,
    pool: Arc<RedisPool>,
    clean: bool,
}

impl RedisLease {
    async fn close(mut self) {
        if self.clean {
            if let Some(mut conn) = self.conn.take() {
                let reset = tokio::time::timeout(
                    Duration::from_secs(1),
                    redis_roundtrip(&mut conn, b"*1\r\n$5\r\nRESET\r\n", 1),
                )
                .await
                .map(|r| matches!(r, Ok(bytes) if bytes.starts_with(b"+RESET")))
                .unwrap_or(false);
                if reset {
                    self.pool.idle.lock().await.push(conn);
                }
            }
        }
        self.conn.take();
        drop(self.permit.take());
    }
}

struct DbManager {
    pg_pools: std::sync::Mutex<HashMap<String, Arc<PgPool>>>,
    redis_pools: std::sync::Mutex<HashMap<String, Arc<RedisPool>>>,
}

static DB_MANAGER: LazyLock<DbManager> = LazyLock::new(|| DbManager {
    pg_pools: std::sync::Mutex::new(HashMap::new()),
    redis_pools: std::sync::Mutex::new(HashMap::new()),
});

fn resolved_cfg(cfg: &ConnectionConfig) -> ConnectionConfig {
    let mut c = cfg.clone();
    c.host = secrets::resolve_value(&c.host);
    c.database = c.database.as_deref().map(secrets::resolve_value);
    c.username = c.username.as_deref().map(secrets::resolve_value);
    c.password = c.password.as_deref().map(secrets::resolve_value);
    c.tls_server_name = c.tls_server_name.as_deref().map(secrets::resolve_value);
    c.pool_size = c.pool_size.clamp(1, 32);
    c
}

fn pool_cache_key(service: &str, cfg: &ConnectionConfig) -> String {
    let raw = format!(
        "{}|{:?}|{}|{}|{:?}|{:?}|{}|{}",
        service,
        cfg.kind,
        cfg.host,
        cfg.port,
        cfg.database,
        cfg.username,
        cfg.tls,
        cfg.password.as_deref().unwrap_or("")
    );
    sha256::digest(raw.as_bytes())
}

fn build_tls_connector(cfg: &ConnectionConfig) -> Result<native_tls::TlsConnector, String> {
    let mut b = native_tls::TlsConnector::builder();
    b.danger_accept_invalid_certs(cfg.tls_insecure);
    b.build().map_err(|e| format!("TLS init error: {e}"))
}

impl DbManager {
    fn pg_pool(&self, service: &str, raw: &ConnectionConfig) -> Result<Arc<PgPool>, String> {
        let cfg = resolved_cfg(raw);
        if cfg.host.is_empty() || cfg.port == 0 {
            return Err("connection host/port not configured (resolve $ENV secrets first)".into());
        }
        let key = pool_cache_key(service, &cfg);
        if let Ok(map) = self.pg_pools.lock() {
            if let Some(p) = map.get(&key) {
                return Ok(p.clone());
            }
        }
        let tls = MakeTlsConnector::new(build_tls_connector(&cfg)?);
        let size = cfg.pool_size.clamp(1, 32);
        let pool = Arc::new(PgPool {
            cfg: cfg.clone(),
            tls,
            idle: Mutex::new(Vec::new()),
            sem: Arc::new(Semaphore::new(size)),
        });
        self.pg_pools
            .lock()
            .map_err(|_| "pool lock poisoned".to_string())?
            .insert(key, pool.clone());
        Ok(pool)
    }

    fn redis_pool(&self, service: &str, raw: &ConnectionConfig) -> Result<Arc<RedisPool>, String> {
        let cfg = resolved_cfg(raw);
        if cfg.host.is_empty() || cfg.port == 0 {
            return Err("connection host/port not configured (resolve $ENV secrets first)".into());
        }
        let key = pool_cache_key(service, &cfg);
        if let Ok(map) = self.redis_pools.lock() {
            if let Some(p) = map.get(&key) {
                return Ok(p.clone());
            }
        }
        let size = cfg.pool_size.clamp(1, 32);
        let pool = Arc::new(RedisPool {
            cfg,
            idle: Mutex::new(Vec::new()),
            sem: Arc::new(Semaphore::new(size)),
        });
        self.redis_pools
            .lock()
            .map_err(|_| "pool lock poisoned".to_string())?
            .insert(key, pool.clone());
        Ok(pool)
    }
}

impl PgPool {
    async fn connect_new(&self) -> Result<Client, String> {
        let mut pg = tokio_postgres::Config::new();
        pg.host(&self.cfg.host)
            .port(self.cfg.port)
            .connect_timeout(POOL_CONNECT_TIMEOUT);
        if let Some(u) = &self.cfg.username {
            pg.user(u);
        }
        if let Some(p) = &self.cfg.password {
            pg.password(p.as_bytes());
        }
        if let Some(db) = &self.cfg.database {
            pg.dbname(db);
        }

        if self.cfg.tls {
            let (client, conn) = tokio::time::timeout(
                POOL_CONNECT_TIMEOUT + Duration::from_secs(2),
                pg.connect(self.tls.clone()),
            )
            .await
            .map_err(|_| "postgres connection timed out".to_string())?
            .map_err(|e| format!("postgres connect error: {e}"))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            Ok(client)
        } else {
            let (client, conn) = tokio::time::timeout(
                POOL_CONNECT_TIMEOUT + Duration::from_secs(2),
                pg.connect(NoTls),
            )
            .await
            .map_err(|_| "postgres connection timed out".to_string())?
            .map_err(|e| format!("postgres connect error: {e}"))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            Ok(client)
        }
    }
}

fn err_json(code: &str, message: impl Into<String>) -> Value {
    json!({"ok": false, "error": {"code": code, "message": message.into()}})
}

fn ok_json(data: Value) -> Value {
    json!({"ok": true, "data": data})
}

pub fn pool_stats() -> Value {
    let mut pg = Vec::new();
    if let Ok(map) = DB_MANAGER.pg_pools.lock() {
        for p in map.values() {
            let size = p.cfg.pool_size.clamp(1, 32);
            let available = p.sem.available_permits();
            let idle = p.idle.try_lock().map(|g| g.len()).unwrap_or(0);
            pg.push(json!({
                "kind": "postgres", "max_size": size,
                "in_use_leases": size.saturating_sub(available), "idle_backend_conns": idle,
            }));
        }
    }
    let mut redis = Vec::new();
    if let Ok(map) = DB_MANAGER.redis_pools.lock() {
        for p in map.values() {
            let size = p.cfg.pool_size.clamp(1, 32);
            let available = p.sem.available_permits();
            let idle = p.idle.try_lock().map(|g| g.len()).unwrap_or(0);
            redis.push(json!({
                "kind": "redis", "max_size": size,
                "in_use_leases": size.saturating_sub(available), "idle_backend_conns": idle,
            }));
        }
    }
    json!({"postgres": pg, "redis": redis})
}

pub(crate) async fn health_check_internal(raw: &ConnectionConfig) -> Result<(), String> {
    match raw.kind {
        ConnectionKind::Postgres => {
            let pool = DB_MANAGER
                .pg_pool("health", raw)
                .map_err(|e| e.to_string())?;
            let client = pool.connect_new().await?;
            let res = tokio::time::timeout(Duration::from_secs(5), client.simple_query("SELECT 1"))
                .await
                .map_err(|_| "postgres health query timed out".to_string())?
                .map_err(|e| format!("postgres health query failed: {e}"))?;
            drop(res);
            drop(client);
            Ok(())
        }
        ConnectionKind::Redis => {
            let pool = DB_MANAGER
                .redis_pool("health", raw)
                .map_err(|e| e.to_string())?;
            let mut conn = RedisPool::connect_new(&pool).await?;
            let cmd = encode_resp_command(&[b"PING".to_vec()]);
            let reply = timeout_io(redis_roundtrip(&mut conn, &cmd, 1)).await?;
            if reply.starts_with(b"+PONG") {
                Ok(())
            } else {
                Err(format!(
                    "unexpected PING reply: {}",
                    String::from_utf8_lossy(&reply)
                ))
            }
        }
    }
}

pub fn add_to_linker(linker: &mut Linker<Host>) -> wasmtime::Result<()> {
    linker.func_wrap_async(
        "wws_db",
        "call",
        |mut caller: Caller<'_, Host>, (ptr, len): (i32, i32)| {
            Box::new(async move {
                let req_bytes = match read_guest_bytes(&mut caller, ptr, len) {
                    Ok(b) => b,
                    Err(e) => return put_result(caller.data_mut(), e.to_string().into_bytes()),
                };
                let parsed: Result<Value, _> = serde_json::from_slice(&req_bytes);
                let value = match parsed {
                    Ok(v) => v,
                    Err(e) => {
                        return put_result(
                            caller.data_mut(),
                            err_json("BAD_JSON", e.to_string()).to_string().into_bytes(),
                        )
                    }
                };
                let timeout_ms = value["timeout_ms"]
                    .as_u64()
                    .unwrap_or(DEFAULT_OP_TIMEOUT_MS)
                    .clamp(1, MAX_OP_TIMEOUT_MS);
                let target_session = value["session"].as_u64().map(|v| v as u32);
                let host = caller.data_mut();
                let res = tokio::time::timeout(
                    Duration::from_millis(timeout_ms),
                    handle_request(host, value),
                )
                .await;
                let out = match res {
                    Ok(v) => v,
                    Err(_) => {
                        if let Some(id) = target_session {
                            host.db_sessions.remove(&id);
                        }
                        err_json(
                            "TIMEOUT",
                            format!("database operation timed out after {timeout_ms} ms"),
                        )
                    }
                };
                put_result(host, out.to_string().into_bytes())
            })
        },
    )?;

    linker.func_wrap(
        "wws_db",
        "result_len",
        |caller: Caller<'_, Host>, id: u32| -> i32 {
            caller
                .data()
                .db_results
                .get(&id)
                .map(|b| b.len() as i32)
                .unwrap_or(0)
        },
    )?;

    linker.func_wrap(
        "wws_db",
        "result_read",
        |mut caller: Caller<'_, Host>, id: u32, ptr: i32, len: i32| -> i32 {
            let bytes = match caller.data_mut().db_results.remove(&id) {
                Some(b) => b,
                None => return -1,
            };
            let n = bytes.len().min(len.max(0) as usize);
            if n == 0 {
                return 0;
            }
            let memory = match caller.get_export("memory").and_then(|e| e.into_memory()) {
                Some(m) => m,
                None => return -2,
            };
            if memory
                .write(&mut caller, ptr.max(0) as usize, &bytes[..n])
                .is_err()
            {
                return -2;
            }
            n as i32
        },
    )?;

    linker.func_wrap(
        "wws_db",
        "result_free",
        |mut caller: Caller<'_, Host>, id: u32| {
            caller.data_mut().db_results.remove(&id);
        },
    )?;

    Ok(())
}

fn read_guest_bytes(caller: &mut Caller<'_, Host>, ptr: i32, len: i32) -> Result<Vec<u8>, String> {
    if ptr < 0 || len < 0 || len as usize > MAX_DB_MESSAGE_BYTES {
        return Err("invalid database request buffer length".to_string());
    }
    let memory = caller
        .get_export("memory")
        .and_then(|e| e.into_memory())
        .ok_or_else(|| "worker is missing memory export".to_string())?;
    let mut buf = vec![0u8; len as usize];
    memory
        .read(&*caller, ptr as usize, &mut buf)
        .map_err(|e| format!("database request out of memory bounds: {e}"))?;
    Ok(buf)
}

fn put_result(host: &mut Host, bytes: Vec<u8>) -> i32 {
    if host.db_results.len() >= MAX_OPEN_RESULTS_PER_STORE {
        let bytes = err_json("RESULT_LIMIT", "too many unreleased result buffers")
            .to_string()
            .into_bytes();
        let key = alloc_id(&mut host.next_db_handle, |id| {
            host.db_results.contains_key(&id)
        });
        host.db_results.insert(key, bytes);
        return key as i32;
    }
    let key = alloc_id(&mut host.next_db_handle, |id| {
        host.db_results.contains_key(&id) || host.db_sessions.contains_key(&id)
    });
    host.db_results.insert(key, bytes);
    key as i32
}

fn alloc_id(counter: &mut u32, used: impl Fn(u32) -> bool) -> u32 {
    loop {
        let id = (*counter).max(1);
        *counter = id.wrapping_add(1).max(1);
        if !used(id) {
            return id;
        }
    }
}

async fn handle_request(host: &mut Host, req: Value) -> Value {
    let op = req["op"].as_str().unwrap_or("").to_string();
    match op.as_str() {
        "open" => {
            let service = req["service"].as_str().unwrap_or("").to_string();
            if host.db_sessions.len() >= MAX_SESSIONS_PER_STORE {
                return err_json(
                    "LIMIT_EXCEEDED",
                    format!("max {MAX_SESSIONS_PER_STORE} open sessions per execution"),
                );
            }
            let cfg = match host.db_services.get(&service) {
                Some(c) => c.clone(),
                None => {
                    return err_json(
                        "SERVICE_NOT_FOUND",
                        format!("database service '{service}' is not configured for this worker"),
                    )
                }
            };
            if cfg.port == 0 && cfg.kind == ConnectionKind::Postgres {
                return err_json(
                    "CONFIG_ERROR",
                    format!("invalid port for service '{service}'"),
                );
            }
            match open_session(service.clone(), cfg).await {
                Ok(session) => {
                    let id = alloc_id(&mut host.next_db_handle, |id| {
                        host.db_sessions.contains_key(&id) || host.db_results.contains_key(&id)
                    });
                    host.db_sessions.insert(id, session);
                    ok_json(json!({"session": id}))
                }
                Err((code, msg)) => err_json(&code, msg),
            }
        }
        "close" => {
            let id = req["session"].as_u64().unwrap_or(0) as u32;
            match host.db_sessions.remove(&id) {
                Some(session) => {
                    session.close().await;
                    ok_json(json!({}))
                }
                None => err_json("INVALID_SESSION", format!("session {id} does not exist")),
            }
        }
        "pg_query" | "pg_exec" => {
            let id = req["session"].as_u64().unwrap_or(0) as u32;
            let sql = req["sql"].as_str().unwrap_or("");
            let params = req["params"].as_array().cloned().unwrap_or_default();
            let is_exec = op == "pg_exec";
            match host.db_sessions.get_mut(&id) {
                Some(DbSession::Pg(lease)) => match pg_run(lease, sql, &params, is_exec).await {
                    Ok(v) => ok_json(v),
                    Err(e) => {
                        lease.clean = false;
                        err_json("QUERY_ERROR", e)
                    }
                },
                Some(_) => err_json(
                    "SESSION_KIND_MISMATCH",
                    "session is not a PostgreSQL session",
                ),
                None => err_json("INVALID_SESSION", format!("session {id} does not exist")),
            }
        }
        "redis" => {
            let id = req["session"].as_u64().unwrap_or(0) as u32;
            let payload = if let Some(args) = req["args"].as_array() {
                let mut list = Vec::with_capacity(args.len());
                for a in args {
                    let s = match a.as_str() {
                        Some(s) => s.as_bytes().to_vec(),
                        None => return err_json("BAD_PARAMS", "redis args must be strings"),
                    };
                    list.push(s);
                }
                encode_resp_command(&list)
            } else {
                match req["data_b64"].as_str() {
                    Some(b64) => match general_purpose::STANDARD.decode(b64) {
                        Ok(b) => b,
                        Err(_) => return err_json("BAD_PARAMS", "invalid base64 in data_b64"),
                    },
                    None => {
                        return err_json("BAD_PARAMS", "redis operation needs args or data_b64")
                    }
                }
            };
            if payload.len() > MAX_DB_MESSAGE_BYTES {
                return err_json("LIMIT_EXCEEDED", "redis request payload too large");
            }
            match host.db_sessions.get_mut(&id) {
                Some(DbSession::Redis(lease)) => {
                    let count = match resp_command_count(&payload) {
                        Ok(n) if n > 0 => n,
                        Ok(_) => return err_json("BAD_PARAMS", "empty redis command payload"),
                        Err(e) => return err_json("BAD_PARAMS", e),
                    };
                    match lease.conn.as_mut() {
                        Some(conn) => match redis_roundtrip(conn, &payload, count).await {
                            Ok(reply) => ok_json(json!({
                                "data_b64": general_purpose::STANDARD.encode(reply)
                            })),
                            Err(code) => {
                                lease.clean = false;
                                err_json("IO_ERROR", code.to_string())
                            }
                        },
                        None => err_json("INVALID_SESSION", "redis session is closed"),
                    }
                }
                Some(_) => err_json("SESSION_KIND_MISMATCH", "session is not a Redis session"),
                None => err_json("INVALID_SESSION", format!("session {id} does not exist")),
            }
        }
        "health" => ok_json(json!({"service": "wws_db", "version": 1})),
        _ => err_json("BAD_REQUEST", format!("unknown database op '{op}'")),
    }
}

async fn open_session(
    service: String,
    cfg: ConnectionConfig,
) -> Result<DbSession, (String, String)> {
    match cfg.kind {
        ConnectionKind::Postgres => {
            let pool = DB_MANAGER
                .pg_pool(&service, &cfg)
                .map_err(|e| ("POOL_CONFIG".to_string(), e))?;
            let permit = pool.sem.clone().acquire_owned().await.map_err(|_| {
                (
                    "POOL_CLOSED".to_string(),
                    "postgres pool closed".to_string(),
                )
            })?;
            let idle_client = {
                let mut idle = pool.idle.lock().await;
                idle.pop()
            };
            let client = match idle_client {
                Some(c) if !c.is_closed() => c,
                _ => pool.connect_new().await.map_err(|e| {
                    (
                        "CONNECT_FAILED".to_string(),
                        format!("service '{service}': {e}"),
                    )
                })?,
            };
            Ok(DbSession::Pg(PgLease {
                client: Some(client),
                permit: Some(permit),
                pool,
                clean: true,
            }))
        }
        ConnectionKind::Redis => {
            let pool = DB_MANAGER
                .redis_pool(&service, &cfg)
                .map_err(|e| ("POOL_CONFIG".to_string(), e))?;
            let permit = pool
                .sem
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| ("POOL_CLOSED".to_string(), "redis pool closed".to_string()))?;
            let idle_conn = { pool.idle.lock().await.pop() };
            let conn = match idle_conn {
                Some(c) => c,
                None => RedisPool::connect_new(&pool).await.map_err(|e| {
                    (
                        "CONNECT_FAILED".to_string(),
                        format!("service '{service}': {e}"),
                    )
                })?,
            };
            Ok(DbSession::Redis(RedisLease {
                conn: Some(conn),
                permit: Some(permit),
                pool,
                clean: true,
            }))
        }
    }
}

enum PgParam {
    Bool(Option<bool>),
    Int2(Option<i16>),
    Int4(Option<i32>),
    Int8(Option<i64>),
    Float4(Option<f32>),
    Float8(Option<f64>),
    Text(Option<String>),
    Bytes(Option<Vec<u8>>),
    Json(Option<serde_json::Value>),
}

impl PgParam {
    fn as_tosql(&self) -> &(dyn ToSql + Sync) {
        match self {
            PgParam::Bool(v) => v,
            PgParam::Int2(v) => v,
            PgParam::Int4(v) => v,
            PgParam::Int8(v) => v,
            PgParam::Float4(v) => v,
            PgParam::Float8(v) => v,
            PgParam::Text(v) => v,
            PgParam::Bytes(v) => v,
            PgParam::Json(v) => v,
        }
    }
}

fn make_param(ty: &Type, val: &Value) -> Result<PgParam, String> {
    if val.is_null() {
        return Ok(match ty {
            &Type::BOOL => PgParam::Bool(None),
            &Type::INT2 => PgParam::Int2(None),
            &Type::INT4 => PgParam::Int4(None),
            &Type::INT8 => PgParam::Int8(None),
            &Type::FLOAT4 => PgParam::Float4(None),
            &Type::FLOAT8 => PgParam::Float8(None),
            &Type::BYTEA => PgParam::Bytes(None),
            &Type::JSON | &Type::JSONB => PgParam::Json(None),
            _ => PgParam::Text(None),
        });
    }
    let wrong = || format!("parameter value {val} does not match PostgreSQL type {ty}");
    match ty {
        &Type::BOOL => val
            .as_bool()
            .map(|b| PgParam::Bool(Some(b)))
            .ok_or_else(wrong),
        &Type::INT2 => val
            .as_i64()
            .and_then(|v| i16::try_from(v).ok())
            .map(|v| PgParam::Int2(Some(v)))
            .ok_or_else(wrong),
        &Type::INT4 => val
            .as_i64()
            .and_then(|v| i32::try_from(v).ok())
            .map(|v| PgParam::Int4(Some(v)))
            .ok_or_else(wrong),
        &Type::INT8 => val
            .as_i64()
            .or_else(|| val.as_str().and_then(|s| s.parse().ok()))
            .map(|v| PgParam::Int8(Some(v)))
            .ok_or_else(wrong),
        &Type::FLOAT4 => val
            .as_f64()
            .map(|v| PgParam::Float4(Some(v as f32)))
            .ok_or_else(wrong),
        &Type::FLOAT8 => val
            .as_f64()
            .map(|v| PgParam::Float8(Some(v)))
            .ok_or_else(wrong),
        &Type::BYTEA => val
            .as_str()
            .and_then(|s| general_purpose::STANDARD.decode(s).ok())
            .map(|b| PgParam::Bytes(Some(b)))
            .ok_or_else(wrong),
        &Type::JSON | &Type::JSONB => Ok(PgParam::Json(Some(val.clone()))),
        _ => val
            .as_str()
            .map(|s| PgParam::Text(Some(s.to_string())))
            .ok_or_else(wrong),
    }
}

async fn pg_run(
    lease: &mut PgLease,
    sql: &str,
    params: &[Value],
    is_exec: bool,
) -> Result<Value, String> {
    let client = lease.client.as_ref().ok_or("session is closed")?;
    let stmt = client
        .prepare(sql)
        .await
        .map_err(|e| format!("prepare failed: {e}"))?;
    let types = stmt.params();
    if types.len() != params.len() {
        return Err(format!(
            "expected {} parameters, got {}",
            types.len(),
            params.len()
        ));
    }
    let mut owned = Vec::with_capacity(params.len());
    for (ty, v) in types.iter().zip(params.iter()) {
        owned.push(make_param(ty, v)?);
    }
    let refs: Vec<&(dyn ToSql + Sync)> = owned.iter().map(PgParam::as_tosql).collect();

    if is_exec {
        let affected = client
            .execute(&stmt, &refs)
            .await
            .map_err(|e| format!("execute failed: {e}"))?;
        return Ok(json!({"affected_rows": affected, "rows": [], "fields": []}));
    }

    let rows = client
        .query(&stmt, &refs)
        .await
        .map_err(|e| format!("query failed: {e}"))?;
    let fields: Vec<Value> = stmt
        .columns()
        .iter()
        .map(|c| json!({"name": c.name(), "type_oid": c.type_().oid()}))
        .collect();
    let encoded: Vec<Value> = rows
        .iter()
        .map(|r| row_to_values(r, stmt.columns()))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({
        "rows": encoded,
        "fields": fields,
        "row_count": rows.len(),
    }))
}

fn cell<T>(row: &Row, idx: usize) -> Option<T>
where
    for<'a> T: FromSql<'a>,
{
    row.try_get::<usize, T>(idx).ok()
}

fn row_to_values(row: &Row, cols: &[tokio_postgres::Column]) -> Result<Value, String> {
    fn mapped<T>(row: &Row, idx: usize, tag: &str, f: fn(T) -> Value) -> Option<Value>
    where
        for<'a> T: FromSql<'a>,
    {
        match cell::<Option<T>>(row, idx) {
            Some(Some(v)) => Some(json!({"t": tag, "v": f(v)})),
            Some(None) => Some(json!({"t": "null"})),
            None => None,
        }
    }

    let mut values = Vec::with_capacity(cols.len());
    for (i, col) in cols.iter().enumerate() {
        let t = col.type_();
        let v = if *t == Type::BOOL {
            mapped::<bool>(row, i, "bool", Value::from)
        } else if *t == Type::INT2 {
            mapped::<i16>(row, i, "int", |v| Value::from(i64::from(v)))
        } else if *t == Type::INT4 {
            mapped::<i32>(row, i, "int", |v| Value::from(i64::from(v)))
        } else if *t == Type::INT8 {
            mapped::<i64>(row, i, "int_str", |v| Value::from(v.to_string()))
        } else if *t == Type::FLOAT4 {
            mapped::<f32>(row, i, "float", |v| Value::from(f64::from(v)))
        } else if *t == Type::FLOAT8 {
            mapped::<f64>(row, i, "float", Value::from)
        } else if *t == Type::BYTEA {
            mapped::<Vec<u8>>(row, i, "bytes_b64", |b| {
                Value::from(general_purpose::STANDARD.encode(b))
            })
        } else if *t == Type::JSON || *t == Type::JSONB {
            mapped::<serde_json::Value>(row, i, "json", |v| v)
        } else {
            mapped::<String>(row, i, "text", Value::from)
        };
        values.push(v.unwrap_or_else(|| json!({"t": "unsupported", "oid": t.oid()})));
    }
    Ok(Value::Array(values))
}

impl RedisPool {
    async fn connect_new(&self) -> Result<RedisConn, String> {
        let stream = tokio::time::timeout(
            POOL_CONNECT_TIMEOUT,
            TcpStream::connect((self.cfg.host.as_str(), self.cfg.port)),
        )
        .await
        .map_err(|_| "redis tcp connect timed out".to_string())?
        .map_err(|e| format!("redis tcp connect failed: {e}"))?;
        let _ = stream.set_nodelay(true);

        let boxed: Pin<Box<dyn IoStream>> = if self.cfg.tls {
            let domain = self
                .cfg
                .tls_server_name
                .as_deref()
                .unwrap_or(self.cfg.host.as_str());
            let tls = tokio_native_tls::TlsConnector::from(build_tls_connector(&self.cfg)?);
            let s = tokio::time::timeout(POOL_CONNECT_TIMEOUT, tls.connect(domain, stream))
                .await
                .map_err(|_| "redis TLS handshake timed out".to_string())?
                .map_err(|e| format!("redis TLS handshake failed: {e}"))?;
            Box::pin(s)
        } else {
            Box::pin(stream)
        };

        let mut conn = RedisConn {
            reader: BufReader::new(boxed),
        };

        if let Some(pass) = &self.cfg.password {
            let mut args = vec![b"AUTH".to_vec()];
            if let Some(user) = &self.cfg.username {
                args.push(user.as_bytes().to_vec());
            }
            args.push(pass.as_bytes().to_vec());
            let cmd = encode_resp_command(&args);
            let reply = timeout_io(redis_roundtrip(&mut conn, &cmd, 1)).await?;
            if !reply.starts_with(b"+") {
                return Err(format!(
                    "redis AUTH failed: {}",
                    String::from_utf8_lossy(&reply)
                ));
            }
        }
        if let Some(db) = &self.cfg.database {
            let cmd = encode_resp_command(&[b"SELECT".to_vec(), db.as_bytes().to_vec()]);
            let reply = timeout_io(redis_roundtrip(&mut conn, &cmd, 1)).await?;
            if !reply.starts_with(b"+") {
                return Err(format!(
                    "redis SELECT failed: {}",
                    String::from_utf8_lossy(&reply)
                ));
            }
        }
        Ok(conn)
    }
}

async fn timeout_io<T>(fut: impl Future<Output = std::io::Result<T>>) -> Result<T, String> {
    tokio::time::timeout(Duration::from_secs(15), fut)
        .await
        .map_err(|_| "redis I/O timed out".to_string())?
        .map_err(|e| format!("redis I/O error: {e}"))
}

async fn redis_roundtrip(
    conn: &mut RedisConn,
    payload: &[u8],
    replies: usize,
) -> std::io::Result<Vec<u8>> {
    conn.reader.get_mut().write_all(payload).await?;
    conn.reader.get_mut().flush().await?;
    let mut out = Vec::new();
    for _ in 0..replies {
        read_resp_raw(&mut conn.reader, &mut out, 0).await?;
    }
    Ok(out)
}

fn encode_resp_command(args: &[Vec<u8>]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", args.len()).into_bytes();
    for a in args {
        out.extend_from_slice(&format!("${}\r\n", a.len()).into_bytes());
        out.extend_from_slice(a);
        out.extend_from_slice(b"\r\n");
    }
    out
}

fn parse_one_frame(buf: &[u8], pos: &mut usize, depth: usize) -> Result<(), String> {
    if depth > MAX_RESP_DEPTH {
        return Err("RESP nesting too deep".into());
    }
    if *pos >= buf.len() {
        return Err("incomplete RESP frame".into());
    }
    let kind = buf[*pos];
    *pos += 1;
    let line_end = buf[*pos..]
        .windows(2)
        .position(|w| w == b"\r\n")
        .ok_or_else(|| "unterminated RESP line".to_string())?;
    let line = std::str::from_utf8(&buf[*pos..*pos + line_end])
        .map_err(|_| "non-UTF8 RESP length line".to_string())?;
    *pos += line_end + 2;

    match kind {
        b'+' | b'-' | b':' | b'_' | b'#' | b',' | b'(' => Ok(()),
        b'$' | b'!' | b'=' => {
            let n: i64 = line
                .parse()
                .map_err(|_| "invalid RESP bulk length".to_string())?;
            if n < 0 {
                return Ok(());
            }
            let end = pos
                .checked_add(n as usize + 2)
                .ok_or_else(|| "RESP length overflow".to_string())?;
            if end > buf.len() {
                return Err("incomplete RESP bulk payload".into());
            }
            *pos = end;
            Ok(())
        }
        b'*' | b'~' | b'>' | b'%' | b'|' => {
            let n: i64 = line
                .parse()
                .map_err(|_| "invalid RESP aggregate length".to_string())?;
            if n < 0 {
                return Ok(());
            }
            let items = if kind == b'%' || kind == b'|' {
                (n as usize).saturating_mul(2)
            } else {
                n as usize
            };
            if items > 1_000_000 {
                return Err("RESP aggregate too large".into());
            }
            for _ in 0..items {
                parse_one_frame(buf, pos, depth + 1)?;
            }
            Ok(())
        }
        _ => Err(format!("unsupported RESP type byte '{}'", kind as char)),
    }
}

fn resp_command_count(buf: &[u8]) -> Result<usize, String> {
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos < buf.len() {
        parse_one_frame(buf, &mut pos, 0)?;
        count += 1;
    }
    Ok(count)
}

fn read_resp_raw<'a, R>(
    reader: &'a mut R,
    out: &'a mut Vec<u8>,
    depth: usize,
) -> Pin<Box<dyn Future<Output = std::io::Result<()>> + Send + 'a>>
where
    R: AsyncBufRead + Unpin + Send + ?Sized,
{
    Box::pin(async move {
        if depth > MAX_RESP_DEPTH || out.len() > MAX_DB_MESSAGE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "RESP reply exceeds safety limits",
            ));
        }
        let mut line = Vec::new();
        let n = reader.read_until(b'\n', &mut line).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "redis closed connection",
            ));
        }
        let kind = line[0];
        out.extend_from_slice(&line);
        let text = String::from_utf8_lossy(&line[1..line.len().saturating_sub(2)]).to_string();
        match kind {
            b'+' | b'-' | b':' | b'_' | b'#' | b',' | b'(' => Ok(()),
            b'$' | b'!' | b'=' => {
                let len: i64 = text.parse().unwrap_or(-1);
                if len >= 0 {
                    let mut rest = vec![0u8; len as usize + 2];
                    reader.read_exact(&mut rest).await?;
                    out.extend_from_slice(&rest);
                }
                Ok(())
            }
            b'*' | b'~' | b'>' | b'%' | b'|' => {
                let n: i64 = text.parse().unwrap_or(-1);
                if n >= 0 {
                    let count = if kind == b'%' || kind == b'|' {
                        (n as usize).saturating_mul(2)
                    } else {
                        n as usize
                    };
                    for _ in 0..count {
                        read_resp_raw(reader, out, depth + 1).await?;
                    }
                }
                Ok(())
            }
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid RESP prefix from redis",
            )),
        }
    })
}
